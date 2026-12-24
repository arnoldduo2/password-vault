/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "InspectorPane.h"

#include "EnvLine.h"
#include "ItemListPane.h"
#include "ItemTypes.h"

#include <QApplication>
#include <QDate>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLocale>
#include <QProgressBar>
#include <QPushButton>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QStackedWidget>
#include <QStyle>
#include <QTabWidget>
#include <QUrl>
#include <QVariantAnimation>
#include <QVBoxLayout>

#include <algorithm>

namespace ProjectVault
{
namespace
{
constexpr int IconButtonSize = 36;
constexpr int RowSecretHeight = 74;
constexpr int BlockSecretHeight = 150;

bool animationsEnabled()
{
    return QApplication::platformName() != QStringLiteral("offscreen");
}

QLabel* label(const QString& text, const QString& role = {})
{
    auto* widget = new QLabel(text);
    widget->setTextFormat(Qt::PlainText);
    widget->setObjectName(role);
    widget->setWordWrap(true);
    return widget;
}

// Releases the label's reference to a sensitive string, then overwrites that buffer in place:
// once the label has dropped it, the local copy is the only owner, so fill() does not detach.
void wipeText(QLabel* widget, const QString& replacement = {})
{
    auto shown = widget->text();
    widget->setText(replacement);
    shown.fill(QChar());
}

// Lets a label wrap a long value without spaces, such as a private key, at any eighth character. Always a new string,
// so that wiping it never touches or duplicates the caller's.
QString breakable(const QString& value)
{
    QString text;
    text.reserve(value.size() + value.size() / 8 + 1);
    int run = 0;
    for (const auto c : value) {
        if (c.isSpace()) {
            run = 0;
        } else if (!c.isLowSurrogate() && ++run > 8) {
            text.append(QChar(0x200B));
            run = 1;
        }
        text.append(c);
    }
    return text;
}

void repolish(QWidget* widget)
{
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
}

QString formatDate(const QDate& date)
{
    return QLocale::c().toString(date, QStringLiteral("MMM d, yyyy"));
}

// The last rotation date: `rotated`, else the newest history entry. The header age and the next due date both
// derive from it, so they can never disagree.
CatalogRecord withRotationDate(const CatalogRecord& record)
{
    CatalogRecord effective = record;
    if (effective.rotated.isEmpty() && !effective.history.isEmpty()) {
        effective.rotated = effective.history.first();
    }
    return effective;
}

// "Rotated N days ago", "Rotation scheduled" for a future date, or "Never rotated".
QString rotatedAgeText(const CatalogRecord& record, const QDate& today)
{
    const auto source = withRotationDate(record).rotated;
    if (source.isEmpty()) {
        return QObject::tr("Never rotated");
    }
    const auto date = QDate::fromString(source, Qt::ISODate);
    if (!date.isValid()) {
        return QObject::tr("Rotated %1").arg(source);
    }
    const auto days = date.daysTo(today);
    if (days < 0) {
        return QObject::tr("Rotation scheduled");
    }
    if (days == 0) {
        return QObject::tr("Rotated today");
    }
    return days == 1 ? QObject::tr("Rotated 1 day ago") : QObject::tr("Rotated %1 days ago").arg(days);
}

// "Every 90 days - Next due Jan 29, 2027", or "No rotation" when no interval is set.
QString policyText(const CatalogRecord& record)
{
    const auto due = nextDue(withRotationDate(record));
    const QString dot(QChar(0x00B7));
    if (record.rotationDays <= 0) {
        return due.isValid() ? QObject::tr("No rotation %1 Due %2").arg(dot, formatDate(due))
                             : QObject::tr("No rotation");
    }
    const auto every = record.rotationDays == 1 ? QObject::tr("Every day")
                                                : QObject::tr("Every %1 days").arg(record.rotationDays);
    return due.isValid() ? QObject::tr("%1 %2 Next due %3").arg(every, dot, formatDate(due))
                         : QObject::tr("%1 %2 No date recorded").arg(every, dot);
}

QString findingText(const Finding& finding)
{
    switch (finding.kind) {
    case FindingKind::RotationOverdue:
        return QObject::tr("Rotation overdue by %n day(s)", nullptr, finding.days);
    case FindingKind::RotationSoon:
        return QObject::tr("Rotation due in %n day(s)", nullptr, finding.days);
    case FindingKind::Reused:
        return QObject::tr("Same password as another record");
    case FindingKind::NoTwoFactor:
        return QObject::tr("No two-factor seed linked");
    case FindingKind::CardExpired:
        return QObject::tr("Card expired");
    case FindingKind::CardExpiresSoon:
        return QObject::tr("Card expires soon");
    }
    return {};
}

QPushButton* iconButton(const QString& accessibleName)
{
    auto* button = new QPushButton();
    button->setObjectName(QStringLiteral("iconButton"));
    button->setAccessibleName(accessibleName);
    button->setToolTip(accessibleName);
    button->setFixedSize(IconButtonSize, IconButtonSize);
    return button;
}

QFrame* card(const QString& objectName)
{
    auto* frame = new QFrame();
    frame->setObjectName(objectName);
    return frame;
}
} // namespace

InspectorPane::InspectorPane(QWidget* parent)
    : QWidget(parent)
{
    setObjectName(QStringLiteral("inspector"));
    setAttribute(Qt::WA_StyledBackground, true);
    setMinimumWidth(340);
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(32, 32, 32, 32);
    outer->setSpacing(0);
    m_stack = new QStackedWidget();
    m_stack->setObjectName(QStringLiteral("inspectorStack"));
    outer->addWidget(m_stack);

    auto* empty = label(tr("Select an item"), QStringLiteral("emptyState"));
    empty->setAlignment(Qt::AlignCenter);
    m_empty = empty;
    m_stack->addWidget(m_empty);

    m_content = new QWidget();
    m_content->setObjectName(QStringLiteral("inspectorContent"));
    auto* layout = new QVBoxLayout(m_content);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(16);

    // Header: type tile, name and pills, then the actions.
    auto* header = card(QStringLiteral("inspectorHeader"));
    auto* headerLayout = new QVBoxLayout(header);
    headerLayout->setContentsMargins(0, 0, 0, 16);
    headerLayout->setSpacing(12);
    auto* identity = new QHBoxLayout();
    identity->setSpacing(14);
    m_tile = new QLabel();
    m_tile->setObjectName(QStringLiteral("typeTile"));
    m_tile->setFixedSize(48, 48);
    m_tile->setAlignment(Qt::AlignCenter);
    identity->addWidget(m_tile, 0, Qt::AlignTop);
    auto* names = new QVBoxLayout();
    names->setSpacing(6);
    m_recordTitle = label({}, QStringLiteral("recordTitle"));
    m_protectionBadge = label({}, QStringLiteral("badgeAccent"));
    m_protectionBadge->setWordWrap(false);
    m_protectionBadge->hide();
    // The name has the whole width to itself: beside a badge and a stretch a long one lost its last line.
    names->addWidget(m_recordTitle);
    auto* metaRow = new QHBoxLayout();
    metaRow->setSpacing(8);
    m_envBadge = label({}, QStringLiteral("badge"));
    m_envBadge->setWordWrap(false);
    m_envBadge->hide();
    m_rotatedAge = label({}, QStringLiteral("rotatedAge"));
    m_rotatedAge->setWordWrap(false);
    metaRow->addWidget(m_protectionBadge);
    metaRow->addWidget(m_envBadge);
    metaRow->addWidget(m_rotatedAge);
    metaRow->addStretch(1);
    names->addLayout(metaRow);
    identity->addLayout(names, 1);
    headerLayout->addLayout(identity);
    auto* headerActions = new QHBoxLayout();
    headerActions->setSpacing(8);
    m_edit = new QPushButton(tr("Edit"));
    m_edit->setAccessibleName(tr("Edit"));
    m_copyEnv = new QPushButton(tr("Copy as .env"));
    m_copy = new QPushButton(tr("Copy"));
    m_copy->setObjectName(QStringLiteral("primary"));
    headerActions->addStretch(1);
    headerActions->addWidget(m_edit);
    headerActions->addWidget(m_copyEnv);
    headerActions->addWidget(m_copy);
    headerLayout->addLayout(headerActions);
    layout->addWidget(header);

    m_tabs = new QTabWidget();
    m_tabs->setObjectName(QStringLiteral("inspectorTabs"));
    m_tabs->setDocumentMode(true);

    // Credentials tab.
    auto* credentialsScroll = new QScrollArea();
    credentialsScroll->setObjectName(QStringLiteral("inspectorScroll"));
    credentialsScroll->setWidgetResizable(true);
    credentialsScroll->setFrameShape(QFrame::NoFrame);
    credentialsScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    auto* credentials = new QWidget();
    credentials->setObjectName(QStringLiteral("credentialsPage"));
    auto* fields = new QVBoxLayout(credentials);
    fields->setContentsMargins(0, 16, 0, 0);
    fields->setSpacing(16);

    m_specGrid = new QWidget();
    m_specGrid->setObjectName(QStringLiteral("specGrid"));
    auto* specLayout = new QHBoxLayout(m_specGrid);
    specLayout->setContentsMargins(0, 0, 0, 0);
    specLayout->setSpacing(8);
    const auto addSpec = [specLayout](const QString& caption, QLabel*& valueOut) {
        auto* specCard = card(QStringLiteral("specCard"));
        auto* specCardLayout = new QVBoxLayout(specCard);
        specCardLayout->setContentsMargins(12, 10, 12, 10);
        specCardLayout->setSpacing(2);
        specCardLayout->addWidget(label(caption, QStringLiteral("specLabel")));
        valueOut = label({}, QStringLiteral("specValue"));
        specCardLayout->addWidget(valueOut);
        specLayout->addWidget(specCard, 1);
    };
    addSpec(tr("Algorithm"), m_specAlgorithm);
    addSpec(tr("Protection"), m_specProtection);
    addSpec(tr("File name"), m_specFile);
    fields->addWidget(m_specGrid);

    m_fieldsCard = card(QStringLiteral("fieldsCard"));
    auto* fieldsLayout = new QVBoxLayout(m_fieldsCard);
    fieldsLayout->setContentsMargins(0, 0, 0, 0);
    fieldsLayout->setSpacing(0);

    m_userRow = addRow(fieldsLayout, tr("Username"), &m_userCaption);
    m_userValue = label({}, QStringLiteral("fieldValue"));
    m_userRow->layout()->addWidget(m_userValue);

    // Secret row: caption (and the "Sensitive" pill for blocks) with the reveal and copy controls, then the value.
    m_secretRow = addRow(fieldsLayout, tr("Secret value"), &m_secretCaption);
    auto* secretTop = new QHBoxLayout();
    secretTop->setSpacing(8);
    m_sensitive = label(tr("Sensitive"), QStringLiteral("badgeWarn"));
    m_sensitive->setWordWrap(false);
    m_revealText = new QPushButton(tr("Reveal key"));
    m_revealText->setAccessibleName(tr("Reveal"));
    m_revealIcon = iconButton(tr("Reveal"));
    m_copyIcon = iconButton(tr("Copy value"));
    // Move the caption into the top row so the controls sit on its right.
    static_cast<QVBoxLayout*>(m_secretRow->layout())->removeWidget(m_secretCaption);
    secretTop->addWidget(m_secretCaption);
    secretTop->addWidget(m_sensitive);
    secretTop->addStretch(1);
    secretTop->addWidget(m_revealText);
    secretTop->addWidget(m_revealIcon);
    secretTop->addWidget(m_copyIcon);
    static_cast<QVBoxLayout*>(m_secretRow->layout())->insertLayout(0, secretTop);
    m_secret = label({}, QStringLiteral("secret"));
    m_secret->setAccessibleName(tr("Credential value"));
    m_secretPanel = new QScrollArea();
    m_secretPanel->setWidgetResizable(true);
    m_secretPanel->setWidget(m_secret);
    m_secretPanel->setFixedHeight(RowSecretHeight);
    m_secretRow->layout()->addWidget(m_secretPanel);
    m_countdownBar = new QProgressBar();
    m_countdownBar->setObjectName(QStringLiteral("countdownBar"));
    m_countdownBar->setTextVisible(false);
    m_countdownBar->setRange(0, 1000);
    m_countdownBar->setValue(0);
    m_countdownBar->hide();
    m_secretRow->layout()->addWidget(m_countdownBar);

    m_variableRow = addRow(fieldsLayout, tr("Variable name"));
    m_variableValue = label({}, QStringLiteral("fieldValueMono"));
    m_variableRow->layout()->addWidget(m_variableValue);
    m_accountRow = addRow(fieldsLayout, tr("Account"));
    m_accountValue = label({}, QStringLiteral("fieldValue"));
    m_accountRow->layout()->addWidget(m_accountValue);
    m_linkRow = addRow(fieldsLayout, tr("Website"));
    m_link = new QPushButton();
    m_link->setObjectName(QStringLiteral("linkButton"));
    m_link->setAccessibleName(tr("Open provider console"));
    m_link->setCursor(Qt::PointingHandCursor);
    m_linkRow->layout()->addWidget(m_link);
    m_otpRow = addRow(fieldsLayout, tr("Two-factor code"));
    m_otpCode = label({}, QStringLiteral("mono"));
    m_otpCode->setAccessibleName(tr("Current one-time code"));
    m_otpRow->layout()->addWidget(m_otpCode);
    addPaymentRows(fieldsLayout);
    fields->addWidget(m_fieldsCard);

    m_linksCard = card(QStringLiteral("metaCard"));
    auto* linksLayout = new QVBoxLayout(m_linksCard);
    linksLayout->setContentsMargins(16, 14, 16, 14);
    linksLayout->setSpacing(10);
    linksLayout->addWidget(label(tr("2FA and recovery codes"), QStringLiteral("cardTitle")));
    m_linksHost = new QWidget();
    m_linksHost->setObjectName(QStringLiteral("chipHost"));
    m_linksLayout = new QVBoxLayout(m_linksHost);
    m_linksLayout->setContentsMargins(0, 0, 0, 0);
    m_linksLayout->setSpacing(10);
    linksLayout->addWidget(m_linksHost);
    m_linksCard->hide();
    fields->addWidget(m_linksCard);

    // Metadata cards: tags, services and environment; rotation policy.
    auto* metaGrid = new QHBoxLayout();
    metaGrid->setSpacing(8);
    auto* tagsCard = card(QStringLiteral("metaCard"));
    auto* tagsLayout = new QVBoxLayout(tagsCard);
    tagsLayout->setContentsMargins(16, 14, 16, 14);
    tagsLayout->setSpacing(10);
    tagsLayout->addWidget(label(tr("Environment & services"), QStringLiteral("cardTitle")));
    m_chipHost = new QWidget();
    m_chipHost->setObjectName(QStringLiteral("chipHost"));
    m_chipGrid = new QGridLayout(m_chipHost);
    m_chipGrid->setContentsMargins(0, 0, 0, 0);
    m_chipGrid->setSpacing(6);
    tagsLayout->addWidget(m_chipHost);
    tagsLayout->addStretch(1);
    auto* policyCard = card(QStringLiteral("metaCard"));
    auto* policyLayout = new QVBoxLayout(policyCard);
    policyLayout->setContentsMargins(16, 14, 16, 14);
    policyLayout->setSpacing(10);
    policyLayout->addWidget(label(tr("Rotation policy"), QStringLiteral("cardTitle")));
    m_policy = label({}, QStringLiteral("policyValue"));
    policyLayout->addWidget(m_policy);
    policyLayout->addStretch(1);
    m_tagsCard = tagsCard;
    m_policyCard = policyCard;
    metaGrid->addWidget(tagsCard, 1);
    metaGrid->addWidget(policyCard, 1);
    fields->addLayout(metaGrid);

    m_status = label({}, QStringLiteral("muted"));
    fields->addWidget(m_status);
    auto* actions = new QHBoxLayout();
    actions->setSpacing(8);
    m_export = new QPushButton(tr("Export file"));
    m_delete = new QPushButton(tr("Delete credential"));
    m_delete->setObjectName(QStringLiteral("destructive"));
    m_previous = new QPushButton(tr("Previous passwords"));
    actions->addWidget(m_export);
    actions->addWidget(m_previous);
    actions->addStretch(1);
    actions->addWidget(m_delete);
    fields->addLayout(actions);
    fields->addStretch(1);
    credentialsScroll->setWidget(credentials);
    m_tabs->addTab(credentialsScroll, tr("Credentials"));

    // Rotation history tab.
    auto* historyScroll = new QScrollArea();
    historyScroll->setObjectName(QStringLiteral("inspectorScroll"));
    historyScroll->setWidgetResizable(true);
    historyScroll->setFrameShape(QFrame::NoFrame);
    auto* historyPage = new QWidget();
    historyPage->setObjectName(QStringLiteral("credentialsPage"));
    auto* historyOuter = new QVBoxLayout(historyPage);
    historyOuter->setContentsMargins(0, 16, 0, 0);
    historyOuter->setSpacing(12);
    m_historyPolicy = label({}, QStringLiteral("policyValue"));
    historyOuter->addWidget(m_historyPolicy);
    m_historyHost = new QWidget();
    m_historyHost->setObjectName(QStringLiteral("chipHost"));
    m_historyLayout = new QVBoxLayout(m_historyHost);
    m_historyLayout->setContentsMargins(0, 0, 0, 0);
    m_historyLayout->setSpacing(6);
    historyOuter->addWidget(m_historyHost);
    historyOuter->addStretch(1);
    historyScroll->setWidget(historyPage);
    m_tabs->addTab(historyScroll, tr("Rotation history"));

    // Notes tab.
    m_notes = label({}, QStringLiteral("notesText"));
    m_notes->setMargin(0);
    m_notes->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    auto* notesPage = new QWidget();
    notesPage->setObjectName(QStringLiteral("credentialsPage"));
    auto* notesLayout = new QVBoxLayout(notesPage);
    notesLayout->setContentsMargins(0, 16, 0, 0);
    notesLayout->addWidget(m_notes);
    notesLayout->addStretch(1);
    m_tabs->addTab(notesPage, tr("Notes"));
    layout->addWidget(m_tabs, 1);
    m_stack->addWidget(m_content);
    m_stack->setCurrentWidget(m_empty);

    setBlockMode(false, tr("Secret value"));
    refreshIcons();

    connect(m_tabs, &QTabWidget::currentChanged, this, &InspectorPane::tabChanged);
    connect(m_revealText, &QPushButton::clicked, this, &InspectorPane::revealRequested);
    connect(m_revealIcon, &QPushButton::clicked, this, &InspectorPane::revealRequested);
    connect(m_copy, &QPushButton::clicked, this, &InspectorPane::copyRequested);
    connect(m_copyIcon, &QPushButton::clicked, this, &InspectorPane::copyRequested);
    connect(m_copyEnv, &QPushButton::clicked, this, &InspectorPane::copyEnvRequested);
    connect(m_export, &QPushButton::clicked, this, &InspectorPane::exportFileRequested);
    connect(m_previous, &QPushButton::clicked, this, &InspectorPane::previousRequested);
    connect(m_edit, &QPushButton::clicked, this, &InspectorPane::editRequested);
    connect(m_delete, &QPushButton::clicked, this, &InspectorPane::removeRequested);
    connect(m_link, &QPushButton::clicked, this, &InspectorPane::openConsoleRequested);
}

// One row of the fields card: a caption over whatever the caller adds to the row's layout.
QFrame* InspectorPane::addRow(QVBoxLayout* cardLayout, const QString& caption, QLabel** captionOut)
{
    auto* row = card(QStringLiteral("fieldRow"));
    auto* rowLayout = new QVBoxLayout(row);
    rowLayout->setContentsMargins(16, 12, 16, 12);
    rowLayout->setSpacing(4);
    auto* captionLabel = label(caption, QStringLiteral("fieldCaption"));
    rowLayout->addWidget(captionLabel);
    cardLayout->addWidget(row);
    m_rows.append(row);
    if (captionOut) {
        *captionOut = captionLabel;
    }
    return row;
}

void InspectorPane::addPaymentRows(QVBoxLayout* cardLayout)
{
    const auto addSummary = [this, cardLayout](const QString& caption, QLabel*& value, QLabel** captionOut = nullptr) {
        auto* row = addRow(cardLayout, caption, captionOut);
        value = label({}, QStringLiteral("fieldValue"));
        row->layout()->addWidget(value);
        row->hide();
        return row;
    };
    m_paymentTypeRow = addSummary(tr("Type"), m_paymentType);
    m_providerRow = addSummary(tr("Provider"), m_provider, &m_providerCaption);
    m_lastFourRow = addSummary(tr("Number ends in"), m_lastFour);
    m_expiresRow = addSummary(tr("Expires"), m_expires);
    m_expiresFinding = label({}, QStringLiteral("findingRow"));
    m_expiresRow->layout()->addWidget(m_expiresFinding);
    m_networkRow = addSummary(tr("Network"), m_network);
    for (const auto& type : itemTypes()) {
        for (const auto& field : paymentFields(type.name)) {
            const auto name = QObject::tr(field.label);
            PaymentRow entry;
            entry.type = type.name;
            entry.field = field;
            QLabel* caption = nullptr;
            entry.row = addRow(cardLayout, name, &caption);
            auto* rowLayout = static_cast<QVBoxLayout*>(entry.row->layout());
            rowLayout->removeWidget(caption);
            auto* content = new QHBoxLayout();
            content->setSpacing(8);
            auto* texts = new QVBoxLayout();
            texts->setSpacing(4);
            entry.value = label(QString(8, QChar(0x2022)), QStringLiteral("fieldValueMono"));
            entry.value->setProperty("field", field.id);
            texts->addWidget(caption);
            texts->addWidget(entry.value);
            entry.reveal = iconButton(tr("Reveal %1").arg(name));
            entry.copy = iconButton(tr("Copy %1").arg(name));
            content->addLayout(texts, 1);
            // Without an alignment: that would shrink them to the size hint of their style.
            content->addWidget(entry.reveal);
            content->addWidget(entry.copy);
            rowLayout->addLayout(content);
            entry.row->hide();
            connect(entry.reveal, &QPushButton::clicked, this, [this, id = field.id] { emit paymentRevealRequested(id); });
            connect(entry.copy, &QPushButton::clicked, this, [this, id = field.id] { emit paymentCopyRequested(id); });
            m_paymentRows.append(entry);
        }
    }
}

InspectorPane::PaymentRow* InspectorPane::paymentRow(const QString& field)
{
    for (auto& row : m_paymentRows) {
        if (row.type == m_payment && row.field.id == field) {
            return &row;
        }
    }
    return nullptr;
}

void InspectorPane::hidePaymentRow(PaymentRow& row)
{
    wipeText(row.value, QString(8, QChar(0x2022)));
    row.shown = false;
    const auto text = tr("Reveal %1").arg(QObject::tr(row.field.label));
    row.reveal->setAccessibleName(text);
    row.reveal->setToolTip(text);
    row.reveal->setIcon(renderNavIcon(NavIcon::Eye, iconColor(IconTone::Muted, m_dark), 18));
}

void InspectorPane::setPaymentOpen(const QStringList& stored)
{
    for (auto& row : m_paymentRows) {
        const bool empty = row.type == m_payment && !stored.contains(row.field.id);
        if (empty) {
            row.value->setText(tr("Not set"));
        }
        row.reveal->setEnabled(!empty);
        row.copy->setEnabled(!empty);
    }
}

void InspectorPane::hidePaymentField(const QString& field)
{
    if (auto* row = paymentRow(field)) {
        hidePaymentRow(*row);
    }
}

void InspectorPane::hidePaymentFields()
{
    for (auto& row : m_paymentRows) {
        if (row.shown) {
            hidePaymentRow(row);
        }
    }
}

bool InspectorPane::paymentFieldShown(const QString& field) const
{
    return std::any_of(m_paymentRows.cbegin(), m_paymentRows.cend(), [this, &field](const PaymentRow& row) {
        return row.shown && row.type == m_payment && row.field.id == field;
    });
}

void InspectorPane::showPaymentField(const QString& field, const QString& value)
{
    auto* row = paymentRow(field);
    if (!row) {
        return;
    }
    // The label gets its own copy, which hidePaymentRow() overwrites. As with any revealed value, Qt's text layout
    // makes transient copies while painting that are freed unwiped.
    auto grouped = groupPaymentValue(row->field.format, value);
    auto shown = breakable(grouped);
    grouped.fill(QChar());
    wipeText(row->value, shown);
    shown = QString();
    row->shown = true;
    const auto text = tr("Hide %1").arg(QObject::tr(row->field.label));
    row->reveal->setAccessibleName(text);
    row->reveal->setToolTip(text);
    row->reveal->setIcon(renderNavIcon(NavIcon::EyeOff, iconColor(IconTone::Muted, m_dark), 18));
}

// What the catalog knows about a payment item without a password.
void InspectorPane::showPaymentSummary(const CatalogRecord& record, const QVector<Finding>& findings)
{
    m_payment = isPayment(record) ? itemType(record.type).name : QString();
    const bool payment = !m_payment.isEmpty();
    const auto show = [payment](QFrame* row, QLabel* value, const QString& text) {
        value->setText(payment ? text : QString());
        row->setVisible(payment && !text.isEmpty());
    };
    m_providerCaption->setText(m_payment == TypeName::PaymentCard || m_payment == TypeName::BankAccount ? tr("Bank")
                               : m_payment == TypeName::CryptoWallet                                 ? tr("Wallet app")
                                                                                                     : tr("Provider"));
    show(m_paymentTypeRow, m_paymentType, record.type);
    show(m_providerRow, m_provider, record.service);
    show(m_lastFourRow, m_lastFour, record.lastFour);
    show(m_expiresRow, m_expires, displayExpiry(record.expires));
    m_expiresFinding->clear();
    for (const auto& finding : findings) {
        if (finding.record == record.id
            && (finding.kind == FindingKind::CardExpired || finding.kind == FindingKind::CardExpiresSoon)) {
            m_expiresFinding->setText(findingText(finding));
        }
    }
    m_expiresFinding->setVisible(!m_expiresFinding->text().isEmpty());
    show(m_networkRow, m_network, record.network);
}

void InspectorPane::updateRowDividers()
{
    bool first = true;
    bool any = false;
    for (auto* row : m_rows) {
        const bool visible = !row->isHidden();
        row->setProperty("first", visible && first);
        repolish(row);
        if (visible) {
            first = false;
            any = true;
        }
    }
    m_fieldsCard->setVisible(any);
}

void InspectorPane::refreshIcons()
{
    const auto muted = iconColor(IconTone::Muted, m_dark);
    const auto onAccent = iconColor(IconTone::OnAccent, m_dark);
    m_tile->setPixmap(renderNavIcon(m_icon, onAccent, 24).pixmap(24, 24));
    m_edit->setIcon(renderNavIcon(NavIcon::Edit, muted, 16));
    m_copyEnv->setIcon(renderNavIcon(NavIcon::Terminal, muted, 16));
    m_copy->setIcon(renderNavIcon(NavIcon::Copy, onAccent, 16));
    m_copyIcon->setIcon(renderNavIcon(NavIcon::Copy, muted, 18));
    m_revealIcon->setIcon(renderNavIcon(m_shown ? NavIcon::EyeOff : NavIcon::Eye, muted, 18));
    const auto eye = renderNavIcon(NavIcon::Eye, muted, 18);
    const auto eyeOff = renderNavIcon(NavIcon::EyeOff, muted, 18);
    const auto copy = renderNavIcon(NavIcon::Copy, muted, 18);
    for (const auto& row : std::as_const(m_paymentRows)) {
        row.reveal->setIcon(row.shown ? eyeOff : eye);
        row.copy->setIcon(copy);
    }
}

void InspectorPane::setBlockMode(bool block, const QString& caption)
{
    m_block = block;
    m_secretCaption->setText(caption);
    m_sensitive->setVisible(block);
    m_revealText->setVisible(block);
    m_revealIcon->setVisible(!block);
    m_secretPanel->setFixedHeight(block ? BlockSecretHeight : RowSecretHeight);
    m_maskText = block ? QStringLiteral("%1\n%1\n%2").arg(QString(24, QChar(0x2022)), QString(14, QChar(0x2022)))
                       : QString(8, QChar(0x2022));
    wipeText(m_secret, m_maskText);
}

void InspectorPane::fillChips(const QStringList& chips)
{
    while (auto* item = m_chipGrid->takeAt(0)) {
        delete item->widget();
        delete item;
    }
    int index = 0;
    for (const auto& text : chips) {
        auto* chip = label(text, QStringLiteral("chip"));
        chip->setWordWrap(false);
        m_chipGrid->addWidget(chip, index / 2, index % 2, Qt::AlignLeft);
        ++index;
    }
}

void InspectorPane::fillHistory(const CatalogRecord& record, const QVector<Finding>& findings)
{
    while (auto* item = m_historyLayout->takeAt(0)) {
        delete item->widget();
        delete item;
    }
    m_historyPolicy->setText(policyText(record));
    if (record.history.isEmpty()) {
        m_historyLayout->addWidget(label(tr("No rotations recorded yet"), QStringLiteral("muted")));
    }
    for (const auto& entry : record.history) {
        const auto date = QDate::fromString(entry, Qt::ISODate);
        m_historyLayout->addWidget(label(date.isValid() ? formatDate(date) : entry, QStringLiteral("historyRow")));
    }
    for (const auto& finding : findings) {
        if (finding.record == record.id) {
            m_historyLayout->addWidget(label(findingText(finding), QStringLiteral("findingRow")));
        }
    }
    if (!record.review.isEmpty()) {
        m_historyLayout->addWidget(label(record.review, QStringLiteral("muted")));
    }
}

void InspectorPane::setSampleMode(bool sample)
{
    m_sample = sample;
}

void InspectorPane::setDarkMode(bool dark)
{
    m_dark = dark;
    refreshIcons();
}

void InspectorPane::showEmpty()
{
    mask();
    m_recordTitle->clear();
    m_envBadge->hide();
    m_protectionBadge->hide();
    m_rotatedAge->clear();
    m_userValue->clear();
    m_variableValue->clear();
    m_accountValue->clear();
    m_link->setText({});
    m_policy->clear();
    m_historyPolicy->clear();
    m_specAlgorithm->clear();
    m_specProtection->clear();
    m_specFile->clear();
    fillChips({});
    fillHistory(CatalogRecord{}, {});
    showPaymentSummary({}, {});
    m_notes->clear();
    m_status->clear();
    m_stack->setCurrentWidget(m_empty);
}

void InspectorPane::setEmptyText(const QString& text)
{
    m_empty->setText(text);
}

void InspectorPane::showRecord(const CatalogRecord& record, const QVector<Finding>& findings)
{
    mask();
    const bool payment = isPayment(record);
    {
        // The controller has already masked for this selection; do not report a second tab change.
        const QSignalBlocker blocker(m_tabs);
        m_tabs->setCurrentIndex(0);
        // Payment details are not rotated, and have no environment or tags.
        m_tabs->setTabVisible(1, !payment);
    }
    m_rotatedAge->setVisible(!payment);
    m_tagsCard->setVisible(!payment);
    m_policyCard->setVisible(!payment);
    m_stack->setCurrentWidget(m_content);
    m_recordTitle->setText(record.name);
    m_icon = recordIcon(record);
    m_envBadge->setText(record.environment);
    m_envBadge->setObjectName(isProductionEnvironment(record.environment) ? QStringLiteral("badgeWarn")
                                                                           : QStringLiteral("badge"));
    m_envBadge->setVisible(!record.environment.isEmpty());
    const bool independentTier = record.protection == tr("Independent vault");
    const auto protText = m_sample                ? record.protection
                          : record.payloadShared ? tr("Catalog password")
                          : record.hasPayload    ? tr("Own password")
                                                 : tr("Metadata only");
    m_protectionBadge->setText(protText);
    m_protectionBadge->setObjectName(record.hasPayload || m_sample ? QStringLiteral("badgeAccent")
                                                                   : QStringLiteral("badge"));
    m_protectionBadge->setVisible(!protText.isEmpty());
    repolish(m_envBadge);
    repolish(m_protectionBadge);
    m_rotatedAge->setText(rotatedAgeText(record, QDate::currentDate()));

    const bool hasValue = m_sample || (record.hasPayload && !record.payloadFile);
    bool canCopy = m_sample;
#ifdef VAULTWERK_ENABLE_PROTECTED_CLIPBOARD
    canCopy = m_sample || (record.hasPayload && !record.payloadFile
                           && QApplication::platformName() == QStringLiteral("windows"));
#endif
    // A payment item is revealed and copied field by field.
    m_copy->setVisible(canCopy && !payment);
    m_copyIcon->setVisible(canCopy);
    // Only a valid variable name and a single-value type make a `NAME=value` line.
    m_copyEnv->setVisible(canCopy && canCopyAsEnv(record.variable, record.type));

    // Fields card.
    const auto& type = itemType(record.type);
    setBlockMode(type.blockCaption != nullptr, type.blockCaption ? QObject::tr(type.blockCaption) : tr("Secret value"));
    m_userRow->setVisible(!record.username.isEmpty());
    m_userCaption->setText(record.username.contains(QLatin1Char('@')) ? tr("Email") : tr("Username"));
    m_userValue->setText(record.username);
    m_secretRow->setVisible(hasValue && !payment);
    showPaymentSummary(record, findings);
    // The countdown belongs to the secret row, or to the whole card of a payment item.
    if (payment) {
        static_cast<QVBoxLayout*>(m_fieldsCard->layout())->insertWidget(0, m_countdownBar);
    } else {
        m_secretRow->layout()->addWidget(m_countdownBar);
    }
    for (const auto& row : std::as_const(m_paymentRows)) {
        row.row->setVisible(hasValue && row.type == m_payment);
        row.copy->setVisible(canCopy);
    }
    m_variableRow->setVisible(!record.variable.isEmpty());
    m_variableValue->setText(record.variable);
    m_accountRow->setVisible(!record.account.isEmpty());
    m_accountValue->setText(record.account);
    const bool console = validConsoleUrl(record.consoleUrl);
    m_linkRow->setVisible(console);
    if (console) {
        const QUrl url(record.consoleUrl, QUrl::StrictMode);
        m_link->setText(url.host());
        m_link->setToolTip(record.consoleUrl);
    }
    m_otpRow->hide();
    wipeText(m_otpCode);
    updateRowDividers();
    m_linksCard->hide();

    // SSH and certificate spec cards.
    m_specGrid->setVisible(type.specCards);
    const auto protection = m_sample                ? record.protection
                            : record.payloadShared ? tr("Standard: shared vault, opens with the catalog password")
                            : record.hasPayload && independentTier
                                ? tr("Independent vault: own file and password")
                            : record.hasPayload ? tr("Separate file with its own password")
                            : independentTier   ? tr("Metadata only (Independent vault tier)")
                                                : tr("Metadata only (Standard tier)");
    m_specAlgorithm->setText(record.algorithm.isEmpty() ? tr("Not recorded") : record.algorithm);
    m_specProtection->setText(protection);
    m_specFile->setText(record.payloadShared  ? tr("Shared vault")
                        : !record.hasPayload ? tr("No value stored")
                        : record.payloadId.isNull()
                            ? tr("Credential file")
                            : record.payloadId.toString(QUuid::WithoutBraces) + QStringLiteral(".kdbx"));

    // Metadata cards.
    QStringList chips;
    const auto addChip = [&chips](const QString& text) {
        if (!text.isEmpty() && !chips.contains(text)) {
            chips.append(text);
        }
    };
    addChip(record.type);
    addChip(record.service);
    addChip(record.environment);
    for (const auto& project : record.projects) {
        addChip(project);
    }
    for (const auto& app : record.apps) {
        addChip(app);
    }
    fillChips(chips);
    m_policy->setText(policyText(record));

    // Actions.
    m_export->setVisible(!m_sample && record.hasPayload && (record.payloadFile || !record.originalName.isEmpty()));
    // Whether any are stored is only known once the value's vault is open.
    m_previous->setVisible(!m_sample && record.isAccount && record.hasPayload && !record.payloadFile);
    m_delete->setVisible(!m_sample);

    fillHistory(record, findings);
    m_notes->setText(record.notes.isEmpty() ? tr("No notes for this credential.") : record.notes);
    refreshIcons();
}

void InspectorPane::setLinks(bool account, const QVector<LinkedRecord>& links, bool editable)
{
    // A row's button may be the one that led here, so the old rows are deleted later.
    while (auto* item = m_linksLayout->takeAt(0)) {
        if (auto* row = item->widget()) {
            row->hide();
            row->deleteLater();
        }
        delete item;
    }
    // One row: an optional caption over the text, and the buttons on the right.
    const auto addLink = [this](const QString& caption, const QString& text, const QString& role) {
        auto* row = new QWidget();
        row->setObjectName(QStringLiteral("chipHost"));
        auto* layout = new QHBoxLayout(row);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(8);
        auto* texts = new QVBoxLayout();
        texts->setSpacing(2);
        if (!caption.isEmpty()) {
            texts->addWidget(label(caption, QStringLiteral("fieldCaption")));
        }
        texts->addWidget(label(text, role));
        layout->addLayout(texts, 1);
        m_linksLayout->addWidget(row);
        return layout;
    };
    const auto addButton = [](QHBoxLayout* layout, const QString& text, const QString& accessibleName) {
        auto* button = new QPushButton(text);
        button->setAccessibleName(accessibleName);
        layout->addWidget(button, 0, Qt::AlignVCenter);
        return button;
    };
    const auto addLinked = [&](const LinkedRecord& link, const QString& caption, const QString& text) {
        auto* layout = addLink(caption, text, QStringLiteral("fieldValue"));
        auto* open = addButton(layout, tr("Open"), tr("Open %1").arg(link.name));
        connect(open, &QPushButton::clicked, this, [this, id = link.id] { emit openLinkedRequested(id); });
        if (editable) {
            auto* unlink = addButton(layout, tr("Unlink"), tr("Unlink %1").arg(link.name));
            connect(unlink, &QPushButton::clicked, this, [this, id = link.id] { emit unlinkRequested(id); });
        }
    };
    if (account) {
        for (const auto kind : {LinkKind::Seed, LinkKind::Codes}) {
            const bool seed = kind == LinkKind::Seed;
            const auto caption = seed ? tr("2FA seed") : tr("Recovery codes");
            bool any = false;
            for (const auto& link : links) {
                if (link.kind == kind) {
                    addLinked(link, caption, link.name);
                    any = true;
                }
            }
            if (any) {
                continue;
            }
            // Two buttons beside the text would not fit a narrow pane: they go below it.
            addLink({}, tr("%1: none linked").arg(caption), QStringLiteral("fieldValue"));
            if (editable) {
                auto* row = new QWidget();
                row->setObjectName(QStringLiteral("chipHost"));
                auto* layout = new QHBoxLayout(row);
                layout->setContentsMargins(0, 0, 0, 0);
                layout->setSpacing(8);
                m_linksLayout->addWidget(row);
                auto* choose = addButton(layout, tr("Choose existing"),
                                         seed ? tr("Choose existing 2FA seed") : tr("Choose existing recovery codes"));
                connect(choose, &QPushButton::clicked, this, [this, kind] { emit chooseLinkedRequested(kind); });
                auto* create = addButton(layout, tr("Create new"),
                                         seed ? tr("Create new 2FA seed") : tr("Create new recovery codes"));
                connect(create, &QPushButton::clicked, this, [this, kind] { emit createLinkedRequested(kind); });
                layout->addStretch(1);
            }
        }
    } else if (links.isEmpty()) {
        auto* layout = addLink({}, tr("Not linked to a login"), QStringLiteral("muted"));
        if (editable) {
            connect(addButton(layout, tr("Link to login"), tr("Link to login")), &QPushButton::clicked, this,
                    &InspectorPane::linkToLoginRequested);
        }
    } else {
        for (const auto& link : links) {
            addLinked(link, {}, tr("Linked to %1").arg(link.name));
        }
    }
    m_linksCard->show();
}

void InspectorPane::setRevealed(const QString& value)
{
    m_secret->setText(value);
    m_shown = true;
    m_revealText->setText(tr("Hide key"));
    m_revealText->setAccessibleName(tr("Hide"));
    m_revealIcon->setAccessibleName(tr("Hide"));
    m_revealIcon->setToolTip(tr("Hide"));
    refreshIcons();
}

void InspectorPane::setOtpText(const QString& text)
{
    wipeText(m_otpCode, text);
    m_otpRow->setVisible(!text.isEmpty());
    updateRowDividers();
}

void InspectorPane::mask()
{
    stopCountdown();
    // The label holds the only reference to a revealed value, so this overwrites that buffer in place.
    wipeText(m_secret, m_maskText);
    // Every row, as "Not set" also goes when the item closes.
    for (auto& row : m_paymentRows) {
        hidePaymentRow(row);
        row.reveal->setEnabled(true);
        row.copy->setEnabled(true);
    }
    wipeText(m_otpCode);
    m_otpRow->hide();
    m_shown = false;
    m_revealText->setText(tr("Reveal key"));
    m_revealText->setAccessibleName(tr("Reveal"));
    m_revealIcon->setAccessibleName(tr("Reveal"));
    m_revealIcon->setToolTip(tr("Reveal"));
    refreshIcons();
    updateRowDividers();
}

void InspectorPane::setStatus(const QString& text)
{
    m_status->setText(text);
}

void InspectorPane::startCountdown(int durationMs)
{
    stopCountdown();
    m_countdownBar->setRange(0, 1000);
    m_countdownBar->setValue(1000);
    m_countdownBar->setVisible(true);
    if (!animationsEnabled()) {
        return;
    }
    m_countdownAnim = new QVariantAnimation(this);
    m_countdownAnim->setDuration(durationMs);
    m_countdownAnim->setStartValue(1000);
    m_countdownAnim->setEndValue(0);
    connect(m_countdownAnim, &QVariantAnimation::valueChanged, this, [this](const QVariant& value) {
        m_countdownBar->setValue(value.toInt());
    });
    connect(m_countdownAnim, &QVariantAnimation::finished, this, [this] { m_countdownBar->setVisible(false); });
    m_countdownAnim->start();
}

void InspectorPane::stopCountdown()
{
    if (m_countdownAnim) {
        m_countdownAnim->stop();
        m_countdownAnim->deleteLater();
        m_countdownAnim = nullptr;
    }
    m_countdownBar->setVisible(false);
}

void InspectorPane::showRotationTab()
{
    m_tabs->setCurrentIndex(1);
    m_tabs->setFocus();
}
} // namespace ProjectVault
