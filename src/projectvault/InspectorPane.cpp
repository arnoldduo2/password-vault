/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "InspectorPane.h"

#include "EnvLine.h"
#include "ItemListPane.h"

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

void repolish(QWidget* widget)
{
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
}

bool isType(const CatalogRecord& record, const char* type)
{
    return record.type.compare(QLatin1String(type), Qt::CaseInsensitive) == 0;
}

// Types whose value is a multi-line block (JSON, env file, key or certificate text).
bool isBlockType(const CatalogRecord& record)
{
    return isType(record, "SSH private key") || isType(record, "Certificate") || isType(record, "Config (JSON)")
           || isType(record, "Env file");
}

// Types shown with the Algorithm / Protection / File name cards.
bool isSpecType(const CatalogRecord& record)
{
    return isType(record, "SSH private key") || isType(record, "Certificate") || isType(record, "Encryption key");
}

QString blockCaption(const CatalogRecord& record)
{
    if (isType(record, "SSH private key")) {
        return QObject::tr("Private key (PEM)");
    }
    if (isType(record, "Certificate")) {
        return QObject::tr("Certificate");
    }
    if (isType(record, "Config (JSON)")) {
        return QObject::tr("Configuration");
    }
    return QObject::tr("Environment variables");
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
    actions->addWidget(m_export);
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
    m_notes->clear();
    m_status->clear();
    m_stack->setCurrentWidget(m_empty);
}

void InspectorPane::showRecord(const CatalogRecord& record, const QVector<Finding>& findings)
{
    mask();
    {
        // The controller has already masked for this selection; do not report a second tab change.
        const QSignalBlocker blocker(m_tabs);
        m_tabs->setCurrentIndex(0);
    }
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
    m_copy->setVisible(canCopy);
    m_copyIcon->setVisible(canCopy);
    // Only a valid variable name and a single-value type make a `NAME=value` line.
    m_copyEnv->setVisible(canCopy && canCopyAsEnv(record.variable, record.type));

    // Fields card.
    const bool block = isBlockType(record);
    setBlockMode(block, block ? blockCaption(record) : tr("Secret value"));
    m_userRow->setVisible(!record.username.isEmpty());
    m_userCaption->setText(record.username.contains(QLatin1Char('@')) ? tr("Email") : tr("Username"));
    m_userValue->setText(record.username);
    m_secretRow->setVisible(hasValue);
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
    m_specGrid->setVisible(isSpecType(record));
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
