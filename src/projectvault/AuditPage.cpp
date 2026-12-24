/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "AuditPage.h"
#include "ElidedLabel.h"
#include "PaymentData.h"

#include <QButtonGroup>
#include <QFrame>
#include <QHBoxLayout>
#include <QHash>
#include <QLabel>
#include <QPushButton>
#include <QScrollArea>
#include <QSet>
#include <QVBoxLayout>

#include <algorithm>

namespace ProjectVault
{
namespace
{
QLabel* plainLabel(const QString& text, const QString& role)
{
    auto* label = new QLabel(text);
    label->setObjectName(role);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    return label;
}

QString dayCount(int days)
{
    return days == 1 ? QObject::tr("1 day") : QObject::tr("%1 days").arg(days);
}

// Same card as the Overview page (QFrame#metricCard), so both pages read as one system.
QFrame* metricCard(const QString& title, const QString& value, const QString& detail, bool wide = false)
{
    auto* card = new QFrame();
    card->setObjectName(QStringLiteral("metricCard"));
    card->setAccessibleName(title);
    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(4);
    layout->addWidget(plainLabel(title, QStringLiteral("metricTitle")));
    auto* valueLabel = plainLabel(value, QStringLiteral("metricValue"));
    valueLabel->setProperty("wide", wide);
    layout->addWidget(valueLabel);
    if (!detail.isEmpty()) {
        layout->addWidget(plainLabel(detail, QStringLiteral("metricDetail")));
    }
    layout->addStretch(1);
    return card;
}

bool inTab(FindingKind kind, AuditPage::Tab tab)
{
    switch (tab) {
    case AuditPage::Tab::All:
        return true;
    case AuditPage::Tab::Rotation:
        return kind == FindingKind::RotationOverdue || kind == FindingKind::RotationSoon;
    case AuditPage::Tab::Reused:
        return kind == FindingKind::Reused;
    case AuditPage::Tab::NoTwoFactor:
        return kind == FindingKind::NoTwoFactor;
    case AuditPage::Tab::Cards:
        return kind == FindingKind::CardExpired || kind == FindingKind::CardExpiresSoon;
    }
    return false;
}

int rank(FindingKind kind)
{
    switch (kind) {
    case FindingKind::RotationOverdue:
        return 0;
    case FindingKind::CardExpired:
        return 1;
    case FindingKind::Reused:
        return 2;
    case FindingKind::NoTwoFactor:
        return 3;
    case FindingKind::RotationSoon:
        return 4;
    case FindingKind::CardExpiresSoon:
        return 5;
    }
    return 6;
}

QString kindName(FindingKind kind)
{
    switch (kind) {
    case FindingKind::RotationOverdue:
        return QStringLiteral("overdue");
    case FindingKind::RotationSoon:
        return QStringLiteral("soon");
    case FindingKind::Reused:
        return QStringLiteral("reused");
    case FindingKind::NoTwoFactor:
        return QStringLiteral("noTwoFactor");
    case FindingKind::CardExpired:
        return QStringLiteral("cardExpired");
    case FindingKind::CardExpiresSoon:
        return QStringLiteral("cardSoon");
    }
    return {};
}
} // namespace

AuditPage::AuditPage(QWidget* parent)
    : QWidget(parent)
{
    setObjectName(QStringLiteral("auditPage"));
    setAttribute(Qt::WA_StyledBackground, true);
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->setSpacing(0);
    auto* scroll = new QScrollArea();
    scroll->setObjectName(QStringLiteral("auditScroll"));
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    auto* body = new QWidget();
    body->setObjectName(QStringLiteral("auditBody"));
    m_bodyLayout = new QVBoxLayout(body);
    m_bodyLayout->setContentsMargins(32, 32, 32, 32);
    m_bodyLayout->setSpacing(16);

    // Header: title and subtitle on the left, Run audit on the right.
    auto* header = new QHBoxLayout();
    header->setSpacing(16);
    auto* titles = new QVBoxLayout();
    titles->setSpacing(4);
    titles->addWidget(plainLabel(tr("Security audit"), QStringLiteral("heading")));
    titles->addWidget(plainLabel(tr("Rotation, card expiry and 2FA come from catalog details. Run audit compares Standard account "
                                     "passwords in memory and shows only names."),
                                 QStringLiteral("muted")));
    header->addLayout(titles, 1);
    m_run = new QPushButton(tr("Run audit"));
    m_run->setObjectName(QStringLiteral("primary"));
    m_run->setAccessibleName(tr("Run audit"));
    m_run->setToolTip(tr("Asks for the catalog password (and Authenticator code) once"));
    m_run->setCursor(Qt::PointingHandCursor);
    connect(m_run, &QPushButton::clicked, this, &AuditPage::runRequested);
    header->addWidget(m_run, 0, Qt::AlignTop);
    m_bodyLayout->addLayout(header);

    m_status = plainLabel({}, QStringLiteral("auditStatus"));
    m_status->setVisible(false);
    m_bodyLayout->addWidget(m_status);

    scroll->setWidget(body);
    outer->addWidget(scroll);
    rebuild();
}

QPushButton* AuditPage::runButton() const
{
    return m_run;
}

void AuditPage::setStatus(const QString& text)
{
    m_status->setText(text);
    m_status->setVisible(!text.isEmpty());
}

void AuditPage::setTab(Tab tab)
{
    if (tab != m_tab) {
        m_tab = tab;
        rebuild();
    }
}

void AuditPage::clear()
{
    m_records.clear();
    m_findings.clear();
    m_checked = false;
    m_tab = Tab::All;
    setStatus({});
    rebuild();
}

void AuditPage::refresh(const QVector<CatalogRecord>& records, const QVector<Finding>& findings, bool passwordsChecked)
{
    m_records = records;
    m_findings = findings;
    m_checked = passwordsChecked;
    rebuild();
}

void AuditPage::rebuild()
{
    bool tabFocused = false;
    if (m_content) {
        tabFocused = m_content->isAncestorOf(focusWidget());
        m_bodyLayout->removeWidget(m_content);
        // Detached now so no stale record name stays reachable; deleted later because a click may be on the stack.
        m_content->hide();
        m_content->setParent(nullptr);
        m_content->deleteLater();
        m_content = nullptr;
        m_tabs = nullptr;
    }
    m_content = new QWidget();
    m_content->setObjectName(QStringLiteral("auditContent"));
    auto* layout = new QVBoxLayout(m_content);
    layout->setContentsMargins(0, 8, 0, 0);
    layout->setSpacing(16);

    QHash<QUuid, const CatalogRecord*> byId;
    for (const CatalogRecord& record : m_records) {
        byId.insert(record.id, &record);
    }
    QSet<QUuid> flagged;
    int reused = 0;
    int rotation = 0;
    int noTwoFactor = 0;
    int cards = 0;
    for (const Finding& finding : m_findings) {
        flagged.insert(finding.record);
        reused += finding.kind == FindingKind::Reused ? 1 : 0;
        rotation += inTab(finding.kind, Tab::Rotation) ? 1 : 0;
        noTwoFactor += finding.kind == FindingKind::NoTwoFactor ? 1 : 0;
        cards += inTab(finding.kind, Tab::Cards) ? 1 : 0;
    }

    // Metric cards.
    auto* metrics = new QHBoxLayout();
    metrics->setSpacing(16);
    metrics->addWidget(metricCard(tr("Health score"), tr("%1%").arg(healthScore(m_records, m_findings)),
                                  tr("Items without findings")),
                       1);
    const int attention = static_cast<int>(flagged.size());
    metrics->addWidget(metricCard(tr("Needs attention"), QString::number(attention),
                                  attention == 0   ? tr("Nothing needs attention")
                                  : attention == 1 ? tr("Findings across 1 item")
                                                   : tr("Findings across %1 items").arg(attention)),
                       1);
    if (m_checked) {
        metrics->addWidget(metricCard(tr("Reused passwords"), QString::number(reused),
                                      reused == 0   ? tr("No reused passwords")
                                      : reused == 1 ? tr("1 account shares a password")
                                                    : tr("%1 accounts share a password").arg(reused)),
                           1);
    } else {
        metrics->addWidget(metricCard(tr("Reused passwords"), tr("Run audit to check"),
                                      tr("Compares Standard account passwords"), true),
                           1);
    }
    layout->addLayout(metrics);

    // Tabs.
    auto* tabRow = new QHBoxLayout();
    tabRow->setSpacing(8);
    m_tabs = new QButtonGroup(m_content);
    m_tabs->setExclusive(true);
    const auto addTab = [&](Tab tab, const QString& name, int count) {
        auto* button = new QPushButton(count < 0 ? name : tr("%1 (%2)").arg(name).arg(count));
        button->setObjectName(QStringLiteral("auditTab"));
        button->setCheckable(true);
        button->setChecked(tab == m_tab);
        button->setCursor(Qt::PointingHandCursor);
        button->setAccessibleName(name);
        button->setProperty("tab", static_cast<int>(tab));
        button->setProperty("count", count);
        m_tabs->addButton(button);
        connect(button, &QPushButton::clicked, this, [this, tab] { setTab(tab); });
        tabRow->addWidget(button);
    };
    addTab(Tab::All, tr("All"), static_cast<int>(m_findings.size()));
    addTab(Tab::Rotation, tr("Rotation"), rotation);
    addTab(Tab::Reused, tr("Reused passwords"), m_checked ? reused : -1);
    addTab(Tab::NoTwoFactor, tr("No 2FA"), noTwoFactor);
    addTab(Tab::Cards, tr("Cards"), cards);
    tabRow->addStretch(1);
    layout->addLayout(tabRow);

    // Finding rows for the selected tab, most urgent first.
    auto* list = new QFrame();
    list->setObjectName(QStringLiteral("auditList"));
    auto* rows = new QVBoxLayout(list);
    rows->setContentsMargins(8, 8, 8, 8);
    rows->setSpacing(2);
    QVector<const Finding*> shown;
    for (const Finding& finding : m_findings) {
        if (inTab(finding.kind, m_tab) && byId.contains(finding.record)) {
            shown.append(&finding);
        }
    }
    std::stable_sort(shown.begin(), shown.end(), [&byId](const Finding* a, const Finding* b) {
        if (rank(a->kind) != rank(b->kind)) {
            return rank(a->kind) < rank(b->kind);
        }
        if (a->days != b->days) {
            const bool past = a->kind == FindingKind::RotationOverdue || a->kind == FindingKind::CardExpired;
            return past ? a->days > b->days : a->days < b->days;
        }
        return byId.value(a->record)->name.compare(byId.value(b->record)->name, Qt::CaseInsensitive) < 0;
    });
    if (shown.isEmpty()) {
        const bool unchecked = m_tab == Tab::Reused && !m_checked;
        auto* empty = plainLabel(unchecked ? tr("Run audit to compare Standard account passwords. Only names are shown.")
                                           : tr("No findings here."),
                                 QStringLiteral("auditEmpty"));
        empty->setAlignment(Qt::AlignHCenter);
        rows->addWidget(empty);
    }
    for (const Finding* finding : std::as_const(shown)) {
        const CatalogRecord& record = *byId.value(finding->record);
        const QUuid id = record.id;
        QString detail;
        QString action;
        switch (finding->kind) {
        case FindingKind::RotationOverdue:
            detail = finding->days == 0 ? tr("Due today") : tr("Overdue by %1").arg(dayCount(finding->days));
            action = tr("Rotate key");
            break;
        case FindingKind::RotationSoon:
            detail = tr("Due in %1").arg(dayCount(finding->days));
            action = tr("Rotate key");
            break;
        case FindingKind::Reused: {
            QStringList names;
            for (const QUuid& other : finding->others) {
                if (const auto* match = byId.value(other)) {
                    names.append(match->name);
                }
            }
            detail = names.isEmpty() ? tr("Same password as another account")
                                     : tr("Same password as %1").arg(names.join(QStringLiteral(", ")));
            action = tr("Generate unique");
            break;
        }
        case FindingKind::NoTwoFactor:
            detail = tr("No 2FA");
            action = tr("Add 2FA");
            break;
        case FindingKind::CardExpired:
            detail = tr("Card expired: last valid month %1").arg(displayExpiry(record.expires));
            action = tr("Open card");
            break;
        case FindingKind::CardExpiresSoon:
            detail = tr("Card expires soon: last valid month %1").arg(displayExpiry(record.expires));
            action = tr("Open card");
            break;
        }

        auto* row = new QFrame();
        row->setObjectName(QStringLiteral("auditRow"));
        row->setProperty("kind", kindName(finding->kind));
        row->setProperty("first", finding == shown.first());
        auto* inner = new QHBoxLayout(row);
        inner->setContentsMargins(8, 6, 8, 6);
        inner->setSpacing(12);
        auto* open = new QPushButton();
        open->setObjectName(QStringLiteral("auditRowName"));
        open->setAccessibleName(record.name);
        open->setToolTip(tr("Open %1").arg(record.name));
        open->setCursor(Qt::PointingHandCursor);
        auto* openLayout = new QHBoxLayout(open);
        openLayout->setContentsMargins(4, 0, 4, 0);
        auto* name = new ElidedLabel(QStringLiteral("auditRowNameText"));
        name->setFullText(record.name);
        name->setAttribute(Qt::WA_TransparentForMouseEvents);
        openLayout->addWidget(name);
        connect(open, &QPushButton::clicked, this, [this, id] { emit openRecord(id); });
        auto* what = new ElidedLabel(QStringLiteral("auditRowDetail"));
        what->setFullText(detail);
        const bool high = finding->kind == FindingKind::RotationOverdue || finding->kind == FindingKind::CardExpired;
        const bool low = finding->kind == FindingKind::RotationSoon || finding->kind == FindingKind::CardExpiresSoon;
        what->setProperty("severity", high  ? QStringLiteral("high")
                                      : low ? QStringLiteral("low")
                                            : QStringLiteral("medium"));
        auto* button = new QPushButton(action);
        button->setObjectName(QStringLiteral("auditAction"));
        button->setAccessibleDescription(record.name);
        button->setCursor(Qt::PointingHandCursor);
        const FindingKind kind = finding->kind;
        connect(button, &QPushButton::clicked, this, [this, id, kind] {
            if (kind == FindingKind::Reused) {
                emit generateUnique(id);
            } else if (kind == FindingKind::NoTwoFactor) {
                emit addTwoFactor(id);
            } else if (kind == FindingKind::CardExpired || kind == FindingKind::CardExpiresSoon) {
                emit openRecord(id);
            } else {
                emit rotate(id);
            }
        });
        inner->addWidget(open, 2);
        inner->addWidget(what, 3);
        inner->addWidget(button);
        rows->addWidget(row);
    }
    layout->addWidget(list);

    // Independent-tier accounts keep their own password: the audit never opens them.
    if (m_checked) {
        int independent = 0;
        for (const CatalogRecord& record : m_records) {
            independent += record.isAccount && record.hasPayload && !record.payloadShared ? 1 : 0;
        }
        if (independent > 0) {
            layout->addWidget(plainLabel(independent == 1 ? tr("1 Independent record not checked")
                                                          : tr("%1 Independent records not checked").arg(independent),
                                         QStringLiteral("auditNote")));
        }
    }
    layout->addStretch(1);
    m_bodyLayout->addWidget(m_content, 1);
    // Shown now rather than on the next event loop pass, so the page is complete as soon as refresh() returns.
    m_content->show();
    if (tabFocused) {
        if (auto* checked = m_tabs->checkedButton()) {
            checked->setFocus();
        }
    }
}
} // namespace ProjectVault
