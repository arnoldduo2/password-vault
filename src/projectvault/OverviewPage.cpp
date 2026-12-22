/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "OverviewPage.h"
#include "ElidedLabel.h"
#include "ItemTypes.h"

#include <QDate>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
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
constexpr int ListLimit = 5;
constexpr int TileColumns = 4;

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

bool isLinkedSeed(const CatalogRecord& record)
{
    return !record.linkedId.isNull() && itemType(record.type).link == LinkKind::Seed;
}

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

struct Tile
{
    Category category;
    NavIcon icon;
    QString name;
};

QVector<Tile> tiles()
{
    return {{Category::Logins, NavIcon::Login, QObject::tr("Logins")},
            {Category::ApiKeys, NavIcon::ApiKey, QObject::tr("API keys")},
            {Category::SshCerts, NavIcon::SshCert, QObject::tr("SSH & certs")},
            {Category::EnvBundles, NavIcon::EnvBundle, QObject::tr("Env bundles")},
            {Category::RecoveryCodes, NavIcon::RecoveryCodes, QObject::tr("Recovery codes")},
            {Category::Notes, NavIcon::SecureNote, QObject::tr("Secure notes")},
            {Category::Payments, NavIcon::Payment, QObject::tr("Payments")}};
}
} // namespace

OverviewPage::OverviewPage(QWidget* parent)
    : QWidget(parent)
{
    setObjectName(QStringLiteral("overviewPage"));
    setAttribute(Qt::WA_StyledBackground, true);
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->setSpacing(0);
    auto* scroll = new QScrollArea();
    scroll->setObjectName(QStringLiteral("overviewScroll"));
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_body = new QWidget();
    m_body->setObjectName(QStringLiteral("overviewBody"));
    m_bodyLayout = new QVBoxLayout(m_body);
    m_bodyLayout->setContentsMargins(32, 32, 32, 32);
    m_bodyLayout->setSpacing(0);
    scroll->setWidget(m_body);
    outer->addWidget(scroll);
}

void OverviewPage::clear()
{
    m_icons.clear();
    if (m_content) {
        m_bodyLayout->removeWidget(m_content);
        // Detached now so no stale record name stays reachable; deleted later because a click may be on the stack.
        m_content->hide();
        m_content->setParent(nullptr);
        m_content->deleteLater();
        m_content = nullptr;
    }
}

void OverviewPage::refresh(const QVector<CatalogRecord>& records, const NavCounts& counts, const QVector<Finding>& findings)
{
    clear();
    m_content = new QWidget();
    m_content->setObjectName(QStringLiteral("overviewContent"));
    auto* layout = new QVBoxLayout(m_content);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(24);

    auto* header = new QVBoxLayout();
    header->setSpacing(4);
    header->addWidget(plainLabel(tr("Overview"), QStringLiteral("heading")));
    header->addWidget(plainLabel(tr("A summary of your vault"), QStringLiteral("muted")));
    layout->addLayout(header);

    if (records.isEmpty()) {
        auto* empty = new QFrame();
        empty->setObjectName(QStringLiteral("overviewEmpty"));
        auto* emptyLayout = new QVBoxLayout(empty);
        emptyLayout->setContentsMargins(32, 32, 32, 32);
        emptyLayout->setSpacing(12);
        auto* title = plainLabel(tr("Your vault is empty"), QStringLiteral("overviewEmptyTitle"));
        title->setAlignment(Qt::AlignHCenter);
        auto* text = plainLabel(tr("Add your first login or developer secret to get started."), QStringLiteral("muted"));
        text->setAlignment(Qt::AlignHCenter);
        auto* add = new QPushButton(tr("New secret"));
        add->setObjectName(QStringLiteral("primary"));
        add->setAccessibleName(tr("New secret"));
        add->setCursor(Qt::PointingHandCursor);
        connect(add, &QPushButton::clicked, this, &OverviewPage::newSecretRequested);
        emptyLayout->addWidget(title);
        emptyLayout->addWidget(text);
        emptyLayout->addWidget(add, 0, Qt::AlignHCenter);
        auto* import = new QPushButton(tr("Import passwords"));
        import->setObjectName(QStringLiteral("overviewImport"));
        import->setCursor(Qt::PointingHandCursor);
        connect(import, &QPushButton::clicked, this, &OverviewPage::importRequested);
        emptyLayout->addWidget(import, 0, Qt::AlignHCenter);
        layout->addWidget(empty);
        layout->addStretch(1);
        m_bodyLayout->addWidget(m_content);
        return;
    }

    // Metric cards.
    QSet<QUuid> flagged;
    for (const Finding& finding : findings) {
        flagged.insert(finding.record);
    }
    int accounts = 0;
    int withTwoFactor = 0;
    for (const CatalogRecord& record : records) {
        if (!record.isAccount) {
            continue;
        }
        ++accounts;
        const bool seeded = std::any_of(records.cbegin(), records.cend(), [&record](const CatalogRecord& other) {
            return other.linkedId == record.id && other.hasPayload && itemType(other.type).link == LinkKind::Seed;
        });
        withTwoFactor += seeded ? 1 : 0;
    }
    auto* metrics = new QHBoxLayout();
    metrics->setSpacing(16);
    metrics->addWidget(metricCard(tr("Health score"), tr("%1%").arg(healthScore(records, findings)),
                                  tr("Items without findings")),
                       1);
    metrics->addWidget(metricCard(tr("Needs attention"), QString::number(flagged.size()),
                                  findings.isEmpty() ? tr("Nothing needs attention")
                                                     : (flagged.size() == 1 ? tr("Findings across 1 item")
                                                                     : tr("Findings across %1 items").arg(flagged.size()))),
                       1);
    metrics->addWidget(metricCard(tr("Accounts with 2FA"),
                                  accounts == 0 ? tr("No accounts yet")
                                                : tr("%1 / %2 accounts with 2FA").arg(withTwoFactor).arg(accounts),
                                  {}, true),
                       1);
    layout->addLayout(metrics);

    // Category tiles.
    auto* tileTitle = plainLabel(tr("Vaults"), QStringLiteral("overviewSectionTitle"));
    layout->addWidget(tileTitle);
    // Two rows: seven tiles side by side cut their names in a small window.
    auto* tileGrid = new QGridLayout();
    tileGrid->setSpacing(12);
    for (int column = 0; column < TileColumns; ++column) {
        tileGrid->setColumnStretch(column, 1);
    }
    for (const Tile& tile : tiles()) {
        auto* button = new QPushButton();
        button->setObjectName(QStringLiteral("categoryTile"));
        button->setAccessibleName(tile.name);
        button->setProperty("category", static_cast<int>(tile.category));
        button->setCursor(Qt::PointingHandCursor);
        auto* inner = new QVBoxLayout(button);
        inner->setContentsMargins(16, 12, 16, 12);
        inner->setSpacing(4);
        auto* icon = new QLabel();
        icon->setObjectName(QStringLiteral("tileIcon"));
        icon->setFixedSize(20, 20);
        icon->setAttribute(Qt::WA_TransparentForMouseEvents);
        m_icons.append({icon, tile.icon});
        auto* name = new ElidedLabel(QStringLiteral("tileName"));
        name->setFullText(tile.name);
        name->setAttribute(Qt::WA_TransparentForMouseEvents);
        auto* count = new QLabel(QString::number(counts.categories.value(tile.category, 0)));
        count->setObjectName(QStringLiteral("tileCount"));
        count->setAttribute(Qt::WA_TransparentForMouseEvents);
        inner->addWidget(icon);
        inner->addWidget(name);
        inner->addWidget(count);
        NavSelection selection;
        selection.page = Page::List;
        selection.category = tile.category;
        connect(button, &QPushButton::clicked, this, [this, selection] { emit navigate(selection); });
        const int index = tileGrid->count();
        tileGrid->addWidget(button, index / TileColumns, index % TileColumns);
    }
    layout->addLayout(tileGrid);

    // Row lists.
    const auto section = [this](const QString& title, const QString& emptyText,
                                const QVector<std::pair<const CatalogRecord*, QString>>& rows,
                                const QVector<bool>& overdue) {
        auto* frame = new QFrame();
        frame->setObjectName(QStringLiteral("overviewSection"));
        auto* box = new QVBoxLayout(frame);
        box->setContentsMargins(16, 16, 16, 16);
        box->setSpacing(4);
        box->addWidget(plainLabel(title, QStringLiteral("overviewSectionTitle")));
        if (rows.isEmpty()) {
            box->addWidget(plainLabel(emptyText, QStringLiteral("overviewEmptyRow")));
        }
        for (qsizetype i = 0; i < rows.size(); ++i) {
            const auto id = rows[i].first->id;
            auto* row = new QPushButton();
            row->setObjectName(QStringLiteral("overviewRow"));
            row->setCursor(Qt::PointingHandCursor);
            row->setAccessibleName(QStringLiteral("%1, %2").arg(rows[i].first->name, rows[i].second));
            auto* inner = new QHBoxLayout(row);
            inner->setContentsMargins(8, 6, 8, 6);
            inner->setSpacing(12);
            auto* name = new ElidedLabel(QStringLiteral("overviewRowName"));
            name->setFullText(rows[i].first->name);
            name->setAttribute(Qt::WA_TransparentForMouseEvents);
            auto* detail = new QLabel(rows[i].second);
            detail->setObjectName(QStringLiteral("overviewRowDetail"));
            detail->setProperty("overdue", overdue.value(i, false));
            detail->setAttribute(Qt::WA_TransparentForMouseEvents);
            inner->addWidget(name, 1);
            inner->addWidget(detail);
            connect(row, &QPushButton::clicked, this, [this, id] { emit openRecord(id); });
            box->addWidget(row);
        }
        return frame;
    };

    const auto today = QDate::currentDate();
    QVector<const CatalogRecord*> due;
    for (const CatalogRecord& record : records) {
        if (!record.isAccount && !isLinkedSeed(record) && nextDue(record).isValid()) {
            due.append(&record);
        }
    }
    std::stable_sort(due.begin(), due.end(), [](const CatalogRecord* a, const CatalogRecord* b) {
        const auto left = nextDue(*a);
        const auto right = nextDue(*b);
        return left != right ? left < right : a->name.compare(b->name, Qt::CaseInsensitive) < 0;
    });
    if (due.size() > ListLimit) {
        due.resize(ListLimit);
    }
    QVector<std::pair<const CatalogRecord*, QString>> dueRows;
    QVector<bool> dueOverdue;
    for (const CatalogRecord* record : due) {
        const int remaining = static_cast<int>(today.daysTo(nextDue(*record)));
        dueRows.append({record,
                        remaining < 0 ? tr("Overdue by %1").arg(dayCount(-remaining))
                        : remaining == 0 ? tr("Due today")
                                         : tr("Due in %1").arg(dayCount(remaining))});
        dueOverdue.append(remaining < 0);
    }

    QVector<const CatalogRecord*> recent;
    for (const CatalogRecord& record : records) {
        if (!isLinkedSeed(record) && QDate::fromString(record.updated, Qt::ISODate).isValid()) {
            recent.append(&record);
        }
    }
    std::stable_sort(recent.begin(), recent.end(), [](const CatalogRecord* a, const CatalogRecord* b) {
        const auto left = QDate::fromString(a->updated, Qt::ISODate);
        const auto right = QDate::fromString(b->updated, Qt::ISODate);
        return left != right ? left > right : a->name.compare(b->name, Qt::CaseInsensitive) < 0;
    });
    if (recent.size() > ListLimit) {
        recent.resize(ListLimit);
    }
    QVector<std::pair<const CatalogRecord*, QString>> recentRows;
    for (const CatalogRecord* record : recent) {
        recentRows.append({record, tr("Updated %1").arg(record->updated)});
    }

    auto* lists = new QHBoxLayout();
    lists->setSpacing(16);
    auto* dueSection = section(tr("Due for rotation"), tr("Nothing due"), dueRows, dueOverdue);
    dueSection->setObjectName(QStringLiteral("overviewSection"));
    dueSection->setProperty("kind", QStringLiteral("due"));
    auto* recentSection = section(tr("Recently changed"), tr("No changes yet"), recentRows, {});
    recentSection->setProperty("kind", QStringLiteral("recent"));
    lists->addWidget(dueSection, 1, Qt::AlignTop);
    lists->addWidget(recentSection, 1, Qt::AlignTop);
    layout->addLayout(lists);
    layout->addStretch(1);

    m_bodyLayout->addWidget(m_content);
    refreshIcons();
}

void OverviewPage::setDarkMode(bool dark)
{
    m_dark = dark;
    refreshIcons();
}

void OverviewPage::refreshIcons()
{
    for (const IconSlot& slot : std::as_const(m_icons)) {
        slot.label->setPixmap(renderNavIcon(slot.icon, iconColor(IconTone::Accent, m_dark), 20).pixmap(20, 20));
    }
}
} // namespace ProjectVault
