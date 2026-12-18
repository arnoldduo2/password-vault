/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ItemListPane.h"
#include "VaultIcons.h"

#include <QAbstractItemView>
#include <QAction>
#include <QButtonGroup>
#include <QFontMetrics>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStyle>
#include <QVBoxLayout>

namespace ProjectVault
{
namespace
{
constexpr int PaneWidth = 360;
// Width left for the name and subtitle: pane minus list margins, row padding, icon tile, gaps and chevron.
constexpr int TextWidth = PaneWidth - 2 * 8 - 2 * 12 - 36 - 12 - 12 - 16;
constexpr int IdRole = Qt::UserRole;
constexpr int IconRole = Qt::UserRole + 1;

NavIcon iconFor(const CatalogRecord& record)
{
    if (record.isAccount) {
        return NavIcon::Login;
    }
    const auto is = [&record](const char* type) {
        return record.type.compare(QLatin1String(type), Qt::CaseInsensitive) == 0;
    };
    if (is("API key") || is("OAuth token")) {
        return NavIcon::ApiKey;
    }
    if (is("SSH private key") || is("Certificate") || is("Encryption key")) {
        return NavIcon::SshCert;
    }
    if (is("Config (JSON)") || is("Env file")) {
        return NavIcon::EnvBundle;
    }
    if (is("Recovery codes") || is("OTP seed")) {
        return NavIcon::RecoveryCodes;
    }
    if (is("Secure note")) {
        return NavIcon::SecureNote;
    }
    if (is("Password")) {
        return NavIcon::Login;
    }
    return NavIcon::Vault;
}

// Second row line: the username for an account; for a secret, its variable (or a masked hint) and environment.
QString subtitleFor(const CatalogRecord& record)
{
    if (record.isAccount) {
        return record.username.isEmpty() ? record.service : record.username;
    }
    auto subtitle = record.variable.isEmpty() ? QString(8, QChar(0x2022)) : record.variable;
    if (!record.environment.isEmpty()) {
        subtitle += QStringLiteral(" · ") + record.environment;
    }
    return subtitle;
}

QLabel* elidedLabel(const QString& text, const QString& role)
{
    auto* label = new QLabel();
    label->setObjectName(role);
    label->setTextFormat(Qt::PlainText);
    label->ensurePolished();
    // Long names elide; the full text stays available to screen readers and the tooltip.
    label->setAccessibleName(text);
    label->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    label->setText(QFontMetrics(label->font()).elidedText(text, Qt::ElideRight, TextWidth));
    if (label->text() != text) {
        label->setToolTip(text);
    }
    return label;
}

void repolish(QWidget* widget)
{
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
}
} // namespace

ItemListPane::ItemListPane(QWidget* parent)
    : QWidget(parent)
{
    setObjectName(QStringLiteral("itemList"));
    setAttribute(Qt::WA_StyledBackground, true);
    setFixedWidth(PaneWidth);

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    auto* header = new QWidget();
    header->setObjectName(QStringLiteral("listHeader"));
    header->setAttribute(Qt::WA_StyledBackground, true);
    auto* headerLayout = new QVBoxLayout(header);
    headerLayout->setContentsMargins(16, 16, 16, 16);
    headerLayout->setSpacing(12);

    auto* titleRow = new QHBoxLayout();
    titleRow->setSpacing(8);
    m_title = new QLabel();
    m_title->setObjectName(QStringLiteral("listTitle"));
    m_title->setTextFormat(Qt::PlainText);
    m_newSecret = new QPushButton(tr("New secret"));
    m_newSecret->setObjectName(QStringLiteral("newSecret"));
    m_newSecret->setIconSize(QSize(14, 14));
    m_newSecret->setAccessibleName(tr("New secret"));
    titleRow->addWidget(m_title, 1);
    titleRow->addWidget(m_newSecret);
    headerLayout->addLayout(titleRow);

    m_search = new QLineEdit();
    m_search->setObjectName(QStringLiteral("listSearch"));
    m_search->setAccessibleName(tr("Search catalog metadata"));
    m_search->setPlaceholderText(tr("Search logins, API keys, tags..."));
    m_search->addAction(renderNavIcon(NavIcon::Search, iconColor(IconTone::Muted, false), 16), QLineEdit::LeadingPosition);
    auto* chipRow = new QHBoxLayout(m_search);
    chipRow->setContentsMargins(0, 0, 8, 0);
    chipRow->addStretch(1);
    auto* chip = new QLabel(tr("Ctrl+K"));
    chip->setObjectName(QStringLiteral("kbdChip"));
    chip->setAttribute(Qt::WA_TransparentForMouseEvents, true);
    chipRow->addWidget(chip, 0, Qt::AlignVCenter);
    chip->ensurePolished();
    m_search->setTextMargins(0, 0, chip->sizeHint().width() + 8, 0);
    headerLayout->addWidget(m_search);

    m_filters = new QWidget();
    m_filters->setObjectName(QStringLiteral("filterPills"));
    auto* pills = new QHBoxLayout(m_filters);
    pills->setContentsMargins(0, 0, 0, 0);
    pills->setSpacing(8);
    m_filterGroup = new QButtonGroup(this);
    m_filterGroup->setExclusive(true);
    const QVector<QPair<QString, Category>> filters{{tr("All"), Category::All},
                                                    {tr("API keys"), Category::ApiKeys},
                                                    {tr("Logins"), Category::Logins},
                                                    {tr("SSH"), Category::SshCerts}};
    for (const auto& [text, category] : filters) {
        auto* pill = new QPushButton(text);
        pill->setObjectName(QStringLiteral("filterPill"));
        pill->setCheckable(true);
        pill->setAccessibleName(tr("Show %1").arg(text));
        m_filterGroup->addButton(pill, static_cast<int>(category));
        pills->addWidget(pill);
    }
    pills->addStretch(1);
    m_filterGroup->button(static_cast<int>(Category::All))->setChecked(true);
    headerLayout->addWidget(m_filters);
    layout->addWidget(header);

    m_rows = new QListWidget();
    m_rows->setObjectName(QStringLiteral("itemRows"));
    m_rows->setAccessibleName(tr("Credentials"));
    m_rows->setSelectionMode(QAbstractItemView::SingleSelection);
    m_rows->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_rows->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    m_rows->setSpacing(2);
    m_rows->setContentsMargins(8, 8, 8, 8);
    layout->addWidget(m_rows, 1);

    connect(m_newSecret, &QPushButton::clicked, this, &ItemListPane::newSecretRequested);
    connect(m_search, &QLineEdit::textChanged, this, &ItemListPane::queryChanged);
    connect(m_filterGroup, &QButtonGroup::idClicked, this, [this](int id) {
        emit filterChanged(static_cast<Category>(id));
    });
    connect(m_rows, &QListWidget::currentRowChanged, this, [this] {
        updateRowStates();
        emit recordSelected(currentRecord());
    });
    refreshIcons();
}

void ItemListPane::setItems(const QString& title, const QVector<CatalogRecord>& records, const QVector<int>& indexes)
{
    m_title->setText(title);
    const auto keep = currentRecord();
    {
        const QSignalBlocker blocker(m_rows);
        m_rows->clear();
        int selectRow = 0;
        for (const auto index : indexes) {
            const auto& record = records[index];
            auto* item = new QListWidgetItem();
            item->setData(IdRole, record.id);
            item->setData(IconRole, static_cast<int>(iconFor(record)));
            item->setData(Qt::AccessibleTextRole, record.name);
            item->setToolTip(record.name);
            auto* row = new QFrame();
            row->setObjectName(QStringLiteral("itemRow"));
            row->setProperty("selected", false);
            auto* rowLayout = new QHBoxLayout(row);
            rowLayout->setContentsMargins(12, 12, 12, 12);
            rowLayout->setSpacing(12);
            auto* icon = new QLabel();
            icon->setObjectName(QStringLiteral("itemIcon"));
            icon->setFixedSize(36, 36);
            icon->setAlignment(Qt::AlignCenter);
            auto* lines = new QVBoxLayout();
            lines->setContentsMargins(0, 0, 0, 0);
            lines->setSpacing(2);
            lines->addWidget(elidedLabel(record.name, QStringLiteral("itemName")));
            lines->addWidget(elidedLabel(subtitleFor(record), QStringLiteral("itemSubtitle")));
            auto* chevron = new QLabel();
            chevron->setObjectName(QStringLiteral("itemChevron"));
            chevron->setFixedSize(16, 16);
            rowLayout->addWidget(icon);
            rowLayout->addLayout(lines, 1);
            rowLayout->addWidget(chevron);
            for (auto* child : row->findChildren<QWidget*>()) {
                child->setAttribute(Qt::WA_TransparentForMouseEvents, true);
            }
            item->setSizeHint(QSize(TextWidth, row->sizeHint().height()));
            if (record.id == keep && !keep.isNull()) {
                selectRow = m_rows->count();
            }
            m_rows->addItem(item);
            m_rows->setItemWidget(item, row);
        }
        if (m_rows->count() > 0) {
            m_rows->setCurrentRow(selectRow);
        }
    }
    updateRowStates();
    emit recordSelected(currentRecord());
}

void ItemListPane::selectRecord(const QUuid& id)
{
    for (int row = 0; row < m_rows->count(); ++row) {
        if (m_rows->item(row)->data(IdRole).toUuid() == id) {
            if (m_rows->currentRow() == row) {
                emit recordSelected(id);
            } else {
                m_rows->setCurrentRow(row);
            }
            m_rows->scrollToItem(m_rows->item(row));
            return;
        }
    }
}

QUuid ItemListPane::currentRecord() const
{
    const auto* item = m_rows->currentItem();
    return item ? item->data(IdRole).toUuid() : QUuid();
}

QString ItemListPane::query() const
{
    return m_search->text();
}

void ItemListPane::clearQuery()
{
    const QSignalBlocker blocker(m_search);
    m_search->clear();
}

void ItemListPane::focusSearch()
{
    m_search->setFocus();
    m_search->selectAll();
}

void ItemListPane::setFiltersVisible(bool visible)
{
    m_filters->setVisible(visible);
}

void ItemListPane::resetFilter()
{
    const QSignalBlocker blocker(m_filterGroup);
    m_filterGroup->button(static_cast<int>(Category::All))->setChecked(true);
}

void ItemListPane::setDarkMode(bool dark)
{
    m_dark = dark;
    refreshIcons();
}

void ItemListPane::updateRowStates()
{
    const auto muted = iconColor(IconTone::Muted, m_dark);
    const auto onAccent = iconColor(IconTone::OnAccent, m_dark);
    const auto accent = iconColor(IconTone::Accent, m_dark);
    const auto* current = m_rows->currentItem();
    for (int row = 0; row < m_rows->count(); ++row) {
        auto* item = m_rows->item(row);
        auto* widget = m_rows->itemWidget(item);
        if (!widget) {
            continue;
        }
        const bool selected = item == current;
        widget->setProperty("selected", selected);
        repolish(widget);
        for (auto* child : widget->findChildren<QLabel*>()) {
            repolish(child);
        }
        if (auto* icon = widget->findChild<QLabel*>(QStringLiteral("itemIcon"))) {
            const auto kind = static_cast<NavIcon>(item->data(IconRole).toInt());
            icon->setPixmap(renderNavIcon(kind, selected ? onAccent : muted, 18).pixmap(18, 18));
        }
        if (auto* chevron = widget->findChild<QLabel*>(QStringLiteral("itemChevron"))) {
            chevron->setPixmap(selected ? renderNavIcon(NavIcon::ChevronRight, accent, 16).pixmap(16, 16) : QPixmap());
        }
    }
}

void ItemListPane::refreshIcons()
{
    m_newSecret->setIcon(renderNavIcon(NavIcon::Plus, iconColor(IconTone::OnAccent, m_dark), 14));
    const auto actions = m_search->actions();
    if (!actions.isEmpty()) {
        actions.first()->setIcon(renderNavIcon(NavIcon::Search, iconColor(IconTone::Muted, m_dark), 16));
    }
    updateRowStates();
}
} // namespace ProjectVault
