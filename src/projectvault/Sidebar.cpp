/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "Sidebar.h"

#include <QApplication>
#include <QCoreApplication>
#include <QEasingCurve>
#include <QEvent>
#include <QFontMetrics>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QParallelAnimationGroup>
#include <QPropertyAnimation>
#include <QPushButton>
#include <QScrollArea>
#include <QStringList>
#include <QVBoxLayout>

#include <algorithm>

namespace ProjectVault
{
namespace
{
constexpr int ExpandedWidth = 240;
constexpr int CollapsedWidth = 68;

bool animationsEnabled()
{
    return QApplication::platformName() != QStringLiteral("offscreen");
}

NavSelection listSelection(Category category, const QString& tag = {})
{
    NavSelection selection;
    selection.page = Page::List;
    selection.category = category;
    selection.tag = tag;
    return selection;
}

NavSelection pageSelection(Page page)
{
    NavSelection selection;
    selection.page = page;
    return selection;
}

bool sameSelection(const NavSelection& left, const NavSelection& right)
{
    if (left.page != right.page) {
        return false;
    }
    if (left.page != Page::List) {
        return true;
    }
    if (left.category != right.category) {
        return false;
    }
    return (left.category != Category::Project && left.category != Category::App)
           || left.tag.compare(right.tag, Qt::CaseInsensitive) == 0;
}

QLabel* sectionLabel(const QString& text)
{
    auto* widget = new QLabel(text);
    widget->setObjectName(QStringLiteral("navSectionLabel"));
    widget->setTextFormat(Qt::PlainText);
    return widget;
}

// Button text treats '&' as a mnemonic marker; show it literally ("SSH & certs", "Apps & Tools").
QString buttonText(const QString& text)
{
    auto escaped = text;
    return escaped.replace(QLatin1Char('&'), QStringLiteral("&&"));
}

// A right-aligned count inside a nav button. The button keeps its own text and icon on the left.
QLabel* attachCount(QPushButton* button, const QString& role)
{
    auto* row = new QHBoxLayout(button);
    row->setContentsMargins(0, 0, 10, 0);
    row->addStretch(1);
    auto* count = new QLabel();
    count->setObjectName(role);
    count->setTextFormat(Qt::PlainText);
    count->setAttribute(Qt::WA_TransparentForMouseEvents, true);
    row->addWidget(count, 0, Qt::AlignVCenter);
    return count;
}
} // namespace

Sidebar::Sidebar(QWidget* parent)
    : QWidget(parent)
{
    setObjectName(QStringLiteral("sidebar"));
    setAttribute(Qt::WA_StyledBackground, true);
    setMinimumWidth(ExpandedWidth);
    setMaximumWidth(ExpandedWidth);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);

    // Brand row: logo tile, name, version, collapse toggle.
    auto* brand = new QWidget();
    brand->setObjectName(QStringLiteral("sidebarBrand"));
    auto* brandRow = new QHBoxLayout(brand);
    brandRow->setContentsMargins(16, 16, 12, 8);
    brandRow->setSpacing(8);
    m_brandTile = new QLabel();
    m_brandTile->setObjectName(QStringLiteral("brandTile"));
    m_brandTile->setFixedSize(28, 28);
    m_brandName = new QLabel(tr("Vaultwerk"));
    m_brandName->setObjectName(QStringLiteral("brandName"));
    m_brandVersion = new QLabel(QCoreApplication::applicationVersion());
    m_brandVersion->setObjectName(QStringLiteral("brandVersion"));
    m_brandVersion->setVisible(!m_brandVersion->text().isEmpty());
    m_collapseToggle = new QPushButton();
    m_collapseToggle->setObjectName(QStringLiteral("sidebarToggle"));
    m_collapseToggle->setFixedSize(28, 28);
    m_collapseToggle->setToolTip(tr("Collapse sidebar"));
    m_collapseToggle->setAccessibleName(tr("Collapse sidebar"));
    brandRow->addWidget(m_brandTile);
    brandRow->addWidget(m_brandName);
    brandRow->addStretch(1);
    brandRow->addWidget(m_brandVersion);
    brandRow->addWidget(m_collapseToggle);
    root->addWidget(brand);

    // Scrolling navigation.
    auto* scroll = new QScrollArea();
    scroll->setObjectName(QStringLiteral("sidebarScroll"));
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    auto* content = new QWidget();
    content->setObjectName(QStringLiteral("sidebarContent"));
    auto* nav = new QVBoxLayout(content);
    nav->setContentsMargins(12, 8, 12, 12);
    nav->setSpacing(2);

    const auto addEntry = [this, nav](const QString& text, NavIcon icon, const NavSelection& selection) {
        m_entries.append(makeEntry(text, icon, selection, false));
        nav->addWidget(m_entries.last().button);
        return m_entries.size() - 1;
    };

    addEntry(tr("Overview"), NavIcon::Overview, pageSelection(Page::Overview));
    nav->addSpacing(16);
    m_sectionLabels.append(sectionLabel(tr("Vaults")));
    nav->addWidget(m_sectionLabels.last());
    addEntry(tr("All items"), NavIcon::AllItems, listSelection(Category::All));
    addEntry(tr("Logins"), NavIcon::Login, listSelection(Category::Logins));
    addEntry(tr("API keys"), NavIcon::ApiKey, listSelection(Category::ApiKeys));
    addEntry(tr("SSH & certs"), NavIcon::SshCert, listSelection(Category::SshCerts));
    addEntry(tr("Env bundles"), NavIcon::EnvBundle, listSelection(Category::EnvBundles));
    addEntry(tr("Recovery codes"), NavIcon::RecoveryCodes, listSelection(Category::RecoveryCodes));
    addEntry(tr("Secure notes"), NavIcon::SecureNote, listSelection(Category::Notes));
    addEntry(tr("Payments"), NavIcon::Payment, listSelection(Category::Payments));

    // Projects and Apps & Tools: collapsible tag sections, each with its own count of entries.
    const auto addTagSection = [this, nav](const QString& title, QPushButton*& header, QLabel*& count,
                                           QWidget*& container, QVBoxLayout*& layout, bool projects) {
        nav->addSpacing(12);
        header = new QPushButton(buttonText(title));
        header->setObjectName(QStringLiteral("navSection"));
        header->setToolTip(title);
        header->setAccessibleName(projects ? tr("Toggle projects list") : tr("Toggle apps and tools list"));
        header->setIconSize(QSize(16, 16));
        count = attachCount(header, QStringLiteral("navSectionCount"));
        nav->addWidget(header);
        container = new QWidget();
        container->setObjectName(QStringLiteral("sidebarTags"));
        layout = new QVBoxLayout(container);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(2);
        nav->addWidget(container);
        connect(header, &QPushButton::clicked, this, [this, projects] {
            if (m_collapsed) {
                setCollapsed(false, true);
                setSectionExpanded(projects, true);
            } else {
                setSectionExpanded(projects, !(projects ? m_projectsExpanded : m_appsExpanded));
            }
        });
    };
    addTagSection(tr("Projects"), m_projectsHeader, m_projectsCount, m_projectsContainer, m_projectsLayout, true);
    addTagSection(tr("Apps & Tools"), m_appsHeader, m_appsCount, m_appsContainer, m_appsLayout, false);

    nav->addSpacing(16);
    m_sectionLabels.append(sectionLabel(tr("Security")));
    nav->addWidget(m_sectionLabels.last());
    const auto audit = addEntry(tr("Security audit"), NavIcon::Audit, pageSelection(Page::Audit));
    m_entries[audit].count->setObjectName(QStringLiteral("navBadge"));
    m_auditBadge = m_entries[audit].count;
    m_auditBadge->hide();
    addEntry(tr("Key generator"), NavIcon::KeyGenerator, pageSelection(Page::Generator));
    // Page entries carry no count; the badge above is the only number on a page entry.
    for (auto& entry : m_entries) {
        if (entry.selection.page != Page::List && entry.count != m_auditBadge) {
            entry.count->hide();
        }
    }
    nav->addStretch(1);
    scroll->setWidget(content);
    root->addWidget(scroll, 1);

    // Footer: theme and Settings, then the vault row with Lock.
    auto* footer = new QWidget();
    footer->setObjectName(QStringLiteral("sidebarFooter"));
    footer->setAttribute(Qt::WA_StyledBackground, true);
    auto* footerLayout = new QVBoxLayout(footer);
    footerLayout->setContentsMargins(12, 8, 12, 12);
    footerLayout->setSpacing(2);
    const auto footerButton = [](const QString& text) {
        auto* button = new QPushButton(text);
        button->setObjectName(QStringLiteral("navFooter"));
        button->setIconSize(QSize(18, 18));
        button->setToolTip(text);
        button->setAccessibleName(text);
        return button;
    };
    m_themeToggle = footerButton(tr("Dark mode"));
    m_themeToggle->setToolTip(tr("Toggle light or dark theme"));
    m_themeToggle->setAccessibleName(tr("Toggle light or dark theme"));
    m_settings = footerButton(tr("Settings"));
    m_settings->setCheckable(true);
    footerLayout->addWidget(m_themeToggle);
    footerLayout->addWidget(m_settings);
    auto* vaultRow = new QHBoxLayout();
    vaultRow->setContentsMargins(4, 8, 0, 0);
    vaultRow->setSpacing(8);
    m_avatar = new QLabel();
    m_avatar->setObjectName(QStringLiteral("avatar"));
    m_avatar->setFixedSize(28, 28);
    m_avatar->setAlignment(Qt::AlignCenter);
    m_vaultLabel = new QLabel(tr("Local vault"));
    m_vaultLabel->setObjectName(QStringLiteral("vaultLabel"));
    m_vaultLabel->setTextFormat(Qt::PlainText);
    m_lock = new QPushButton();
    m_lock->setObjectName(QStringLiteral("lockButton"));
    m_lock->setFixedSize(32, 32);
    m_lock->setIconSize(QSize(18, 18));
    m_lock->setToolTip(tr("Lock vault (Ctrl+L)"));
    m_lock->setAccessibleName(tr("Lock vault"));
    vaultRow->addWidget(m_avatar);
    vaultRow->addWidget(m_vaultLabel, 1);
    vaultRow->addWidget(m_lock);
    footerLayout->addLayout(vaultRow);
    root->addWidget(footer);

    connect(m_collapseToggle, &QPushButton::clicked, this, [this] { setCollapsed(!m_collapsed, true); });
    connect(m_themeToggle, &QPushButton::clicked, this, &Sidebar::themeToggleRequested);
    connect(m_settings, &QPushButton::clicked, this, &Sidebar::settingsRequested);
    connect(m_lock, &QPushButton::clicked, this, &Sidebar::lockRequested);

    setSectionExpanded(true, true);
    setSectionExpanded(false, true);
    setSelection(listSelection(Category::All));
    refreshTexts();
}

Sidebar::Entry Sidebar::makeEntry(const QString& text, NavIcon icon, const NavSelection& selection, bool subItem)
{
    Entry entry;
    entry.text = text;
    entry.icon = icon;
    entry.selection = selection;
    entry.button = new QPushButton(buttonText(text));
    entry.button->setObjectName(subItem ? QStringLiteral("navSubItem") : QStringLiteral("navItem"));
    entry.button->setCheckable(true);
    entry.button->setToolTip(text);
    entry.button->setAccessibleName(text);
    entry.button->setIconSize(subItem ? QSize(16, 16) : QSize(18, 18));
    if (selection.page == Page::List && !subItem) {
        entry.button->setProperty("category", static_cast<int>(selection.category));
    }
    if (subItem) {
        entry.button->setProperty(selection.category == Category::App ? "appName" : "projectName", selection.tag);
    }
    entry.count = attachCount(entry.button, QStringLiteral("navCount"));
    connect(entry.button, &QPushButton::clicked, this, [this, selection] {
        setSelection(selection);
        emit selected(selection);
    });
    return entry;
}

void Sidebar::rebuildTags(QVBoxLayout* layout, QVector<Entry>& entries, const QMap<QString, int>& tags, Category category)
{
    for (auto& entry : entries) {
        layout->removeWidget(entry.button);
        entry.button->hide();
        entry.button->deleteLater();
    }
    entries.clear();
    QStringList names = tags.keys();
    names.sort(Qt::CaseInsensitive);
    for (const auto& name : names) {
        auto entry = makeEntry(name,
                               category == Category::App ? NavIcon::App : NavIcon::Projects,
                               listSelection(category, name),
                               true);
        const auto count = tags.value(name);
        entry.count->setText(QString::number(count));
        entry.button->setToolTip(category == Category::App ? tr("App: %1 (%2)").arg(name).arg(count)
                                                           : tr("Project: %1 (%2)").arg(name).arg(count));
        // Long names must never widen the sidebar or push the count out of view.
        entry.button->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
        entry.button->setMinimumWidth(0);
        entry.button->setProperty("fullText", name);
        entry.button->installEventFilter(this);
        layout->addWidget(entry.button);
        elideTag(entry.button);
        entries.append(entry);
    }
}

void Sidebar::elideTag(QPushButton* button)
{
    const auto full = button->property("fullText").toString();
    auto* count = button->findChild<QLabel*>(QStringLiteral("navCount"));
    // Room for text: button width minus padding, icon, icon gap, the count and its right margin.
    const int countWidth = count && count->isVisibleTo(button) ? count->sizeHint().width() + 10 : 0;
    const int room = button->width() - 20 - button->iconSize().width() - 8 - countWidth - 8;
    const auto shown = QFontMetrics(button->font()).elidedText(full, Qt::ElideRight, std::max(0, room));
    button->setText(buttonText(shown));
}

bool Sidebar::eventFilter(QObject* watched, QEvent* event)
{
    if (event->type() == QEvent::Resize || event->type() == QEvent::FontChange || event->type() == QEvent::StyleChange) {
        if (auto* button = qobject_cast<QPushButton*>(watched); button && button->property("fullText").isValid()) {
            elideTag(button);
        }
    }
    return QWidget::eventFilter(watched, event);
}

void Sidebar::updateTabOrder()
{
    QVector<QWidget*> order{m_collapseToggle};
    const auto addTags = [&order](const QVector<Entry>& entries) {
        for (const auto& entry : entries) {
            order.append(entry.button);
        }
    };
    for (const auto& entry : m_entries) {
        if (entry.selection.page == Page::Audit) {
            order.append(m_projectsHeader);
            addTags(m_projectEntries);
            order.append(m_appsHeader);
            addTags(m_appEntries);
        }
        order.append(entry.button);
    }
    order.append({m_themeToggle, m_settings, m_lock});
    for (qsizetype i = 1; i < order.size(); ++i) {
        QWidget::setTabOrder(order[i - 1], order[i]);
    }
}

void Sidebar::setCounts(const NavCounts& counts, int findingCount)
{
    for (auto& entry : m_entries) {
        if (entry.selection.page == Page::List) {
            entry.count->setText(QString::number(counts.categories.value(entry.selection.category)));
        }
    }
    rebuildTags(m_projectsLayout, m_projectEntries, counts.projects, Category::Project);
    rebuildTags(m_appsLayout, m_appEntries, counts.apps, Category::App);
    updateTabOrder();
    m_projectsCount->setText(QString::number(m_projectEntries.size()));
    m_appsCount->setText(QString::number(m_appEntries.size()));
    m_auditBadge->setText(QString::number(findingCount));
    m_auditBadge->setProperty("active", findingCount > 0);
    refreshTexts();
    setSelection(m_selection);
}

void Sidebar::setSelection(const NavSelection& selection)
{
    m_selection = selection;
    for (auto* entry : allEntries()) {
        entry->button->setChecked(sameSelection(entry->selection, selection));
    }
    m_settings->setChecked(selection.page == Page::Settings);
    refreshIcons();
}

NavSelection Sidebar::selection() const
{
    return m_selection;
}

bool Sidebar::isCollapsed() const
{
    return m_collapsed;
}

void Sidebar::setCollapsed(bool collapsed, bool animate)
{
    m_collapsed = collapsed;
    const int target = collapsed ? CollapsedWidth : ExpandedWidth;
    if (animate && animationsEnabled()) {
        auto* group = new QParallelAnimationGroup(this);
        for (const char* property : {"minimumWidth", "maximumWidth"}) {
            auto* animation = new QPropertyAnimation(this, property, group);
            animation->setDuration(180);
            animation->setEndValue(target);
            animation->setEasingCurve(QEasingCurve::OutCubic);
            group->addAnimation(animation);
        }
        group->start(QAbstractAnimation::DeleteWhenStopped);
    } else {
        setMinimumWidth(target);
        setMaximumWidth(target);
    }
    const auto tip = collapsed ? tr("Expand sidebar") : tr("Collapse sidebar");
    m_collapseToggle->setToolTip(tip);
    m_collapseToggle->setAccessibleName(tip);
    refreshTexts();
    refreshIcons();
}

void Sidebar::setSectionExpanded(bool projects, bool expanded)
{
    (projects ? m_projectsExpanded : m_appsExpanded) = expanded;
    refreshTexts();
    refreshIcons();
}

void Sidebar::setDarkMode(bool dark)
{
    m_dark = dark;
    const auto next = dark ? tr("Switch to light mode") : tr("Switch to dark mode");
    m_themeToggle->setAccessibleName(next);
    m_themeToggle->setToolTip(next);
    refreshTexts();
    refreshIcons();
}

void Sidebar::setVaultLabel(const QString& text)
{
    m_vaultLabel->setText(text);
}

QVector<Sidebar::Entry*> Sidebar::allEntries()
{
    QVector<Entry*> entries;
    for (auto* list : {&m_entries, &m_projectEntries, &m_appEntries}) {
        for (auto& entry : *list) {
            entries.append(&entry);
        }
    }
    return entries;
}

void Sidebar::refreshTexts()
{
    const bool expanded = !m_collapsed;
    m_brandTile->setVisible(expanded);
    m_brandName->setVisible(expanded);
    m_brandVersion->setVisible(expanded && !m_brandVersion->text().isEmpty());
    for (auto* label : m_sectionLabels) {
        label->setVisible(expanded);
    }
    for (auto& entry : m_entries) {
        entry.button->setText(expanded ? buttonText(entry.text) : QString());
        const bool pageEntry = entry.selection.page != Page::List;
        if (entry.count == m_auditBadge) {
            entry.count->setVisible(expanded && m_auditBadge->property("active").toBool());
        } else {
            entry.count->setVisible(expanded && !pageEntry);
        }
    }
    m_projectsHeader->setVisible(!m_projectEntries.isEmpty());
    m_appsHeader->setVisible(!m_appEntries.isEmpty());
    m_projectsHeader->setText(expanded ? tr("Projects") : QString());
    m_appsHeader->setText(expanded ? buttonText(tr("Apps & Tools")) : QString());
    m_projectsCount->setVisible(expanded);
    m_appsCount->setVisible(expanded);
    m_projectsContainer->setVisible(expanded && m_projectsExpanded && !m_projectEntries.isEmpty());
    m_appsContainer->setVisible(expanded && m_appsExpanded && !m_appEntries.isEmpty());
    m_themeToggle->setText(expanded ? (m_dark ? tr("Light mode") : tr("Dark mode")) : QString());
    m_settings->setText(expanded ? tr("Settings") : QString());
    m_avatar->setVisible(expanded);
    m_vaultLabel->setVisible(expanded);
}

void Sidebar::refreshIcons()
{
    const auto muted = iconColor(IconTone::Muted, m_dark);
    const auto accent = iconColor(IconTone::Accent, m_dark);
    for (auto* entry : allEntries()) {
        const bool sub = entry->button->objectName() == QStringLiteral("navSubItem");
        entry->button->setIcon(renderNavIcon(entry->icon, entry->button->isChecked() ? accent : muted, sub ? 16 : 18));
    }
    const auto sectionIcon = [this, &muted](bool projects) {
        if (m_collapsed) {
            return renderNavIcon(projects ? NavIcon::Projects : NavIcon::App, muted, 16);
        }
        const bool open = projects ? m_projectsExpanded : m_appsExpanded;
        return renderNavIcon(open ? NavIcon::ChevronDown : NavIcon::ChevronRight, muted, 16);
    };
    m_projectsHeader->setIcon(sectionIcon(true));
    m_appsHeader->setIcon(sectionIcon(false));
    const QPixmap logo(QStringLiteral(":/vaultwerk/vaultwerk-logo.png"));
    m_brandTile->setPixmap(logo.isNull() ? renderVaultLogo(28, m_dark)
                                         : logo.scaled(28, 28, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    m_avatar->setPixmap(renderNavIcon(NavIcon::Avatar, muted, 22).pixmap(22, 22));
    m_themeToggle->setIcon(renderNavIcon(m_dark ? NavIcon::ThemeSun : NavIcon::ThemeMoon, muted));
    m_settings->setIcon(renderNavIcon(NavIcon::Settings, muted));
    m_lock->setIcon(renderNavIcon(NavIcon::Lock, muted));
    m_collapseToggle->setIcon(renderNavIcon(m_collapsed ? NavIcon::ExpandRight : NavIcon::CollapseLeft, muted, 16));
}
} // namespace ProjectVault
