/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_SIDEBAR_H
#define PROJECTVAULT_SIDEBAR_H

#include "Navigation.h"
#include "VaultIcons.h"

#include <QPoint>
#include <QVector>
#include <QWidget>

class QLabel;
class QPushButton;
class QVBoxLayout;

namespace ProjectVault
{
// Pane 1: brand, Overview, the Vaults categories, Projects and Apps & Tools tag sections, the Security
// pages and the footer (theme, Settings, Lock). It holds metadata counts only, never secret values.
class Sidebar final : public QWidget
{
    Q_OBJECT

public:
    explicit Sidebar(QWidget* parent = nullptr);

    void setCounts(const NavCounts& counts, int findingCount);
    void setSelection(const NavSelection& selection);
    NavSelection selection() const;
    void setCollapsed(bool collapsed, bool animate = true);
    bool isCollapsed() const;
    void setDarkMode(bool dark);
    void setVaultLabel(const QString& text);
    // Where the Settings menu opens (global coordinates).
    QPoint settingsMenuPosition() const;

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

signals:
    void selected(const ProjectVault::NavSelection& selection);
    void lockRequested();
    void settingsRequested();
    void themeToggleRequested();

private:
    struct Entry
    {
        QPushButton* button = nullptr;
        QLabel* count = nullptr;
        NavSelection selection;
        NavIcon icon = NavIcon::Vault;
        QString text;
    };

    Entry makeEntry(const QString& text, NavIcon icon, const NavSelection& selection, bool subItem);
    void rebuildTags(QVBoxLayout* layout, QVector<Entry>& entries, const QMap<QString, int>& tags, Category category);
    void setSectionExpanded(bool projects, bool expanded);
    void refreshTexts();
    // Elides a tag entry's name to the room left beside its icon and count; the tooltip keeps the full name.
    void elideTag(QPushButton* button);
    // Keyboard order follows the visual order: categories, Projects, its tags, Apps & Tools, its tags, Security, footer.
    void updateTabOrder();
    void refreshIcons();
    QVector<Entry*> allEntries();

    QVector<Entry> m_entries;
    QVector<Entry> m_projectEntries;
    QVector<Entry> m_appEntries;
    NavSelection m_selection;
    bool m_dark = false;
    bool m_collapsed = false;
    bool m_projectsExpanded = true;
    bool m_appsExpanded = true;
    QLabel* m_brandTile = nullptr;
    QLabel* m_brandName = nullptr;
    QLabel* m_brandVersion = nullptr;
    QPushButton* m_collapseToggle = nullptr;
    QVector<QLabel*> m_sectionLabels;
    QPushButton* m_projectsHeader = nullptr;
    QLabel* m_projectsCount = nullptr;
    QWidget* m_projectsContainer = nullptr;
    QVBoxLayout* m_projectsLayout = nullptr;
    QPushButton* m_appsHeader = nullptr;
    QLabel* m_appsCount = nullptr;
    QWidget* m_appsContainer = nullptr;
    QVBoxLayout* m_appsLayout = nullptr;
    QLabel* m_auditBadge = nullptr;
    QPushButton* m_themeToggle = nullptr;
    QPushButton* m_settings = nullptr;
    QLabel* m_avatar = nullptr;
    QLabel* m_vaultLabel = nullptr;
    QPushButton* m_lock = nullptr;
};
} // namespace ProjectVault

#endif
