/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_OVERVIEWPAGE_H
#define PROJECTVAULT_OVERVIEWPAGE_H

#include "AuditEngine.h"
#include "CatalogStore.h"
#include "Navigation.h"
#include "VaultIcons.h"

#include <QUuid>
#include <QVector>
#include <QWidget>

class QLabel;
class QVBoxLayout;

namespace ProjectVault
{
// Overview: health score, items needing attention, 2FA coverage, category tiles, the next rotations
// and recent changes. It is built from metadata only and never holds or shows a secret value.
class OverviewPage final : public QWidget
{
    Q_OBJECT

public:
    explicit OverviewPage(QWidget* parent = nullptr);

    // Rebuilds the page. An empty catalog shows a single "New secret" prompt instead of the summary.
    void refresh(const QVector<CatalogRecord>& records, const NavCounts& counts, const QVector<Finding>& findings);
    // Drops everything shown (used on lock so no record names stay in memory or on screen).
    void clear();
    void setDarkMode(bool dark);

signals:
    void navigate(const ProjectVault::NavSelection& selection);
    void openRecord(const QUuid& id);
    void newSecretRequested();
    void importRequested();

private:
    struct IconSlot
    {
        QLabel* label = nullptr;
        NavIcon icon = NavIcon::Vault;
    };

    void refreshIcons();

    bool m_dark = false;
    QWidget* m_body = nullptr;
    QVBoxLayout* m_bodyLayout = nullptr;
    QWidget* m_content = nullptr;
    QVector<IconSlot> m_icons;
};
} // namespace ProjectVault

#endif
