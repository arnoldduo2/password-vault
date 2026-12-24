/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_AUDITPAGE_H
#define PROJECTVAULT_AUDITPAGE_H

#include "AuditEngine.h"
#include "CatalogStore.h"

#include <QUuid>
#include <QVector>
#include <QWidget>

class QButtonGroup;
class QLabel;
class QPushButton;
class QVBoxLayout;

namespace ProjectVault
{
// Security audit: health score, items needing attention, reused passwords, findings filtered by kind, one action
// per finding. Built from metadata and findings only: it never holds or shows a secret value or a hash, only
// record names. Reused findings exist only after an approved "Run audit" (passwordsChecked).
class AuditPage final : public QWidget
{
    Q_OBJECT

public:
    enum class Tab
    {
        All,
        Rotation,
        Reused,
        NoTwoFactor,
        Cards
    };

    explicit AuditPage(QWidget* parent = nullptr);

    void refresh(const QVector<CatalogRecord>& records, const QVector<Finding>& findings, bool passwordsChecked);
    // Drops every record name and status (used on lock).
    void clear();
    void setStatus(const QString& text);
    void setTab(Tab tab);
    QPushButton* runButton() const;

signals:
    void runRequested();
    void openRecord(const QUuid& id);
    // Rotation finding: open the record so a new value can be set.
    void rotate(const QUuid& id);
    // Reused password: open the record so a unique value can be generated.
    void generateUnique(const QUuid& id);
    // Account without 2FA: open the record at its 2FA seed.
    void addTwoFactor(const QUuid& id);

private:
    void rebuild();

    QVector<CatalogRecord> m_records;
    QVector<Finding> m_findings;
    bool m_checked = false;
    Tab m_tab = Tab::All;
    QPushButton* m_run = nullptr;
    QLabel* m_status = nullptr;
    QVBoxLayout* m_bodyLayout = nullptr;
    QWidget* m_content = nullptr;
    QButtonGroup* m_tabs = nullptr;
};
} // namespace ProjectVault

#endif
