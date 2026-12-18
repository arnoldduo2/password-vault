/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_INSPECTORPANE_H
#define PROJECTVAULT_INSPECTORPANE_H

#include "AuditEngine.h"
#include "CatalogStore.h"

#include <QVector>
#include <QWidget>

class QLabel;
class QProgressBar;
class QPushButton;
class QStackedWidget;
class QTabWidget;
class QVariantAnimation;

namespace ProjectVault
{
// Pane 3: the selected record's metadata and actions, or "Select an item". It never reads a secret.
// The only secret it ever holds is the one value passed to setRevealed(), which mask() overwrites.
class InspectorPane final : public QWidget
{
    Q_OBJECT

public:
    explicit InspectorPane(QWidget* parent = nullptr);

    // Sample mode shows the sample actions (Reveal and Copy need sample approval, no storage actions).
    void setSampleMode(bool sample);
    void showRecord(const CatalogRecord& record, const QVector<Finding>& findings);
    void showEmpty();
    // Shows a revealed value until mask(). The label then holds the only reference to it.
    void setRevealed(const QString& value);
    // Shows the current one-time code line (overwrites the previous text).
    void setOtpText(const QString& text);
    // Overwrites the revealed value and the one-time code, and resets the Reveal button.
    void mask();
    void setStatus(const QString& text);
    void startCountdown(int durationMs);
    void stopCountdown();
    void showRotationTab();

signals:
    void revealRequested();
    void copyRequested();
    void copyEnvRequested();
    void editRequested();
    void removeRequested();
    void exportFileRequested();
    void openConsoleRequested();
    void storeValueRequested();
    void importFileRequested();
    void tabChanged();

private:
    bool m_sample = false;
    QStackedWidget* m_stack = nullptr;
    QWidget* m_empty = nullptr;
    QWidget* m_content = nullptr;
    QTabWidget* m_tabs = nullptr;
    QLabel* m_recordTitle = nullptr;
    QLabel* m_recordSubtitle = nullptr;
    QLabel* m_envBadge = nullptr;
    QLabel* m_protectionBadge = nullptr;
    QLabel* m_metadata = nullptr;
    QLabel* m_secret = nullptr;
    QLabel* m_otpCode = nullptr;
    QWidget* m_secretPanel = nullptr;
    QProgressBar* m_countdownBar = nullptr;
    QVariantAnimation* m_countdownAnim = nullptr;
    QLabel* m_status = nullptr;
    QLabel* m_rotation = nullptr;
    QLabel* m_notes = nullptr;
    QPushButton* m_reveal = nullptr;
    QPushButton* m_copy = nullptr;
    QPushButton* m_storePayload = nullptr;
    QPushButton* m_import = nullptr;
    QPushButton* m_export = nullptr;
    QPushButton* m_edit = nullptr;
    QPushButton* m_console = nullptr;
    QPushButton* m_delete = nullptr;
};
} // namespace ProjectVault

#endif
