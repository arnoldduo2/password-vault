/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_SETTINGSPAGE_H
#define PROJECTVAULT_SETTINGSPAGE_H

#include "SignInPolicy.h"

#include <QJsonObject>
#include <QWidget>

class QCheckBox;
class QLabel;
class QPushButton;
class QVBoxLayout;

namespace ProjectVault
{
// The Settings page of the workspace: one card per section. It holds no vault data and does nothing on its
// own; every control emits a request that the controller carries out.
class SettingsPage final : public QWidget
{
    Q_OBJECT

public:
    explicit SettingsPage(QWidget* parent = nullptr);

    // Saving a backup and importing need an unlocked catalog (not the sample vault).
    void setVaultOpen(bool open);
    void setDarkMode(bool dark);
    // `unavailable` says why Windows Hello cannot be turned on here; empty when it can.
    void setHello(bool vaultOpen, bool enabled, const QString& unavailable);
    // Fills the sign-in grid. A factor that is not set up cannot be ticked.
    void setRequirements(bool vaultOpen, const QJsonObject& policy, bool helloOn, bool authenticatorEnrolled);

signals:
    void saveBackupRequested();
    void automaticBackupsRequested();
    void restoreRequested();
    void cloudBackupsRequested();
    void importRequested();
    void authenticatorRequested();
    void helloToggleRequested();
    // The stored policy with the ticks of the grid applied.
    void requirementsSaveRequested(const QJsonObject& policy);
    void themeToggleRequested();

private:
    // Appends a titled card and returns its layout for the section's controls.
    QVBoxLayout* addSection(const QString& title, const QString& description);
    QPushButton* addButton(QVBoxLayout* section, const QString& text);
    void addRequirementsSection();

    QVBoxLayout* m_sections = nullptr;
    QPushButton* m_saveBackup = nullptr;
    QPushButton* m_import = nullptr;
    QPushButton* m_theme = nullptr;
    QLabel* m_helloStatus = nullptr;
    QPushButton* m_hello = nullptr;
    QPushButton* m_saveRequirements = nullptr;
    QCheckBox* m_factors[std::size(AllGatedActions)][std::size(AllFactors)] = {};
    QJsonObject m_policy;
};
} // namespace ProjectVault

#endif
