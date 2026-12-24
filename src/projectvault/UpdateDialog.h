/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_UPDATEDIALOG_H
#define PROJECTVAULT_UPDATEDIALOG_H

#include <QDialog>

class QLabel;
class QProgressBar;
class QPushButton;

namespace ProjectVault
{
class UpdateService;

// The new version, its release notes (plain text) and the one button that downloads it. It holds no vault data,
// so it stays open when the vault locks.
class UpdateDialog final : public QDialog
{
    Q_OBJECT

public:
    UpdateDialog(UpdateService& updates, QWidget* parent);
    void reject() override;

signals:
    // The installer was downloaded and matches the signed release.
    void readyToInstall();

private:
    void startDownload();
    void finishDownload(bool ready);

    UpdateService& m_updates;
    QLabel* m_status = nullptr;
    QProgressBar* m_progress = nullptr;
    QPushButton* m_install = nullptr;
    bool m_downloading = false;
};
} // namespace ProjectVault

#endif
