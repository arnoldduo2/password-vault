/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_UPDATESERVICE_H
#define PROJECTVAULT_UPDATESERVICE_H

#include "UpdateCore.h"
#include "UpdateInstaller.h"

#include <QObject>
#include <QPointer>
#include <QSettings>

#include <atomic>
#include <memory>

class QThread;

namespace ProjectVault
{
// Runs the checks and the download off the UI thread and remembers the settings. It never downloads or installs
// by itself: download() is only called from a button.
class UpdateService final : public QObject
{
    Q_OBJECT

public:
    // Makes a Fetch for one job, on the worker thread. It should give up when `cancelled` becomes true.
    using FetchFactory = std::function<Update::Fetch(std::shared_ptr<const std::atomic_bool> cancelled)>;

    struct Options
    {
        QByteArray publicKey; // empty: updates are off
        QString currentVersion;
        FetchFactory fetch;
        QString settingsFile; // empty: the user's Vaultwerk settings
        QString downloadDirectory;
    };

    explicit UpdateService(Options options, QObject* parent = nullptr);
    ~UpdateService() override;

    bool enabled() const;
    bool busy() const;
    QString currentVersion() const;
    bool automaticChecks() const;
    void setAutomaticChecks(bool on);

    // What the last check or the remembered manifest says.
    const std::optional<Update::Release>& available() const;
    // Why the last manual check or download failed, or empty.
    QString lastError() const;
    bool upToDate() const;

    // At application start: clears old downloads, recalls an update found earlier and checks if one is due.
    void start();
    // Verifies again the manifest of an update found earlier. No network.
    void restoreCached();
    void checkIfDue();
    void checkNow();
    void download();
    // The verified installer, once, after downloadFinished(true).
    std::unique_ptr<StagedInstaller> takeInstaller();
    void cancel();

signals:
    // Emitted for every finished check; `manual` is false for the automatic one, whose errors are not reported.
    void checkFinished(bool manual);
    void downloadFinished(bool ready);
    void stateChanged();

private:
    std::unique_ptr<QSettings> settings() const;
    void startCheck(bool manual);
    void run(std::function<void()> work, std::function<void()> done);

    Options m_options;
    std::shared_ptr<std::atomic_bool> m_cancel;
    QPointer<QThread> m_thread;
    std::optional<Update::Release> m_available;
    std::unique_ptr<StagedInstaller> m_installer;
    QString m_error;
    bool m_upToDate = false;
    bool m_busy = false;
};

// The settings for the running application: the compiled-in key, the network and the temp directory.
UpdateService::Options defaultUpdateOptions(const QString& currentVersion);
} // namespace ProjectVault

#endif
