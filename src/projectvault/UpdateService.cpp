/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "UpdateService.h"

#include <QThread>

namespace ProjectVault
{
namespace
{
const auto AutomaticKey = QStringLiteral("updates/automatic");
const auto LastCheckKey = QStringLiteral("updates/lastCheck");
const auto ManifestKey = QStringLiteral("updates/manifest");
const auto SignatureKey = QStringLiteral("updates/signature");
} // namespace

UpdateService::UpdateService(Options options, QObject* parent)
    : QObject(parent)
    , m_options(std::move(options))
    , m_cancel(std::make_shared<std::atomic_bool>(false))
{
}

UpdateService::~UpdateService()
{
    cancel();
    if (m_thread) {
        m_thread->wait();
        delete m_thread;
    }
}

std::unique_ptr<QSettings> UpdateService::settings() const
{
    if (m_options.settingsFile.isEmpty()) {
        return std::make_unique<QSettings>(QStringLiteral("Vaultwerk"), QStringLiteral("UI"));
    }
    return std::make_unique<QSettings>(m_options.settingsFile, QSettings::IniFormat);
}

bool UpdateService::enabled() const
{
    return m_options.publicKey.size() == Update::PublicKeyBytes && m_options.fetch;
}

bool UpdateService::busy() const
{
    return m_busy;
}

QString UpdateService::currentVersion() const
{
    return m_options.currentVersion;
}

bool UpdateService::automaticChecks() const
{
    return settings()->value(AutomaticKey, true).toBool();
}

void UpdateService::setAutomaticChecks(bool on)
{
    settings()->setValue(AutomaticKey, on);
}

const std::optional<Update::Release>& UpdateService::available() const
{
    return m_available;
}

QString UpdateService::lastError() const
{
    return m_error;
}

bool UpdateService::upToDate() const
{
    return m_upToDate;
}

void UpdateService::start()
{
    if (!enabled()) {
        return;
    }
    StagedInstaller::removeStale(m_options.downloadDirectory);
    restoreCached();
    checkIfDue();
}

void UpdateService::restoreCached()
{
    if (!enabled()) {
        return;
    }
    const auto store = settings();
    const auto manifest = store->value(ManifestKey).toByteArray();
    if (manifest.isEmpty()) {
        return;
    }
    QString ignored;
    m_available = Update::verifyRelease(manifest, store->value(SignatureKey).toByteArray(), m_options.publicKey,
                                        m_options.currentVersion, ignored);
    emit stateChanged();
}

void UpdateService::checkIfDue()
{
    if (!enabled() || m_busy) {
        return;
    }
    const auto last = QDateTime::fromString(settings()->value(LastCheckKey).toString(), Qt::ISODate);
    if (Update::automaticCheckDue(automaticChecks(), last, QDateTime::currentDateTimeUtc())) {
        startCheck(false);
    }
}

void UpdateService::checkNow()
{
    if (enabled() && !m_busy) {
        startCheck(true);
    }
}

void UpdateService::startCheck(bool manual)
{
    // Recorded before the request, so a failing check is not repeated at every start.
    settings()->setValue(LastCheckKey, QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
    m_error.clear();
    m_upToDate = false;
    // A fresh flag per job, made before the work captures it.
    m_cancel = std::make_shared<std::atomic_bool>(false);
    auto result = std::make_shared<Update::CheckResult>();
    run(
        [result, factory = m_options.fetch, cancelled = m_cancel, key = m_options.publicKey,
         version = m_options.currentVersion] {
            *result = Update::checkForUpdate(factory(cancelled), key, version);
        },
        [this, result, manual] {
            if (result->status == Update::Status::Available) {
                m_available = result->release;
                const auto store = settings();
                store->setValue(ManifestKey, result->release->manifestBytes);
                store->setValue(SignatureKey, result->release->signature);
            } else if (result->status == Update::Status::UpToDate) {
                m_available.reset();
                m_upToDate = true;
                const auto store = settings();
                store->remove(ManifestKey);
                store->remove(SignatureKey);
            } else if (manual) {
                m_error = result->error;
            }
            emit stateChanged();
            emit checkFinished(manual);
        });
}

void UpdateService::download()
{
    if (!enabled() || m_busy || !m_available) {
        return;
    }
    m_error.clear();
    m_installer.reset();
    m_cancel = std::make_shared<std::atomic_bool>(false);
    struct Result
    {
        std::unique_ptr<StagedInstaller> installer;
        QString error;
    };
    auto result = std::make_shared<Result>();
    run(
        [result, factory = m_options.fetch, cancelled = m_cancel, release = *m_available,
         directory = m_options.downloadDirectory] {
            const auto download = Update::downloadInstaller(factory(cancelled), release);
            if (!download.ok) {
                result->error = download.error;
                return;
            }
            StagedInstaller::removeStale(directory);
            result->installer = StagedInstaller::create(download.body, release.manifest, directory, result->error);
        },
        [this, result] {
            m_installer = std::move(result->installer);
            m_error = result->error;
            emit stateChanged();
            emit downloadFinished(m_installer != nullptr);
        });
}

std::unique_ptr<StagedInstaller> UpdateService::takeInstaller()
{
    return std::move(m_installer);
}

void UpdateService::cancel()
{
    m_cancel->store(true);
}

void UpdateService::run(std::function<void()> work, std::function<void()> done)
{
    m_busy = true;
    auto* thread = QThread::create(std::move(work));
    m_thread = thread;
    connect(thread, &QThread::finished, this, [this, thread, done = std::move(done), cancelled = m_cancel] {
        thread->deleteLater();
        m_busy = false;
        // A cancelled job changes nothing.
        if (!cancelled->load()) {
            done();
        } else {
            emit stateChanged();
        }
    });
    thread->start();
    emit stateChanged();
}
} // namespace ProjectVault
