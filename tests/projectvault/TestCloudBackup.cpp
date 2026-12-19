/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/BackupService.h"
#include "projectvault/CatalogStore.h"
#include "projectvault/CloudBackup.h"
#include "crypto/Crypto.h"

#include <QApplication>
#include <QFile>
#include <QSslConfiguration>
#include <QSslSocket>
#include <QTemporaryDir>

#include <cstdio>
#include <cstdlib>

namespace
{
void require(bool condition, const QString& stage, const QString& error = {})
{
    if (!condition) {
        std::fprintf(stderr, "%s: %s\n", qPrintable(stage), qPrintable(error));
        std::exit(1);
    }
}
}

int main(int argc, char* argv[])
{
    QApplication app(argc, argv);
    const auto arguments = app.arguments();
    require(arguments.size() == 3 && Crypto::init(), QStringLiteral("Initialize native cloud backup test"));
    require(QSslSocket::setActiveBackend(QStringLiteral("schannel")), QStringLiteral("Use packaged Windows TLS backend"));
    auto tls = QSslConfiguration::defaultConfiguration();
    require(tls.addCaCertificates(arguments[2]), QStringLiteral("Trust loopback test certificate"));
    QSslConfiguration::setDefaultConfiguration(tls);

    QTemporaryDir temp;
    require(temp.isValid(), QStringLiteral("Create disposable test profile"));
    const QDir profile(temp.path());
    const auto master = QStringLiteral("synthetic test catalog password");
    const auto recovery = QStringLiteral("synthetic test backup recovery");
    QString error;
    ProjectVault::CatalogStore catalog(profile.filePath(QStringLiteral("catalog.kdbx")));
    require(catalog.open(master, true, error), QStringLiteral("Create fixture catalog"), error);
    ProjectVault::CatalogRecord record;
    record.name = QStringLiteral("Fixture login");
    record.projects = {QStringLiteral("Fixture project")};
    record.service = QStringLiteral("Fixture service");
    record.environment = QStringLiteral("Development");
    record.type = QStringLiteral("Password");
    require(catalog.saveRecord(record, error), QStringLiteral("Save fixture catalog record"), error);
    const auto backup = profile.filePath(QStringLiteral("original.vwbak"));
    require(ProjectVault::BackupService::save(backup, recovery, catalog, profile, error),
            QStringLiteral("Create real encrypted backup"),
            error);

    ProjectVault::CloudBackup account(ProjectVault::BackupProvider::MyStorage, profile, nullptr);
    require(account.connectAccount(arguments[1], QStringLiteral("synthetic-desktop-key"), error),
            QStringLiteral("Authenticate to loopback gateway"),
            error);
    require(account.upload(backup, error), QStringLiteral("Upload encrypted backup"), error);
    const auto items = account.list(error);
    require(items.size() == 1, QStringLiteral("List the uploaded backup"), error);
    const auto downloaded = profile.filePath(QStringLiteral("downloaded.vwbak"));
    const ProjectVault::CloudBackupFile traversal{QStringLiteral(".."), QStringLiteral(".."), {}};
    require(!account.download(traversal, downloaded, error) && !QFile::exists(downloaded),
            QStringLiteral("Reject traversal remote ID before download"));
    require(account.download(items.first(), downloaded, error), QStringLiteral("Download encrypted backup"), error);
    require(!account.download(items.first(), downloaded, error),
            QStringLiteral("Refuse overwriting an existing download destination"));
    QFile originalFile(backup);
    QFile downloadedFile(downloaded);
    require(originalFile.open(QIODevice::ReadOnly) && downloadedFile.open(QIODevice::ReadOnly)
                && originalFile.readAll() == downloadedFile.readAll(),
            QStringLiteral("Verify byte-exact round trip"));
    const QDir restoreRoot(profile.filePath(QStringLiteral("restored")));
    auto candidate = ProjectVault::BackupService::prepare(restoreRoot, downloaded, recovery, master, {}, error);
    require(candidate && candidate->activate(restoreRoot, error), QStringLiteral("Validate and activate downloaded backup"), error);
    const auto restoredPath = ProjectVault::BackupService::activeCatalog(restoreRoot, error);
    ProjectVault::CatalogStore restored(restoredPath);
    require(restored.open(master, false, error) && restored.records().size() == 1 && restored.records().first().id == record.id,
            QStringLiteral("Open restored catalog and verify the record ID"),
            error);
    std::puts("Native MyStorage upload, listing, download, and restore passed.");
}
