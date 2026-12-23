/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_BACKUPSERVICE_H
#define PROJECTVAULT_BACKUPSERVICE_H

#include <QDateTime>
#include <QDir>
#include <QTemporaryDir>

#include <functional>
#include <memory>

namespace ProjectVault
{
class CatalogStore;

class PreparedRestore
{
public:
    explicit PreparedRestore(const QString& stagingTemplate);
    QDateTime created() const;
    bool activate(const QDir& root, QString& error);
    // The restored vault also needs Windows Hello or its recovery key.
    bool isProtected() const;

private:
    friend class BackupService;
    QTemporaryDir m_stage;
    QDateTime m_created;
    bool m_authenticator = false;
    bool m_protected = false;
};

class BackupService
{
public:
    // Supplies the second-factor secret for a Hello-protected catalog from its wrapped blob; empty to give up.
    using SecondFactor = std::function<QByteArray(const QByteArray& blob, QString& error)>;

    static QString activeCatalog(const QDir& root, QString& error);
    static bool authenticatorRequired(const QDir& root);
    static bool rememberAuthenticator(const QDir& root, QString& error);
    // `snapshot` is an earlier encryptedSnapshot() of the same catalog to save instead of the file as it is now; since
    // then no value may have changed.
    static bool save(const QString& destination,
                     const QString& recoveryPassword,
                     const CatalogStore& catalog,
                     const QDir& payloadDirectory,
                     QString& error,
                     const QByteArray& snapshot = {});
    static std::unique_ptr<PreparedRestore> prepare(const QDir& root,
                                                     const QString& source,
                                                     const QString& recoveryPassword,
                                                     const QString& originalCatalogPassword,
                                                     const QString& newCatalogPassword,
                                                     QString& error,
                                                     const SecondFactor& secondFactor = {});
};
} // namespace ProjectVault

#endif
