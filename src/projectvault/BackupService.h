/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_BACKUPSERVICE_H
#define PROJECTVAULT_BACKUPSERVICE_H

#include <QDateTime>
#include <QDir>
#include <QTemporaryDir>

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

private:
    friend class BackupService;
    QTemporaryDir m_stage;
    QDateTime m_created;
    bool m_authenticator = false;
};

class BackupService
{
public:
    static QString activeCatalog(const QDir& root, QString& error);
    static bool authenticatorRequired(const QDir& root);
    static bool rememberAuthenticator(const QDir& root, QString& error);
    static bool save(const QString& destination,
                     const QString& recoveryPassword,
                     const CatalogStore& catalog,
                     const QDir& payloadDirectory,
                     QString& error);
    static std::unique_ptr<PreparedRestore> prepare(const QDir& root,
                                                     const QString& source,
                                                     const QString& recoveryPassword,
                                                     const QString& originalCatalogPassword,
                                                     const QString& newCatalogPassword,
                                                     QString& error);
};
} // namespace ProjectVault

#endif
