/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_CATALOGSTORE_H
#define PROJECTVAULT_CATALOGSTORE_H

#include <QByteArray>
#include <QDir>
#include <QLockFile>
#include <QJsonObject>
#include <QSharedPointer>
#include <QString>
#include <QUuid>
#include <QVector>

class CompositeKey;

namespace ProjectVault
{
struct CatalogRecord
{
    QString name;
    QString project;
    QString service;
    QString environment;
    QString type;
    QString variable;
    QString protection;
    QString algorithm;
    QString rotated;
    QString due;
    QString notes;
    QString review;
    QString account;
    QString consoleUrl;
    QString username;
    QUuid id;
    bool hasPayload = false;
    bool payloadFile = false;
    // Standard tier: the value is one entry in the shared vault keyed by the catalog password.
    bool payloadShared = false;
    QUuid payloadId;
    QByteArray payloadDigest;
};

// Identifies the current generation of the shared Standard-tier vault. Each write produces a new
// generation file; the catalog records which generation is live and its encrypted-file digest.
struct SharedVaultReference
{
    QUuid generation;
    QByteArray digest;
};

struct CatalogFilters
{
    QString project;
    QString service;
    QString environment;
    QString type;
};

QVector<int> searchCatalog(const QVector<CatalogRecord>& records, const QString& query, const CatalogFilters& filters);
bool validConsoleUrl(const QString& value);
bool isProductionEnvironment(const QString& environment);

class CatalogStore
{
public:
    explicit CatalogStore(QString path);
    bool exists() const;
    bool isOpen() const;
    bool usesKey(const CompositeKey& key) const;
    bool open(const QString& password, bool create, QString& error);
    void close();
    // A non-null shared reference publishes a staged shared-vault generation together with the
    // catalog change. The previous generation is removed only after the catalog commit; on failure
    // the staged generation is discarded and the previous one stays live.
    bool saveRecord(CatalogRecord& record, QString& error, const SharedVaultReference* shared = nullptr);
    bool removeRecord(const QUuid& id, QString& error, const SharedVaultReference* shared = nullptr);
    QByteArray encryptedSnapshot(QString& error) const;
    // Re-keys the shared vault (new generation) before the catalog, so a failure leaves the
    // previous catalog and shared vault usable with the previous password.
    bool changePassword(const QString& password, QString& error);
    const QJsonObject& authenticator() const;
    bool saveAuthenticator(const QJsonObject& state, QString& error);
    const QVector<CatalogRecord>& records() const;
    const SharedVaultReference& sharedVault() const;
    QDir payloadDirectory() const;

private:
    bool write(const QVector<CatalogRecord>& records, QString& error, bool creating = false);
    bool commit(const QVector<CatalogRecord>& records, const SharedVaultReference* shared, QString& error);

    QString m_path;
    QLockFile m_lock;
    QSharedPointer<const CompositeKey> m_key;
    QByteArray m_fileHash;
    QVector<CatalogRecord> m_records;
    QJsonObject m_authenticator;
    SharedVaultReference m_shared;
};
} // namespace ProjectVault

#endif
