/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_CATALOGSTORE_H
#define PROJECTVAULT_CATALOGSTORE_H

#include <QByteArray>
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
    QUuid id;
    bool hasPayload = false;
    bool payloadFile = false;
    QUuid payloadId;
    QByteArray payloadDigest;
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

class CatalogStore
{
public:
    explicit CatalogStore(QString path);
    bool exists() const;
    bool isOpen() const;
    bool usesKey(const CompositeKey& key) const;
    bool open(const QString& password, bool create, QString& error);
    void close();
    bool saveRecord(CatalogRecord& record, QString& error);
    bool removeRecord(const QUuid& id, QString& error);
    QByteArray encryptedSnapshot(QString& error) const;
    bool changePassword(const QString& password, QString& error);
    const QJsonObject& authenticator() const;
    bool saveAuthenticator(const QJsonObject& state, QString& error);
    const QVector<CatalogRecord>& records() const;

private:
    bool write(const QVector<CatalogRecord>& records, QString& error, bool creating = false);

    QString m_path;
    QLockFile m_lock;
    QSharedPointer<const CompositeKey> m_key;
    QByteArray m_fileHash;
    QVector<CatalogRecord> m_records;
    QJsonObject m_authenticator;
};
} // namespace ProjectVault

#endif
