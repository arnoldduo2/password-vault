/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "CatalogStore.h"

#include "core/CustomData.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "format/KeePass2.h"
#include "format/KeePass2Reader.h"
#include "format/KeePass2Writer.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QSaveFile>
#include <QSet>
#include <QStringList>
#include <QUrl>

#include <algorithm>

namespace ProjectVault
{
namespace
{
const auto SchemaKey = QStringLiteral("Vaultwerk.Catalog.Schema");
const auto SchemaValue = QStringLiteral("1");
const auto PayloadKey = QStringLiteral("Vaultwerk.Payload");
const auto PayloadIdKey = QStringLiteral("Vaultwerk.PayloadId");
const auto PayloadDigestKey = QStringLiteral("Vaultwerk.PayloadSha256");
const auto AuthenticatorKey = QStringLiteral("Vaultwerk.Authenticator");
const QPair<QString, QString CatalogRecord::*> Fields[] = {
    {QStringLiteral("Project"), &CatalogRecord::project},
    {QStringLiteral("Service"), &CatalogRecord::service},
    {QStringLiteral("Environment"), &CatalogRecord::environment},
    {QStringLiteral("Type"), &CatalogRecord::type},
    {QStringLiteral("Variable"), &CatalogRecord::variable},
    {QStringLiteral("Protection"), &CatalogRecord::protection},
    {QStringLiteral("Algorithm"), &CatalogRecord::algorithm},
    {QStringLiteral("Rotated"), &CatalogRecord::rotated},
    {QStringLiteral("RotationDue"), &CatalogRecord::due},
    {QStringLiteral("Notes"), &CatalogRecord::notes},
    {QStringLiteral("Review"), &CatalogRecord::review},
    {QStringLiteral("Account"), &CatalogRecord::account},
    {QStringLiteral("ConsoleUrl"), &CatalogRecord::consoleUrl},
};

QString message(const char* text)
{
    return QCoreApplication::translate("CatalogStore", text);
}

QByteArray fingerprint(QFile& file)
{
    QCryptographicHash hash(QCryptographicHash::Sha256);
    return hash.addData(&file) ? hash.result() : QByteArray();
}

bool validRecord(const CatalogRecord& record)
{
    return !record.name.trimmed().isEmpty() && !record.project.isEmpty() && !record.service.isEmpty()
           && !record.environment.isEmpty() && !record.type.isEmpty()
           && (record.consoleUrl.isEmpty() || validConsoleUrl(record.consoleUrl));
}
} // namespace

bool validConsoleUrl(const QString& value)
{
    const QUrl url(value, QUrl::StrictMode);
    return url.isValid() && url.scheme() == QStringLiteral("https") && !url.host().isEmpty()
           && !url.authority().contains(QLatin1Char('@')) && !url.hasQuery() && !url.hasFragment();
}

QVector<int> searchCatalog(const QVector<CatalogRecord>& records, const QString& query, const CatalogFilters& filters)
{
    QVector<int> matches;
    const auto term = query.trimmed();
    for (qsizetype i = 0; i < records.size(); ++i) {
        const auto& record = records[i];
        if ((!filters.project.isEmpty() && record.project != filters.project)
            || (!filters.service.isEmpty() && record.service != filters.service)
            || (!filters.environment.isEmpty() && record.environment != filters.environment)
            || (!filters.type.isEmpty() && record.type != filters.type)) {
            continue;
        }
        const QStringList searchable{
            record.name, record.project, record.service, record.environment, record.variable, record.account, record.type};
        if (term.isEmpty() || std::any_of(searchable.cbegin(), searchable.cend(), [&term](const QString& field) {
                return field.contains(term, Qt::CaseInsensitive);
            })) {
            matches.append(static_cast<int>(i));
        }
    }
    return matches;
}

CatalogStore::CatalogStore(QString path)
    : m_path(std::move(path))
    , m_lock(m_path + QStringLiteral(".lock"))
{
    m_lock.setStaleLockTime(0);
}

bool CatalogStore::exists() const
{
    return QFileInfo::exists(m_path) || QFileInfo(m_path).isSymLink();
}

bool CatalogStore::isOpen() const
{
    return !m_key.isNull();
}

bool CatalogStore::usesKey(const CompositeKey& key) const
{
    if (!isOpen()) {
        return false;
    }
    auto catalogKey = m_key->rawKey();
    auto candidate = key.rawKey();
    const bool same = !catalogKey.isEmpty() && catalogKey == candidate;
    catalogKey.fill(0);
    candidate.fill(0);
    return same;
}

bool CatalogStore::open(const QString& password, bool create, QString& error)
{
    close();
    if (password.isEmpty() || m_path.isEmpty()) {
        error = message("A catalog password and a writable catalog location are required.");
        return false;
    }
    if (create && !QDir().mkpath(QFileInfo(m_path).absolutePath())) {
        error = message("The catalog directory could not be created.");
        return false;
    }
    if (!m_lock.tryLock(0)) {
        error = message("The catalog is busy or its directory cannot be written. Close any other Vaultwerk window and retry.");
        return false;
    }
    if (QFileInfo(m_path).isSymLink() || create == exists()) {
        error = message("The catalog location changed. Reopen the vault and try again.");
        close();
        return false;
    }

    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(password));
    m_key = key;
    if (create) {
        if (write({}, error, true)) {
            return true;
        }
        close();
        return false;
    }

    QFile source(m_path);
    Database db;
    KeePass2Reader reader;
    if (!source.open(QIODevice::ReadOnly) || (m_fileHash = fingerprint(source)).isEmpty() || !source.seek(0)
        || !reader.readDatabase(&source, m_key, &db)) {
        error = message("Could not unlock the catalog. Check the master password and catalog file.");
        close();
        return false;
    }
    if (db.metadata()->customData()->value(SchemaKey) != SchemaValue || !db.rootGroup()->children().isEmpty()) {
        error = message("This file is not a supported Vaultwerk catalog.");
        close();
        return false;
    }
    if (db.metadata()->customData()->contains(AuthenticatorKey)) {
        m_authenticator = QJsonDocument::fromJson(db.metadata()->customData()->value(AuthenticatorKey).toUtf8()).object();
        if (m_authenticator.isEmpty() || m_authenticator.value(QStringLiteral("seed")).toString().isEmpty()
            || m_authenticator.value(QStringLiteral("recoveryHash")).toString().size() != 64
            || !m_authenticator.value(QStringLiteral("lastStep")).isDouble()) {
            error = message("The catalog authenticator settings are damaged.");
            close();
            return false;
        }
    }
    QSet<QUuid> ids;
    for (const auto* entry : db.rootGroup()->entries()) {
        CatalogRecord record;
        record.id = entry->uuid();
        record.name = entry->title();
        const auto kind = entry->customData()->value(PayloadKey);
        record.payloadFile = kind == QStringLiteral("file");
        record.hasPayload = record.payloadFile || kind == QStringLiteral("1");
        const auto storedId = entry->customData()->value(PayloadIdKey);
        const auto storedDigest = entry->customData()->value(PayloadDigestKey).toLatin1();
        record.payloadId = QUuid(storedId);
        record.payloadDigest = QByteArray::fromHex(storedDigest);
        if ((!storedId.isEmpty() && record.payloadId.isNull())
            || (!storedDigest.isEmpty() && (record.payloadDigest.size() != 32 || record.payloadDigest.toHex() != storedDigest))) {
            error = message("A credential file reference is damaged.");
            close();
            return false;
        }
        for (const auto& field : Fields) {
            record.*(field.second) = entry->customData()->value(field.first);
        }
        if (record.id.isNull() || ids.contains(record.id) || !validRecord(record) || !entry->password().isEmpty()) {
            error = message("The catalog contains an invalid record.");
            close();
            return false;
        }
        ids.insert(record.id);
        m_records.append(record);
    }
    return true;
}

void CatalogStore::close()
{
    m_records.clear();
    m_authenticator = {};
    m_key.clear();
    m_fileHash.clear();
    m_lock.unlock();
}

bool CatalogStore::saveRecord(CatalogRecord& record, QString& error)
{
    if (!isOpen() || !validRecord(record)) {
        error = message("Unlock the catalog and enter valid credential metadata.");
        return false;
    }
    auto next = m_records;
    auto replacement = record;
    if (record.id.isNull()) {
        replacement.id = QUuid::createUuid();
        next.append(replacement);
    } else {
        const auto index = std::find_if(next.begin(), next.end(), [&record](const CatalogRecord& current) {
            return current.id == record.id;
        });
        if (index == next.end()) {
            error = message("The credential no longer exists in this catalog.");
            return false;
        }
        *index = replacement;
    }
    if (!write(next, error)) {
        return false;
    }
    m_records = std::move(next);
    record = std::move(replacement);
    return true;
}

const QVector<CatalogRecord>& CatalogStore::records() const
{
    return m_records;
}

bool CatalogStore::removeRecord(const QUuid& id, QString& error)
{
    auto next = m_records;
    const auto existing = std::find_if(next.begin(), next.end(), [&id](const CatalogRecord& record) {
        return record.id == id;
    });
    if (!isOpen() || existing == next.end()) {
        error = message("The credential no longer exists in the unlocked catalog.");
        return false;
    }
    next.erase(existing);
    if (!write(next, error)) {
        return false;
    }
    m_records = std::move(next);
    return true;
}

const QJsonObject& CatalogStore::authenticator() const
{
    return m_authenticator;
}

bool CatalogStore::saveAuthenticator(const QJsonObject& state, QString& error)
{
    if (!isOpen() || state.isEmpty()) {
        error = message("Unlock the catalog before changing Authenticator.");
        return false;
    }
    const auto previous = m_authenticator;
    m_authenticator = state;
    if (write(m_records, error)) {
        return true;
    }
    m_authenticator = previous;
    return false;
}

QByteArray CatalogStore::encryptedSnapshot(QString& error) const
{
    QFile source(m_path);
    if (isOpen() && !QFileInfo(m_path).isSymLink() && source.open(QIODevice::ReadOnly)
        && source.size() <= 64 * 1024 * 1024) {
        const auto bytes = source.readAll();
        if (!m_fileHash.isEmpty() && QCryptographicHash::hash(bytes, QCryptographicHash::Sha256) == m_fileHash) {
            return bytes;
        }
    }
    error = message("The catalog snapshot could not be read. Lock and reopen the catalog before backing up.");
    return {};
}

bool CatalogStore::changePassword(const QString& password, QString& error)
{
    if (!isOpen() || password.trimmed().isEmpty()) {
        error = message("An unlocked catalog and a new password are required.");
        return false;
    }
    const auto oldKey = m_key;
    auto newKey = QSharedPointer<CompositeKey>::create();
    newKey->addKey(QSharedPointer<PasswordKey>::create(password));
    m_key = newKey;
    if (write(m_records, error)) {
        return true;
    }
    m_key = oldKey;
    return false;
}

bool CatalogStore::write(const QVector<CatalogRecord>& records, QString& error, bool creating)
{
    // All changes are staged in memory and published only after the KDBX commit succeeds.
    Database db;
    db.metadata()->setName(QStringLiteral("Vaultwerk Catalog"));
    db.metadata()->customData()->set(SchemaKey, SchemaValue);
    if (!m_authenticator.isEmpty()) {
        db.metadata()->customData()->set(
            AuthenticatorKey, QString::fromUtf8(QJsonDocument(m_authenticator).toJson(QJsonDocument::Compact)));
    }
    db.rootGroup()->setAutoTypeEnabled(Group::Disable);
    db.setKdf(KeePass2::uuidToKdf(KeePass2::KDF_ARGON2ID));
    if (!db.setKey(m_key)) {
        error = message("The catalog key could not be initialized.");
        return false;
    }
    for (const auto& record : records) {
        auto* entry = new Entry();
        entry->setUuid(record.id);
        entry->setTitle(record.name);
        if (record.hasPayload) {
            entry->customData()->set(PayloadKey, record.payloadFile ? QStringLiteral("file") : QStringLiteral("1"));
            if (!record.payloadId.isNull()) {
                entry->customData()->set(PayloadIdKey, record.payloadId.toString(QUuid::WithoutBraces));
            }
            if (!record.payloadDigest.isEmpty()) {
                entry->customData()->set(PayloadDigestKey, QString::fromLatin1(record.payloadDigest.toHex()));
            }
        }
        for (const auto& field : Fields) {
            const auto& value = record.*(field.second);
            if (!value.isEmpty()) {
                entry->customData()->set(field.first, value);
            }
        }
        entry->setGroup(db.rootGroup());
    }

    QFile current(m_path);
    QSaveFile output(m_path);
    output.setDirectWriteFallback(false);
    KeePass2Writer writer;
    if (!output.open(QIODevice::WriteOnly) || !writer.writeDatabase(&output, &db)) {
        error = message("Could not write the encrypted catalog. The previous version was retained.");
        return false;
    }
    if (QFileInfo(m_path).isSymLink()
        || (creating ? exists()
                     : m_fileHash.isEmpty() || !current.open(QIODevice::ReadOnly) || fingerprint(current) != m_fileHash)) {
        error = message("The catalog changed on disk. Lock and reopen it before saving.");
        return false;
    }
    current.close();
    if (!output.commit()) {
        error = message("Could not commit the catalog. The previous version was retained.");
        return false;
    }
    m_fileHash = current.open(QIODevice::ReadOnly) ? fingerprint(current) : QByteArray();
    return true;
}
} // namespace ProjectVault
