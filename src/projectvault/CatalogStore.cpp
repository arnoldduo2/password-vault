/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "CatalogStore.h"
#include "ItemTypes.h"
#include "PayloadStore.h"

#include "core/CustomData.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "format/KeePass2.h"
#include "format/KeePass2Reader.h"
#include "format/KeePass2Writer.h"
#include "keys/CompositeKey.h"
#include "keys/FileKey.h"
#include "keys/PasswordKey.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDate>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QStringList>
#include <QUrl>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <dpapi.h>

#include <algorithm>

namespace ProjectVault
{
namespace
{
const auto SchemaKey = QStringLiteral("Vaultwerk.Catalog.Schema");
constexpr int LegacySchema = 1;
const auto ProjectTagsKey = QStringLiteral("ProjectTags");
const auto AppTagsKey = QStringLiteral("AppTags");
const auto HistoryKey = QStringLiteral("History");
const auto AccountKey = QStringLiteral("IsAccount");
const auto RotationDaysKey = QStringLiteral("RotationDays");
const auto UpdatedKey = QStringLiteral("Updated");
const auto LinkedIdKey = QStringLiteral("LinkedId");
const auto LegacyProjectKey = QStringLiteral("Project");
const int MaxRotationDays = 3650;
const int MaxHistory = 20;
const auto PayloadKey = QStringLiteral("Vaultwerk.Payload");
const auto PayloadIdKey = QStringLiteral("Vaultwerk.PayloadId");
const auto PayloadDigestKey = QStringLiteral("Vaultwerk.PayloadSha256");
const auto AuthenticatorKey = QStringLiteral("Vaultwerk.Authenticator");
const auto SignInKey = QStringLiteral("Vaultwerk.SignIn");
const auto BrowserKey = QStringLiteral("Vaultwerk.Browser");
const auto SharedPayload = QStringLiteral("shared");
const auto PayloadStoreKey = QStringLiteral("Vaultwerk.PayloadStore");
// Public header data: readable before unlocking, authenticated by the file's HMAC.
const auto ProtectionKey = QStringLiteral("Vaultwerk.Hello");
const int SecretSize = 32;
const auto SharedVaultKey = QStringLiteral("Vaultwerk.SharedVault");
const auto SharedDigestKey = QStringLiteral("Vaultwerk.SharedVaultSha256");
const QPair<QString, QString CatalogRecord::*> Fields[] = {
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
    {QStringLiteral("Username"), &CatalogRecord::username},
    {QStringLiteral("OriginalName"), &CatalogRecord::originalName},
    {QStringLiteral("LastFour"), &CatalogRecord::lastFour},
    {QStringLiteral("Expires"), &CatalogRecord::expires},
    {QStringLiteral("Network"), &CatalogRecord::network},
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

// Trims, drops empties and removes case-insensitive duplicates, keeping the first spelling.
QStringList cleanTags(const QStringList& tags)
{
    QStringList cleaned;
    QSet<QString> seen;
    for (const auto& tag : tags) {
        const auto trimmed = tag.trimmed();
        if (!trimmed.isEmpty() && !seen.contains(trimmed.toCaseFolded())) {
            seen.insert(trimmed.toCaseFolded());
            cleaned.append(trimmed);
        }
    }
    return cleaned;
}

QString encodeList(const QStringList& list)
{
    return QString::fromUtf8(QJsonDocument(QJsonArray::fromStringList(list)).toJson(QJsonDocument::Compact));
}

QStringList decodeList(const QString& json)
{
    QStringList list;
    const auto array = QJsonDocument::fromJson(json.toUtf8()).array();
    for (const auto& value : array) {
        list.append(value.toString());
    }
    return list;
}

void normalize(CatalogRecord& record)
{
    record.projects = cleanTags(record.projects);
    record.apps = cleanTags(record.apps);
    record.rotationDays = std::clamp(record.rotationDays, 0, MaxRotationDays);
    while (record.history.size() > MaxHistory) {
        record.history.removeLast();
    }
    // The catalog shows these without a password, so anything but four characters and a month is dropped.
    static const QRegularExpression four(QStringLiteral("\\A[0-9A-Z]{4}\\z"));
    static const QRegularExpression month(QStringLiteral("\\A20[0-9]{2}-(0[1-9]|1[0-2])\\z"));
    const bool payment = isPayment(record);
    if (!payment || !four.match(record.lastFour).hasMatch()) {
        record.lastFour.clear();
    }
    if (!payment || !month.match(record.expires).hasMatch()) {
        record.expires.clear();
    }
    if (!payment) {
        record.network.clear();
    }
}

// The password, plus the second-factor secret as the key's second part (what KDBX calls a raw key file).
QSharedPointer<CompositeKey> compositeKey(const QString& password, const QByteArray& secret)
{
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(password));
    if (secret.size() == SecretSize) {
        auto part = QSharedPointer<FileKey>::create();
        part->setRawKey(secret);
        key->addKey(part);
    }
    return key;
}

bool validRecord(const CatalogRecord& record)
{
    // Accounts, and the types that say so (see ItemTypes), need no project or app tag.
    return !record.name.trimmed().isEmpty() && !record.type.isEmpty()
           && (record.isAccount || !itemType(record.type).needsTag || !record.projects.isEmpty()
               || !record.apps.isEmpty())
           && (record.consoleUrl.isEmpty() || validConsoleUrl(record.consoleUrl));
}
} // namespace

std::optional<LinkKind> linkKind(const QString& type)
{
    return itemType(type).link;
}

std::optional<LinkKind> linkKind(const CatalogRecord& record)
{
    return record.isAccount ? std::nullopt : linkKind(record.type);
}

bool isProductionEnvironment(const QString& environment)
{
    const auto name = environment.trimmed();
    return name.compare(QStringLiteral("Production"), Qt::CaseInsensitive) == 0
           || name.compare(QStringLiteral("Prod"), Qt::CaseInsensitive) == 0;
}

bool validConsoleUrl(const QString& value)
{
    const QUrl url(value, QUrl::StrictMode);
    return url.isValid() && url.scheme() == QStringLiteral("https") && !url.host().isEmpty()
           && !url.authority().contains(QLatin1Char('@')) && !url.hasQuery() && !url.hasFragment();
}

QString exportFileName(const CatalogRecord& record)
{
    // Trims spaces and trailing dots and replaces what a Windows file name cannot hold.
    const auto safe = [](QString name) {
        static const QRegularExpression unsafe(QStringLiteral("[\\x00-\\x1F<>:\"/\\\\|?*]"));
        name = name.replace(unsafe, QStringLiteral("_")).trimmed();
        while (name.endsWith(QLatin1Char('.')) || name.endsWith(QLatin1Char(' '))) {
            name.chop(1);
        }
        static const QRegularExpression device(QStringLiteral("^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\\..*)?$"),
                                               QRegularExpression::CaseInsensitiveOption);
        return device.match(name).hasMatch() ? QLatin1Char('_') + name : name;
    };
    // Only the last path part of a stored name is used, whatever the catalog holds.
    auto original = record.originalName;
    original.replace(QLatin1Char('\\'), QLatin1Char('/'));
    original = safe(original.section(QLatin1Char('/'), -1));
    if (!original.isEmpty()) {
        return original;
    }
    const auto& extension = itemType(record.type).extension;
    auto name = safe(record.name);
    if (name.isEmpty()) {
        name = QStringLiteral("credential");
    }
    return name.endsWith(extension, Qt::CaseInsensitive) ? name : name + extension;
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

const QString& CatalogStore::path() const
{
    return m_path;
}

bool CatalogStore::isOpen() const
{
    return !m_key.isNull() || isSealed();
}

bool CatalogStore::isSealed() const
{
    return !m_sealedKey.isEmpty();
}

void CatalogStore::sealKey()
{
    if (!m_key) {
        return;
    }
    // One or two parts of 32 bytes, which is a multiple of the block size CryptProtectMemory asks for.
    QByteArray parts;
    parts.reserve(2 * SecretSize);
    for (const auto& part : m_key->keys()) {
        auto raw = part->rawKey();
        parts.append(raw);
        raw.fill(0);
    }
    if (parts.size() != SecretSize * m_key->keys().size() || parts.size() % CRYPTPROTECTMEMORY_BLOCK_SIZE != 0
        || !CryptProtectMemory(parts.data(), static_cast<DWORD>(parts.size()), CRYPTPROTECTMEMORY_SAME_PROCESS)) {
        parts.fill(0);
        close();
        return;
    }
    m_sealedKey = parts;
    m_key.clear();
}

void CatalogStore::unsealKey()
{
    if (!isSealed()) {
        return;
    }
    m_key = key();
    m_sealedKey.clear();
    if (!m_key) {
        close();
    }
}

QSharedPointer<const CompositeKey> CatalogStore::key() const
{
    if (!isSealed()) {
        return m_key;
    }
    auto parts = m_sealedKey;
    if (!CryptUnprotectMemory(parts.data(), static_cast<DWORD>(parts.size()), CRYPTPROTECTMEMORY_SAME_PROCESS)) {
        return {};
    }
    auto password = parts.first(SecretSize);
    auto secret = parts.sliced(SecretSize);
    parts.fill(0);
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(PasswordKey::fromRawKey(password));
    if (!secret.isEmpty()) {
        auto part = QSharedPointer<FileKey>::create();
        part->setRawKey(secret);
        key->addKey(part);
    }
    password.fill(0);
    secret.fill(0);
    return key;
}

KeyAccess::KeyAccess(const CatalogStore& store)
    : m_key(store.key())
{
}

QSharedPointer<const CompositeKey> KeyAccess::key() const
{
    return m_key;
}

bool CatalogStore::usesKey(const CompositeKey& key) const
{
    const auto own = this->key();
    if (!own) {
        return false;
    }
    auto catalogKey = own->rawKey();
    auto candidate = key.rawKey();
    const bool same = !catalogKey.isEmpty() && catalogKey == candidate;
    catalogKey.fill(0);
    candidate.fill(0);
    return same;
}

QByteArray CatalogStore::protectionBlob() const
{
    QFile source(m_path);
    Database db;
    KeePass2Reader reader;
    // With no key the reader stops after the unencrypted header.
    if (QFileInfo(m_path).isSymLink() || !source.open(QIODevice::ReadOnly) || !reader.readDatabase(&source, {}, &db)) {
        return {};
    }
    return db.publicCustomData().value(ProtectionKey).toByteArray();
}

bool CatalogStore::isProtected() const
{
    return isOpen() && !m_protectionBlob.isEmpty();
}

bool CatalogStore::matchesSecret(const QByteArray& secret) const
{
    const auto own = key();
    if (!own || !isProtected() || secret.size() != SecretSize || own->keys().size() != 2) {
        return false;
    }
    FileKey part;
    part.setRawKey(secret);
    return own->keys().at(1)->rawKey() == part.rawKey();
}

QSharedPointer<CompositeKey> CatalogStore::keyFor(const QString& password) const
{
    auto key = compositeKey(password, {});
    const auto own = this->key();
    if (own && isProtected() && own->keys().size() == 2) {
        key->addKey(own->keys().at(1));
    }
    return key;
}

bool CatalogStore::open(const QString& password, bool create, QString& error, const QByteArray& secret)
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

    const auto blob = create ? QByteArray() : protectionBlob();
    if (!blob.isEmpty() && secret.size() != SecretSize) {
        error = message("This vault also needs Windows Hello or its recovery key.");
        close();
        return false;
    }
    const QSharedPointer<const CompositeKey> typed = compositeKey(password, blob.isEmpty() ? QByteArray() : secret);
    m_key = typed;
    m_protectionBlob = blob;
    if (create) {
        if (write({}, error, true)) {
            m_loadedSchema = CatalogSchema;
            return true;
        }
        close();
        return false;
    }

    QFile source(m_path);
    Database db;
    KeePass2Reader reader;
    if (!source.open(QIODevice::ReadOnly) || (m_fileHash = fingerprint(source)).isEmpty() || !source.seek(0)
        || !reader.readDatabase(&source, typed, &db)) {
        error = blob.isEmpty()
                    ? message("Could not unlock the catalog. Check the master password and catalog file.")
                    : message("Could not unlock the catalog. Check the master password, recovery key and catalog file.");
        close();
        return false;
    }
    // Reading it runs a nested event loop, in which the computer can lock and everything is closed.
    if (m_key != typed) {
        error = message("The vault was locked while it was being opened.");
        close();
        return false;
    }
    const auto schemaText = db.metadata()->customData()->value(SchemaKey);
    const int schema = schemaText.toInt();
    if (schema < LegacySchema || schema > CatalogSchema || schemaText != QString::number(schema)
        || !db.rootGroup()->children().isEmpty()) {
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
    if (db.metadata()->customData()->contains(SignInKey)) {
        const auto policy = QJsonDocument::fromJson(db.metadata()->customData()->value(SignInKey).toUtf8());
        if (!policy.isObject()) {
            // Never fall back to weaker requirements.
            error = message("The catalog sign-in requirements are damaged.");
            close();
            return false;
        }
        m_signInPolicy = policy.object();
    }
    if (db.metadata()->customData()->contains(BrowserKey)) {
        const auto access = QJsonDocument::fromJson(db.metadata()->customData()->value(BrowserKey).toUtf8());
        if (!access.isObject()) {
            error = message("The catalog browser settings are damaged.");
            close();
            return false;
        }
        m_browserAccess = access.object();
    }
    const auto sharedId = db.metadata()->customData()->value(SharedVaultKey);
    const auto sharedDigest = db.metadata()->customData()->value(SharedDigestKey).toLatin1();
    if (!sharedId.isEmpty() || !sharedDigest.isEmpty()) {
        m_shared = {QUuid(sharedId), QByteArray::fromHex(sharedDigest)};
        if (m_shared.generation.isNull() || m_shared.digest.size() != 32 || m_shared.digest.toHex() != sharedDigest) {
            error = message("The shared credential vault reference is damaged.");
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
        record.payloadShared = record.hasPayload && entry->customData()->value(PayloadStoreKey) == SharedPayload;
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
        if (schema == LegacySchema) {
            // Schema 1: one project, a rotated date plus a due date, no account concept. Persisted on the next save.
            const auto project = entry->customData()->value(LegacyProjectKey).trimmed();
            record.isAccount = record.type == TypeName::Password && !record.username.isEmpty()
                               && record.variable.isEmpty();
            if (!project.isEmpty()) {
                record.projects = {project};
            } else if (!record.isAccount) {
                record.projects = {QStringLiteral("Unsorted")};
            }
            const auto rotated = QDate::fromString(record.rotated, Qt::ISODate);
            const auto due = QDate::fromString(record.due, Qt::ISODate);
            if (rotated.isValid() && due.isValid() && rotated.daysTo(due) > 0 && rotated.daysTo(due) <= MaxRotationDays) {
                record.rotationDays = static_cast<int>(rotated.daysTo(due));
                record.due.clear();
            }
        } else {
            record.isAccount = entry->customData()->value(AccountKey) == QStringLiteral("1");
            record.projects = decodeList(entry->customData()->value(ProjectTagsKey));
            record.apps = decodeList(entry->customData()->value(AppTagsKey));
            record.history = decodeList(entry->customData()->value(HistoryKey));
            record.rotationDays = entry->customData()->value(RotationDaysKey).toInt();
            record.updated = entry->customData()->value(UpdatedKey);
            record.linkedId = QUuid(entry->customData()->value(LinkedIdKey));
        }
        normalize(record);
        if (record.id.isNull() || ids.contains(record.id) || !validRecord(record) || !entry->password().isEmpty()
            || (record.payloadShared && (m_shared.generation.isNull() || !record.payloadDigest.isEmpty()))) {
            error = message("The catalog contains an invalid record.");
            close();
            return false;
        }
        ids.insert(record.id);
        m_records.append(record);
    }
    m_loadedSchema = schema;
    return true;
}

void CatalogStore::close()
{
    m_records.clear();
    m_authenticator = {};
    m_signInPolicy = {};
    m_browserAccess = {};
    m_loadedSchema = 0;
    m_shared = {};
    m_key.clear();
    m_sealedKey.clear();
    m_protectionBlob.clear();
    m_fileHash.clear();
    m_lock.unlock();
}

bool CatalogStore::saveRecord(CatalogRecord& record, QString& error, const SharedVaultReference* shared)
{
    QVector<CatalogRecord> one{record};
    if (!saveRecords(one, error, shared)) {
        return false;
    }
    record = one.first();
    return true;
}

bool CatalogStore::saveRecords(QVector<CatalogRecord>& records, QString& error, const SharedVaultReference* shared)
{
    auto next = m_records;
    auto saved = records;
    const auto refuse = [&](const QString& reason) {
        error = reason;
        if (shared) {
            discardSharedVault(payloadDirectory(), shared->generation);
        }
        return false;
    };
    if (!isOpen() || saved.isEmpty()) {
        return refuse(message("Unlock the catalog and enter valid credential metadata."));
    }
    const auto today = QDate::currentDate().toString(Qt::ISODate);
    for (auto& record : saved) {
        normalize(record);
        record.updated = today;
        if (!validRecord(record)) {
            return refuse(message("Unlock the catalog and enter valid credential metadata."));
        }
        if (record.id.isNull()) {
            record.id = QUuid::createUuid();
            next.append(record);
            continue;
        }
        const auto current = std::find_if(next.begin(), next.end(),
                                          [&record](const CatalogRecord& other) { return other.id == record.id; });
        if (current == next.end()) {
            return refuse(message("The credential no longer exists in this catalog."));
        }
        *current = record;
    }
    if (!commit(next, shared, error)) {
        return false;
    }
    m_records = std::move(next);
    records = std::move(saved);
    return true;
}

bool CatalogStore::addRecords(QVector<CatalogRecord>& records, QString& error, const SharedVaultReference* shared)
{
    auto next = m_records;
    QSet<QUuid> ids;
    for (const auto& record : std::as_const(next)) {
        ids.insert(record.id);
    }
    auto added = records;
    const auto today = QDate::currentDate().toString(Qt::ISODate);
    bool valid = isOpen() && !added.isEmpty();
    for (auto& record : added) {
        normalize(record);
        record.updated = today;
        if (record.id.isNull()) {
            record.id = QUuid::createUuid();
        }
        valid = valid && !ids.contains(record.id) && validRecord(record);
        ids.insert(record.id);
        next.append(record);
    }
    if (!valid) {
        error = message("Unlock the catalog and enter valid credential metadata.");
        if (shared) {
            discardSharedVault(payloadDirectory(), shared->generation);
        }
        return false;
    }
    if (!commit(next, shared, error)) {
        return false;
    }
    m_records = std::move(next);
    records = std::move(added);
    return true;
}

const QVector<CatalogRecord>& CatalogStore::records() const
{
    return m_records;
}

bool CatalogStore::removeRecord(const QUuid& id, QString& error, const SharedVaultReference* shared)
{
    return removeRecords({id}, error, shared);
}

bool CatalogStore::removeRecords(const QVector<QUuid>& ids, QString& error, const SharedVaultReference* shared)
{
    auto next = m_records;
    const bool allPresent = !ids.isEmpty() && std::all_of(ids.cbegin(), ids.cend(), [this](const QUuid& id) {
        return std::any_of(m_records.cbegin(), m_records.cend(), [&id](const CatalogRecord& record) { return record.id == id; });
    });
    if (!isOpen() || !allPresent) {
        error = message("The credential no longer exists in the unlocked catalog.");
        if (shared) {
            discardSharedVault(payloadDirectory(), shared->generation);
        }
        return false;
    }
    next.erase(std::remove_if(next.begin(), next.end(), [&ids](const CatalogRecord& record) { return ids.contains(record.id); }),
               next.end());
    // Recovery codes and any 2FA seed kept outlive their login; they lose the link in the same commit.
    for (auto& record : next) {
        if (linkKind(record) && ids.contains(record.linkedId)) {
            record.linkedId = {};
        }
    }
    if (!commit(next, shared, error)) {
        return false;
    }
    m_records = std::move(next);
    return true;
}

const SharedVaultReference& CatalogStore::sharedVault() const
{
    return m_shared;
}

QDir CatalogStore::payloadDirectory() const
{
    return QFileInfo(m_path).dir().filePath(QStringLiteral("payloads"));
}

bool CatalogStore::commit(const QVector<CatalogRecord>& records, const SharedVaultReference* shared, QString& error)
{
    if (!shared) {
        return write(records, error);
    }
    // The staged shared generation is already committed to disk (shared vault first); the catalog
    // commit below is what makes it live.
    const auto previous = m_shared;
    m_shared = *shared;
    if (!write(records, error)) {
        m_shared = previous;
        discardSharedVault(payloadDirectory(), shared->generation);
        return false;
    }
    removeStaleSharedVaults(payloadDirectory(), m_shared.generation);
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

const QJsonObject& CatalogStore::signInPolicy() const
{
    return m_signInPolicy;
}

bool CatalogStore::saveSignInPolicy(const QJsonObject& policy, QString& error)
{
    if (!isOpen()) {
        error = message("Unlock the catalog before changing the sign-in requirements.");
        return false;
    }
    const auto previous = m_signInPolicy;
    m_signInPolicy = policy;
    if (write(m_records, error)) {
        return true;
    }
    m_signInPolicy = previous;
    return false;
}

const QJsonObject& CatalogStore::browserAccess() const
{
    return m_browserAccess;
}

bool CatalogStore::saveBrowserAccess(const QJsonObject& access, QString& error)
{
    if (!isOpen()) {
        error = message("Unlock the catalog before changing the browser connection.");
        return false;
    }
    const auto previous = m_browserAccess;
    m_browserAccess = access;
    if (write(m_records, error)) {
        return true;
    }
    m_browserAccess = previous;
    return false;
}

int CatalogStore::loadedSchema() const
{
    return m_loadedSchema;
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
    // Only the window re-keys the vault, so never while the key is sealed.
    if (!m_key || password.trimmed().isEmpty()) {
        error = message("An unlocked catalog and a new password are required.");
        return false;
    }
    // The second factor, when on, carries over to the new password.
    const auto secret = isProtected() ? m_key->keys().at(1)->rawKey() : QByteArray();
    return rekey(password, secret, m_protectionBlob, error);
}

bool CatalogStore::setProtection(const QString& password,
                                 const QByteArray& secret,
                                 const QByteArray& blob,
                                 QString& error,
                                 const QJsonObject* policy)
{
    if (!m_key || !usesKey(*keyFor(password))) {
        error = message("Enter the current catalog password.");
        return false;
    }
    if (secret.isEmpty() != blob.isEmpty() || (!secret.isEmpty() && secret.size() != SecretSize)) {
        error = message("The second factor could not be set up.");
        return false;
    }
    const auto previous = m_signInPolicy;
    if (policy) {
        m_signInPolicy = *policy;
    }
    if (rekey(password, secret, blob, error)) {
        return true;
    }
    if (isOpen()) {
        m_signInPolicy = previous;
    }
    return false;
}

bool CatalogStore::rekey(const QString& password, const QByteArray& secret, const QByteArray& blob, QString& error)
{
    const auto oldKey = m_key;
    const auto oldBlob = m_protectionBlob;
    const auto newKey = compositeKey(password, secret);
    std::optional<SharedVaultReference> rekeyed;
    if (!m_shared.generation.isNull()) {
        // Shared vault first, as a new generation; the old generation stays until the catalog commits. That
        // commit is one atomic file replacement, so an interrupted re-key leaves the old key on both.
        // A copy: reading the vault runs a nested event loop, in which the app can lock and clear the store.
        const auto shared = m_shared;
        rekeyed = rekeySharedVault(payloadDirectory(), shared, oldKey, newKey);
        if (!rekeyed) {
            error = message("Could not re-key the shared credential vault. Nothing changed.");
            return false;
        }
    }
    if (m_key != oldKey) {
        if (rekeyed) {
            discardSharedVault(payloadDirectory(), rekeyed->generation);
        }
        error = message("The vault was locked during the change. Nothing changed.");
        return false;
    }
    m_key = newKey;
    m_protectionBlob = blob;
    if (commit(m_records, rekeyed ? &*rekeyed : nullptr, error)) {
        return true;
    }
    // A store closed while committing keeps no key.
    if (m_key == newKey) {
        m_key = oldKey;
        m_protectionBlob = oldBlob;
    }
    return false;
}

bool CatalogStore::write(const QVector<CatalogRecord>& records, QString& error, bool creating)
{
    // All changes are staged in memory and published only after the KDBX commit succeeds.
    Database db;
    db.metadata()->setName(QStringLiteral("Vaultwerk Catalog"));
    db.metadata()->customData()->set(SchemaKey, QString::number(CatalogSchema));
    if (!m_authenticator.isEmpty()) {
        db.metadata()->customData()->set(
            AuthenticatorKey, QString::fromUtf8(QJsonDocument(m_authenticator).toJson(QJsonDocument::Compact)));
    }
    if (!m_signInPolicy.isEmpty()) {
        db.metadata()->customData()->set(
            SignInKey, QString::fromUtf8(QJsonDocument(m_signInPolicy).toJson(QJsonDocument::Compact)));
    }
    if (!m_browserAccess.isEmpty()) {
        db.metadata()->customData()->set(
            BrowserKey, QString::fromUtf8(QJsonDocument(m_browserAccess).toJson(QJsonDocument::Compact)));
    }
    if (!m_shared.generation.isNull()) {
        db.metadata()->customData()->set(SharedVaultKey, m_shared.generation.toString(QUuid::WithoutBraces));
        db.metadata()->customData()->set(SharedDigestKey, QString::fromLatin1(m_shared.digest.toHex()));
    }
    if (!m_protectionBlob.isEmpty()) {
        db.publicCustomData().insert(ProtectionKey, m_protectionBlob);
    }
    db.rootGroup()->setAutoTypeEnabled(Group::Disable);
    db.setKdf(KeePass2::uuidToKdf(KeePass2::KDF_ARGON2ID));
    const auto catalogKey = key();
    if (!catalogKey || !db.setKey(catalogKey)) {
        error = message("The catalog key could not be initialized.");
        return false;
    }
    for (const auto& record : records) {
        auto* entry = new Entry();
        entry->setUuid(record.id);
        entry->setTitle(record.name);
        if (record.hasPayload) {
            entry->customData()->set(PayloadKey, record.payloadFile ? QStringLiteral("file") : QStringLiteral("1"));
            if (record.payloadShared) {
                entry->customData()->set(PayloadStoreKey, SharedPayload);
            }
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
        if (record.isAccount) {
            entry->customData()->set(AccountKey, QStringLiteral("1"));
        }
        if (!record.projects.isEmpty()) {
            entry->customData()->set(ProjectTagsKey, encodeList(record.projects));
        }
        if (!record.apps.isEmpty()) {
            entry->customData()->set(AppTagsKey, encodeList(record.apps));
        }
        if (!record.history.isEmpty()) {
            entry->customData()->set(HistoryKey, encodeList(record.history));
        }
        if (record.rotationDays > 0) {
            entry->customData()->set(RotationDaysKey, QString::number(record.rotationDays));
        }
        if (!record.updated.isEmpty()) {
            entry->customData()->set(UpdatedKey, record.updated);
        }
        if (!record.linkedId.isNull()) {
            entry->customData()->set(LinkedIdKey, record.linkedId.toString(QUuid::WithoutBraces));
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
