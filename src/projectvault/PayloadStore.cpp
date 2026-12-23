/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "PayloadStore.h"
#include "CatalogStore.h"

#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttachments.h"
#include "core/EntryAttributes.h"
#include "core/Group.h"
#include "format/KeePass2.h"
#include "format/KeePass2Reader.h"
#include "format/KeePass2Writer.h"
#include "crypto/Random.h"
#include "keys/CompositeKey.h"

#include <QDir>
#include <QBuffer>
#include <QCryptographicHash>
#include <QDate>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageAuthenticationCode>
#include <QSaveFile>
#include <QSet>

#include <algorithm>
#include <utility>
#include <vector>

namespace ProjectVault
{
PayloadReference payloadForRecord(const QUuid& recordId)
{
    return {recordId, QUuid::createUuidV5(recordId, QByteArrayLiteral("Vaultwerk credential entry"))};
}

PayloadReference payloadForRecord(const CatalogRecord& record)
{
    return payloadForRecord(record.payloadId.isNull() ? record.id : record.payloadId);
}

QString payloadPath(const QDir& directory, const PayloadReference& reference)
{
    return directory.filePath(reference.vaultId.toString(QUuid::WithoutBraces) + QStringLiteral(".kdbx"));
}

namespace
{
const auto AttachmentName = QStringLiteral("credential.bin");
// A protected attribute of a text entry: [{"value", "until"}], newest first.
const auto PreviousKey = QStringLiteral("Vaultwerk.Previous");
const auto PreviousValueKey = QStringLiteral("value");
const auto PreviousUntilKey = QStringLiteral("until");
// Far above any password. A longer text is replaced without being kept, or five of them would pass the file limits.
constexpr qsizetype MaxPreviousLength = 64 * 1024;

std::optional<QVector<PreviousValue>> previousOf(const Entry& entry)
{
    if (entry.attachments()->hasKey(AttachmentName)) {
        return std::nullopt;
    }
    QVector<PreviousValue> previous;
    if (!entry.attributes()->contains(PreviousKey)) {
        return previous;
    }
    auto bytes = entry.attributes()->value(PreviousKey).toUtf8();
    const auto stored = QJsonDocument::fromJson(bytes);
    bytes.fill(0);
    if (!stored.isArray()) {
        return std::nullopt;
    }
    const auto items = stored.array();
    for (const auto& item : items) {
        const auto object = item.toObject();
        previous.append({object.value(PreviousValueKey).toString(), object.value(PreviousUntilKey).toString()});
    }
    return previous;
}

// The attribute for the entry that replaces `entry` with `value`.
QString nextPrevious(const Entry& entry, const QString& value, bool keepPrevious)
{
    const auto current = entry.password();
    if (!keepPrevious || current.isEmpty() || current == value || current.size() > MaxPreviousLength) {
        return entry.attributes()->value(PreviousKey);
    }
    QJsonArray items{QJsonObject{{PreviousValueKey, current},
                                 {PreviousUntilKey, QDate::currentDate().toString(Qt::ISODate)}}};
    auto previous = previousOf(entry).value_or(QVector<PreviousValue>());
    for (auto& item : previous) {
        // An earlier password that is used again is the current one, not a previous one.
        if (items.size() < MaxPrevious && item.value != value) {
            items.append(QJsonObject{{PreviousValueKey, item.value}, {PreviousUntilKey, item.until}});
        }
        item.value.fill(QChar());
    }
    auto bytes = QJsonDocument(items).toJson(QJsonDocument::Compact);
    const auto text = QString::fromUtf8(bytes);
    bytes.fill(0);
    return text;
}

void setPrevious(Entry& entry, const QString& previous)
{
    if (!previous.isEmpty()) {
        entry.attributes()->set(PreviousKey, previous, true);
    }
}

QByteArray encryptedFingerprint(const QString& path)
{
    QFile file(path);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    return file.open(QIODevice::ReadOnly) && hash.addData(&file) ? hash.result() : QByteArray();
}

const Entry* openPayload(Database& payload,
                         const QDir& directory,
                         const PayloadReference& reference,
                         const QSharedPointer<const CompositeKey>& key,
                         QByteArray* verifiedDigest = nullptr)
{
    if (reference.vaultId.isNull() || reference.entryId.isNull() || !key || key->isEmpty()) {
        return nullptr;
    }
    const auto filename = payloadPath(directory, reference);
    QFile file(filename);
    if (QFileInfo(filename).isSymLink() || !file.open(QIODevice::ReadOnly)) {
        return nullptr;
    }
    KeePass2Reader reader;
    if (verifiedDigest) {
        constexpr qint64 MaxEncryptedCredential = 32 * 1024 * 1024;
        auto bytes = file.read(MaxEncryptedCredential + 1);
        QBuffer input(&bytes);
        if (!file.atEnd() || file.error() != QFile::NoError || bytes.size() > MaxEncryptedCredential
            || !input.open(QIODevice::ReadOnly) || !reader.readDatabase(&input, key, &payload)) {
            return nullptr;
        }
        *verifiedDigest = QCryptographicHash::hash(bytes, QCryptographicHash::Sha256);
    } else if (!reader.readDatabase(&file, key, &payload)) {
        return nullptr;
    }
    const auto* root = payload.rootGroup();
    return root && root->uuid() == reference.vaultId ? root->findEntryByUuid(reference.entryId) : nullptr;
}
} // namespace

bool verifyPayload(const QDir& directory,
                   const PayloadReference& reference,
                   const QSharedPointer<const CompositeKey>& key,
                   QByteArray* verifiedDigest)
{
    Database payload;
    return openPayload(payload, directory, reference, key, verifiedDigest) != nullptr;
}

namespace
{
bool writePayload(const QDir& directory,
                  const PayloadReference& reference,
                  const QSharedPointer<const CompositeKey>& key,
                  const QString& value,
                  const QByteArray* bytes,
                  bool replace,
                  bool keepPrevious = false,
                  const PayloadReference& replaced = {})
{
    if (reference.vaultId.isNull() || reference.entryId.isNull() || !key || key->isEmpty()
        || (bytes ? bytes->isEmpty() : value.isEmpty())) {
        return false;
    }
    if (!QDir().mkpath(directory.absolutePath())) {
        return false;
    }
    const auto path = payloadPath(directory, reference);
    const QFileInfo existing(path);
    const auto original = replace && existing.isFile() ? encryptedFingerprint(path) : QByteArray();
    if (existing.isSymLink() || existing.exists() != replace) {
        return false;
    }
    QString previous;
    if (replace || !replaced.vaultId.isNull()) {
        Database current;
        const auto* entry = openPayload(current, directory, replace ? reference : replaced, key);
        if ((replace && original.isEmpty()) || !entry
            || entry->attachments()->hasKey(AttachmentName) != (bytes != nullptr)) {
            return false;
        }
        previous = nextPrevious(*entry, value, keepPrevious);
    }
    Database payload;
    payload.rootGroup()->setUuid(reference.vaultId);
    payload.rootGroup()->setAutoTypeEnabled(Group::Disable);
    payload.setKdf(KeePass2::uuidToKdf(KeePass2::KDF_ARGON2ID));
    if (!payload.setKey(key)) {
        return false;
    }
    auto* entry = new Entry();
    entry->setUuid(reference.entryId);
    if (bytes) {
        entry->attachments()->set(AttachmentName, *bytes);
    } else {
        entry->setPassword(value);
        setPrevious(*entry, previous);
    }
    entry->setGroup(payload.rootGroup());
    QSaveFile file(path);
    file.setDirectWriteFallback(false);
    KeePass2Writer writer;
    if (!file.open(QIODevice::WriteOnly) || !writer.writeDatabase(&file, &payload)) {
        return false;
    }
    const QFileInfo destination(path);
    return !destination.isSymLink()
           && (replace ? encryptedFingerprint(path) == original : !destination.exists()) && file.commit();
}
} // namespace

bool writePayloadPassword(const QDir& directory,
                          const PayloadReference& reference,
                          const QSharedPointer<const CompositeKey>& key,
                          const QString& value,
                          bool replace,
                          bool keepPrevious,
                          const PayloadReference& replaced)
{
    return writePayload(directory, reference, key, value, nullptr, replace, keepPrevious, replaced);
}

bool writePayloadFile(const QDir& directory,
                      const PayloadReference& reference,
                      const QSharedPointer<const CompositeKey>& key,
                      const QByteArray& bytes,
                      bool replace)
{
    return writePayload(directory, reference, key, {}, &bytes, replace);
}

std::optional<QByteArray> readPayloadFile(const QDir& directory,
                                         const PayloadReference& reference,
                                         const QSharedPointer<const CompositeKey>& key,
                                         const QByteArray& expectedDigest)
{
    Database payload;
    QByteArray observed;
    const auto* entry = openPayload(payload, directory, reference, key, expectedDigest.isEmpty() ? nullptr : &observed);
    if (!entry || !entry->attachments()->hasKey(AttachmentName) || observed != expectedDigest) {
        return std::nullopt;
    }
    return entry->attachments()->value(AttachmentName);
}

std::optional<bool> payloadIsFile(const QDir& directory,
                                 const PayloadReference& reference,
                                 const QSharedPointer<const CompositeKey>& key)
{
    Database payload;
    const auto* entry = openPayload(payload, directory, reference, key);
    return entry ? std::optional<bool>(entry->attachments()->hasKey(AttachmentName)) : std::nullopt;
}

std::optional<QString> readPayloadPassword(const QDir& directory,
                                           const PayloadReference& reference,
                                           const QSharedPointer<const CompositeKey>& key,
                                           const QByteArray& expectedDigest)
{
    Database payload;
    QByteArray observed;
    const auto* entry = openPayload(payload, directory, reference, key, expectedDigest.isEmpty() ? nullptr : &observed);
    if (!entry || entry->password().isEmpty() || observed != expectedDigest) {
        return std::nullopt;
    }

    return entry->password();
}

std::optional<QVector<PreviousValue>> readPayloadPrevious(const QDir& directory,
                                                          const PayloadReference& reference,
                                                          const QSharedPointer<const CompositeKey>& key,
                                                          const QByteArray& expectedDigest)
{
    Database payload;
    QByteArray observed;
    const auto* entry = openPayload(payload, directory, reference, key, expectedDigest.isEmpty() ? nullptr : &observed);
    return entry && observed == expectedDigest ? previousOf(*entry) : std::nullopt;
}

QString sharedVaultPath(const QDir& directory, const QUuid& generation)
{
    return directory.filePath(QStringLiteral("standard-") + generation.toString(QUuid::WithoutBraces) + QStringLiteral(".kdbx"));
}

bool validSharedVaultName(const QString& filename)
{
    const auto prefix = QStringLiteral("standard-");
    if (!filename.startsWith(prefix) || !filename.endsWith(QStringLiteral(".kdbx"))) {
        return false;
    }
    const auto name = filename.mid(prefix.size()).chopped(5);
    const QUuid id(name);
    return !id.isNull() && id.toString(QUuid::WithoutBraces) == name;
}

namespace
{
constexpr qint64 MaxSharedVault = 256 * 1024 * 1024;

enum class SharedChange
{
    Text,
    File,
    Remove,
    Rekey,
    Add
};

// Decrypts the live generation only if its encrypted bytes match the catalog digest and its root
// group carries the expected generation identity.
bool loadShared(Database& db,
                const QDir& directory,
                const SharedVaultReference& vault,
                const QSharedPointer<const CompositeKey>& key)
{
    if (vault.generation.isNull() || vault.digest.size() != 32 || !key || key->isEmpty()) {
        return false;
    }
    const auto path = sharedVaultPath(directory, vault.generation);
    QFile file(path);
    if (QFileInfo(path).isSymLink() || !file.open(QIODevice::ReadOnly)) {
        return false;
    }
    auto bytes = file.read(MaxSharedVault + 1);
    if (!file.atEnd() || file.error() != QFile::NoError || bytes.size() > MaxSharedVault
        || QCryptographicHash::hash(bytes, QCryptographicHash::Sha256) != vault.digest) {
        return false;
    }
    QBuffer input(&bytes);
    KeePass2Reader reader;
    const auto* root = input.open(QIODevice::ReadOnly) && reader.readDatabase(&input, key, &db) ? db.rootGroup() : nullptr;
    return root && root->uuid() == vault.generation && root->children().isEmpty();
}

const Entry* sharedEntry(Database& db,
                         const QDir& directory,
                         const SharedVaultReference& vault,
                         const QUuid& entryId,
                         const QSharedPointer<const CompositeKey>& key)
{
    return !entryId.isNull() && loadShared(db, directory, vault, key) ? db.rootGroup()->findEntryByUuid(entryId) : nullptr;
}

// entryIds: the one entry written (Text, File), the entries removed (Remove) or added (Add), or none (Rekey).
// additions: the text of each added entry, in the order of entryIds (Add only).
std::optional<SharedVaultReference> stageShared(const QDir& directory,
                                                const SharedVaultReference& vault,
                                                const QVector<QUuid>& entryIds,
                                                const QSharedPointer<const CompositeKey>& key,
                                                const QSharedPointer<const CompositeKey>& newKey,
                                                SharedChange change,
                                                const QString& value,
                                                const QByteArray& bytes,
                                                bool replace,
                                                const QVector<std::pair<QUuid, QString>>& additions = {},
                                                bool keepPrevious = false)
{
    if (!key || key->isEmpty() || !newKey || newKey->isEmpty() || (change == SharedChange::Text && value.isEmpty())
        || (change == SharedChange::File && bytes.isEmpty())
        || (change != SharedChange::Rekey
            && (entryIds.isEmpty()
                || (change != SharedChange::Remove && change != SharedChange::Add && entryIds.size() != 1)
                || std::any_of(entryIds.cbegin(), entryIds.cend(), [](const QUuid& id) { return id.isNull(); })))) {
        return std::nullopt;
    }
    const QUuid entryId = entryIds.isEmpty() ? QUuid() : entryIds.first();
    const bool fresh = vault.generation.isNull();
    Database current;
    if (fresh ? (change == SharedChange::Remove || change == SharedChange::Rekey || replace)
              : !loadShared(current, directory, vault, key)) {
        return std::nullopt;
    }
    for (const auto& id : entryIds) {
        const auto* existing = fresh ? nullptr : current.rootGroup()->findEntryByUuid(id);
        const bool expected = change == SharedChange::Remove || replace;
        if ((existing != nullptr) != expected
            || (existing && change != SharedChange::Remove
                && existing->attachments()->hasKey(AttachmentName) != (change == SharedChange::File))) {
            return std::nullopt;
        }
    }
    if (!QDir().mkpath(directory.absolutePath())) {
        return std::nullopt;
    }

    // Build a fresh database so the new generation carries only entry identities, values and previous
    // passwords, with no history or deleted-object records from earlier generations.
    SharedVaultReference next{QUuid::createUuid(), {}};
    Database staged;
    staged.rootGroup()->setUuid(next.generation);
    staged.rootGroup()->setAutoTypeEnabled(Group::Disable);
    staged.setKdf(KeePass2::uuidToKdf(KeePass2::KDF_ARGON2ID));
    if (!staged.setKey(newKey)) {
        return std::nullopt;
    }
    const auto add = [&staged](const QUuid& id, const QString* text, const QByteArray* data, const QString& previous = {}) {
        auto* entry = new Entry();
        entry->setUuid(id);
        if (data) {
            entry->attachments()->set(AttachmentName, *data);
        } else {
            entry->setPassword(*text);
            setPrevious(*entry, previous);
        }
        entry->setGroup(staged.rootGroup());
    };
    if (!fresh) {
        for (const auto* entry : current.rootGroup()->entries()) {
            if (entryIds.contains(entry->uuid())) {
                continue;
            }
            if (entry->attachments()->hasKey(AttachmentName)) {
                const auto data = entry->attachments()->value(AttachmentName);
                add(entry->uuid(), nullptr, &data);
            } else {
                const auto text = entry->password();
                add(entry->uuid(), &text, nullptr, entry->attributes()->value(PreviousKey));
            }
        }
    }
    if (change == SharedChange::Add) {
        for (const auto& [id, text] : additions) {
            add(id, &text, nullptr);
        }
    } else if (change == SharedChange::Text) {
        const auto* existing = fresh ? nullptr : current.rootGroup()->findEntryByUuid(entryId);
        add(entryId, &value, nullptr, existing ? nextPrevious(*existing, value, keepPrevious) : QString());
    } else if (change == SharedChange::File) {
        add(entryId, nullptr, &bytes);
    }

    QByteArray encrypted;
    QBuffer buffer(&encrypted);
    KeePass2Writer writer;
    if (!buffer.open(QIODevice::WriteOnly) || !writer.writeDatabase(&buffer, &staged)) {
        return std::nullopt;
    }
    buffer.close();
    next.digest = QCryptographicHash::hash(encrypted, QCryptographicHash::Sha256);
    const auto path = sharedVaultPath(directory, next.generation);
    QSaveFile file(path);
    file.setDirectWriteFallback(false);
    if (!file.open(QIODevice::WriteOnly) || file.write(encrypted) != encrypted.size() || QFileInfo(path).isSymLink()
        || QFileInfo::exists(path) || !file.commit()) {
        return std::nullopt;
    }
    Database check;
    if (!loadShared(check, directory, next, newKey)) {
        QFile::remove(path);
        return std::nullopt;
    }
    return next;
}
} // namespace

bool verifySharedEntry(const QDir& directory,
                       const SharedVaultReference& vault,
                       const QUuid& entryId,
                       const QSharedPointer<const CompositeKey>& key)
{
    Database db;
    return sharedEntry(db, directory, vault, entryId, key) != nullptr;
}

std::optional<QHash<QUuid, QString>> readSharedPasswords(const QDir& directory,
                                                         const SharedVaultReference& vault,
                                                         const QSharedPointer<const CompositeKey>& key)
{
    Database db;
    if (!loadShared(db, directory, vault, key)) {
        return std::nullopt;
    }
    QHash<QUuid, QString> values;
    for (const auto* entry : db.rootGroup()->entries()) {
        if (!entry->attachments()->hasKey(AttachmentName)) {
            values.insert(entry->uuid(), entry->password());
        }
    }
    return values;
}

std::optional<QString> readSharedPassword(const QDir& directory,
                                          const SharedVaultReference& vault,
                                          const QUuid& entryId,
                                          const QSharedPointer<const CompositeKey>& key)
{
    Database db;
    const auto* entry = sharedEntry(db, directory, vault, entryId, key);
    if (!entry || entry->attachments()->hasKey(AttachmentName) || entry->password().isEmpty()) {
        return std::nullopt;
    }
    return entry->password();
}

std::optional<QVector<PreviousValue>> readSharedPrevious(const QDir& directory,
                                                         const SharedVaultReference& vault,
                                                         const QUuid& entryId,
                                                         const QSharedPointer<const CompositeKey>& key)
{
    Database db;
    const auto* entry = sharedEntry(db, directory, vault, entryId, key);
    return entry ? previousOf(*entry) : std::nullopt;
}

std::optional<QByteArray> readSharedFile(const QDir& directory,
                                         const SharedVaultReference& vault,
                                         const QUuid& entryId,
                                         const QSharedPointer<const CompositeKey>& key)
{
    Database db;
    const auto* entry = sharedEntry(db, directory, vault, entryId, key);
    if (!entry || !entry->attachments()->hasKey(AttachmentName)) {
        return std::nullopt;
    }
    return entry->attachments()->value(AttachmentName);
}

std::optional<bool> sharedEntryIsFile(const QDir& directory,
                                      const SharedVaultReference& vault,
                                      const QUuid& entryId,
                                      const QSharedPointer<const CompositeKey>& key)
{
    Database db;
    const auto* entry = sharedEntry(db, directory, vault, entryId, key);
    return entry ? std::optional<bool>(entry->attachments()->hasKey(AttachmentName)) : std::nullopt;
}

std::optional<QVector<QVector<QUuid>>> sharedReuseGroups(const QDir& directory,
                                                       const SharedVaultReference& vault,
                                                       const QVector<QUuid>& recordIds,
                                                       const QSharedPointer<const CompositeKey>& key)
{
    if (recordIds.isEmpty()) {
        return QVector<QVector<QUuid>>{};
    }
    Database db;
    if (!loadShared(db, directory, vault, key)) {
        return std::nullopt;
    }
    // A CSPRNG key per run: the MACs cannot be compared with any other run or precomputed for guessing.
    QByteArray salt = randomGen()->randomArray(32);
    std::vector<std::pair<QByteArray, QUuid>> macs;
    macs.reserve(static_cast<std::size_t>(recordIds.size()));
    for (const auto& recordId : recordIds) {
        const auto* entry = db.rootGroup()->findEntryByUuid(payloadForRecord(recordId).entryId);
        if (!entry || entry->attachments()->hasKey(AttachmentName)) {
            continue;
        }
        // password() shares the entry's buffer (released with the database); only our UTF-8 copy is ours to wipe.
        QByteArray plain = entry->password().toUtf8();
        if (!plain.isEmpty()) {
            QMessageAuthenticationCode mac(QCryptographicHash::Sha256, salt);
            mac.addData(plain);
            macs.emplace_back(mac.result(), recordId);
        }
        plain.fill('\0');
    }
    salt.fill('\0');
    std::sort(macs.begin(), macs.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    QVector<QVector<QUuid>> groups;
    for (std::size_t i = 0; i < macs.size();) {
        std::size_t end = i + 1;
        while (end < macs.size() && macs[end].first == macs[i].first) {
            ++end;
        }
        if (end - i > 1) {
            QVector<QUuid> group;
            for (std::size_t j = i; j < end; ++j) {
                group.append(macs[j].second);
            }
            groups.append(group);
        }
        i = end;
    }
    for (auto& item : macs) {
        item.first.fill('\0');
    }
    return groups;
}

std::optional<SharedVaultReference> stageSharedPassword(const QDir& directory,
                                                        const SharedVaultReference& vault,
                                                        const QUuid& entryId,
                                                        const QSharedPointer<const CompositeKey>& key,
                                                        const QString& value,
                                                        bool replace,
                                                        bool keepPrevious)
{
    return stageShared(directory, vault, {entryId}, key, key, SharedChange::Text, value, {}, replace, {}, keepPrevious);
}

std::optional<SharedVaultReference> stageSharedFile(const QDir& directory,
                                                    const SharedVaultReference& vault,
                                                    const QUuid& entryId,
                                                    const QSharedPointer<const CompositeKey>& key,
                                                    const QByteArray& bytes,
                                                    bool replace)
{
    return stageShared(directory, vault, {entryId}, key, key, SharedChange::File, {}, bytes, replace);
}

std::optional<SharedVaultReference> stageSharedPasswords(const QDir& directory,
                                                         const SharedVaultReference& vault,
                                                         const QVector<std::pair<QUuid, QString>>& entries,
                                                         const QSharedPointer<const CompositeKey>& key)
{
    QVector<QUuid> ids;
    QSet<QUuid> unique;
    for (const auto& [id, text] : entries) {
        if (text.isEmpty() || unique.contains(id)) {
            return std::nullopt;
        }
        unique.insert(id);
        ids.append(id);
    }
    return stageShared(directory, vault, ids, key, key, SharedChange::Add, {}, {}, false, entries);
}

std::optional<SharedVaultReference> stageSharedRemoval(const QDir& directory,
                                                       const SharedVaultReference& vault,
                                                       const QUuid& entryId,
                                                       const QSharedPointer<const CompositeKey>& key)
{
    return stageSharedRemovals(directory, vault, {entryId}, key);
}

std::optional<SharedVaultReference> stageSharedRemovals(const QDir& directory,
                                                        const SharedVaultReference& vault,
                                                        const QVector<QUuid>& entryIds,
                                                        const QSharedPointer<const CompositeKey>& key)
{
    return stageShared(directory, vault, entryIds, key, key, SharedChange::Remove, {}, {}, true);
}

std::optional<SharedVaultReference> rekeySharedVault(const QDir& directory,
                                                     const SharedVaultReference& vault,
                                                     const QSharedPointer<const CompositeKey>& oldKey,
                                                     const QSharedPointer<const CompositeKey>& newKey)
{
    return stageShared(directory, vault, QVector<QUuid>{}, oldKey, newKey, SharedChange::Rekey, {}, {}, true);
}

void discardSharedVault(const QDir& directory, const QUuid& generation)
{
    if (!generation.isNull()) {
        QFile::remove(sharedVaultPath(directory, generation));
    }
}

void removeStaleSharedVaults(const QDir& directory, const QUuid& live)
{
    const auto keep = QFileInfo(sharedVaultPath(directory, live)).fileName();
    const auto names = directory.entryList({QStringLiteral("standard-*.kdbx")}, QDir::Files | QDir::Hidden | QDir::System);
    for (const auto& name : names) {
        if (name != keep && validSharedVaultName(name)) {
            QFile::remove(directory.filePath(name));
        }
    }
}
} // namespace ProjectVault
