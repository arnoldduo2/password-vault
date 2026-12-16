/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "PayloadStore.h"
#include "CatalogStore.h"

#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttachments.h"
#include "core/Group.h"
#include "format/KeePass2.h"
#include "format/KeePass2Reader.h"
#include "format/KeePass2Writer.h"
#include "keys/CompositeKey.h"

#include <QDir>
#include <QBuffer>
#include <QCryptographicHash>
#include <QFileInfo>
#include <QSaveFile>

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
                  bool replace)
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
    if (replace) {
        const auto isFile = payloadIsFile(directory, reference, key);
        if (original.isEmpty() || !isFile || *isFile != (bytes != nullptr)) {
            return false;
        }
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
                          bool replace)
{
    return writePayload(directory, reference, key, value, nullptr, replace);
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
} // namespace ProjectVault
