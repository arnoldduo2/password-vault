/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "BackupService.h"

#include "CatalogStore.h"
#include "PayloadStore.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttachments.h"
#include "core/Group.h"
#include "format/KeePass2.h"
#include "format/KeePass2Reader.h"
#include "format/KeePass2Writer.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QSet>

#include <algorithm>

namespace ProjectVault
{
namespace
{
const auto CatalogName = QStringLiteral("catalog.kdbx");
const auto Manifest = QStringLiteral("manifest.json");
const auto ActiveFile = QStringLiteral("active-vault");
const auto AuthenticatorPolicy = QStringLiteral("authenticator-required");
const auto ActivationFactorFlag = QByteArrayLiteral("\nfactor-required");
const auto PayloadFolder = QStringLiteral("payloads");
const auto RestoreFolder = QStringLiteral("restores");
const auto BackupRoot = QUuid(QStringLiteral("{37abce02-fa0a-4633-9b48-262227eab6bd}"));
constexpr qint64 MaxSnapshotBytes = 512 * 1024 * 1024;

QString message(const char* text)
{
    return QCoreApplication::translate("BackupService", text);
}

QSharedPointer<CompositeKey> keyFor(const QString& password)
{
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(password));
    return key;
}

QString hash(const QByteArray& bytes)
{
    return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

bool isDatabase(const QByteArray& bytes)
{
    return bytes.startsWith(QByteArray::fromHex("03d9a29a67fb4bb5"));
}

bool saveBytes(const QString& path, const QByteArray& bytes, bool replace = false)
{
    QSaveFile output(path);
    output.setDirectWriteFallback(false);
    return output.open(QIODevice::WriteOnly) && output.write(bytes) == bytes.size()
           && !QFileInfo(path).isSymLink() && (replace || !QFileInfo::exists(path)) && output.commit();
}

bool validPayloadName(const QString& filename)
{
    if (!filename.endsWith(QStringLiteral(".kdbx"))) {
        return false;
    }
    const auto name = filename.chopped(5);
    const QUuid id(name);
    return !id.isNull() && id.toString(QUuid::WithoutBraces) == name;
}
} // namespace

PreparedRestore::PreparedRestore(const QString& stagingTemplate)
    : m_stage(stagingTemplate)
{
}

QDateTime PreparedRestore::created() const
{
    return m_created;
}

bool PreparedRestore::isProtected() const
{
    return m_protected;
}

bool PreparedRestore::activate(const QDir& root, QString& error)
{
    if (BackupService::authenticatorRequired(root) && !m_authenticator) {
        error = message("This vault requires Authenticator. Choose a backup made after enrollment.");
        return false;
    }
    const QDir restoreRoot(root.filePath(RestoreFolder));
    const auto generation = QFileInfo(m_stage.path()).fileName();
    if (QFileInfo(m_stage.path()).absolutePath() != restoreRoot.absolutePath()
        || !QFileInfo::exists(QDir(m_stage.path()).filePath(CatalogName))
        || !saveBytes(root.filePath(ActiveFile), generation.toUtf8() + (m_authenticator ? ActivationFactorFlag : QByteArray()), true)) {
        error = message("Could not activate the restored catalog. The previous vault is still selected.");
        return false;
    }
    m_stage.setAutoRemove(false);
    return true;
}

bool BackupService::authenticatorRequired(const QDir& root)
{
    const QFileInfo policy(root.filePath(AuthenticatorPolicy));
    if (policy.exists() || policy.isSymLink()) {
        return true;
    }
    QFile active(root.filePath(ActiveFile));
    return !QFileInfo(active.fileName()).isSymLink() && active.open(QIODevice::ReadOnly) && active.size() <= 64
           && active.readAll().endsWith(ActivationFactorFlag);
}

bool BackupService::rememberAuthenticator(const QDir& root, QString& error)
{
    if (authenticatorRequired(root) || saveBytes(root.filePath(AuthenticatorPolicy), QByteArrayLiteral("1"))) {
        return true;
    }
    error = message("Could not save the local Authenticator policy.");
    return false;
}

QString BackupService::activeCatalog(const QDir& root, QString& error)
{
    QFile marker(root.filePath(ActiveFile));
    if (!marker.exists() && !QFileInfo(marker.fileName()).isSymLink()) {
        return root.filePath(CatalogName);
    }
    if (!QFileInfo(marker.fileName()).isSymLink() && marker.open(QIODevice::ReadOnly) && marker.size() <= 64) {
        auto contents = marker.readAll();
        if (contents.endsWith(ActivationFactorFlag)) {
            contents.chop(ActivationFactorFlag.size());
        }
        const auto generation = QString::fromUtf8(contents);
        const auto suffix = generation.mid(6);
        const bool valid = generation.startsWith(QStringLiteral("vault-")) && suffix.size() == 6
                           && std::all_of(suffix.cbegin(), suffix.cend(), [](QChar character) {
                                  return character.isLetterOrNumber() && character.unicode() < 128;
                              });
        const auto path = root.filePath(RestoreFolder + QLatin1Char('/') + generation + QLatin1Char('/') + CatalogName);
        if (valid && QFileInfo(path).isFile() && !QFileInfo(path).isSymLink()) {
            return path;
        }
    }
    error = message("The active vault location is invalid. Restore a verified backup or inspect the local vault files.");
    return {};
}

bool BackupService::save(const QString& destination,
                         const QString& recoveryPassword,
                         const CatalogStore& catalog,
                         const QDir& payloadDirectory,
                         QString& error,
                         const QByteArray& snapshot)
{
    if (destination.isEmpty() || recoveryPassword.trimmed().isEmpty() || QFileInfo::exists(destination)) {
        error = message("Choose a new backup filename and a recovery password.");
        return false;
    }
    const auto catalogBytes = snapshot.isEmpty() ? catalog.encryptedSnapshot(error) : snapshot;
    if (catalogBytes.isEmpty()) {
        return false;
    }

    Database archive;
    archive.rootGroup()->setUuid(BackupRoot);
    archive.rootGroup()->setAutoTypeEnabled(Group::Disable);
    archive.setKdf(KeePass2::uuidToKdf(KeePass2::KDF_ARGON2ID));
    archive.setCompressionAlgorithm(Database::CompressionNone);
    if (!archive.setKey(keyFor(recoveryPassword))) {
        error = message("Could not initialize the backup recovery key.");
        return false;
    }
    auto* entry = new Entry();
    entry->setGroup(archive.rootGroup());
    auto* files = entry->attachments();
    files->set(CatalogName, catalogBytes);
    QJsonObject hashes{{CatalogName, hash(catalogBytes)}};
    qint64 total = catalogBytes.size();
    const auto& shared = catalog.sharedVault();
    if (!shared.generation.isNull()) {
        // The shared Standard-tier vault is captured once and must match the catalog's digest.
        const auto path = sharedVaultPath(payloadDirectory, shared.generation);
        QFile vault(path);
        const auto bytes = !QFileInfo(path).isSymLink() && vault.open(QIODevice::ReadOnly)
                               ? vault.read(MaxSnapshotBytes - total + 1)
                               : QByteArray();
        if (!vault.atEnd() || vault.error() != QFile::NoError || bytes.size() > MaxSnapshotBytes - total
            || !isDatabase(bytes) || QCryptographicHash::hash(bytes, QCryptographicHash::Sha256) != shared.digest) {
            error = message("The shared credential vault is missing or does not match the catalog. Lock and reopen the vault before backing up.");
            return false;
        }
        const auto filename = QFileInfo(path).fileName();
        hashes.insert(filename, hash(bytes));
        files->set(filename, bytes);
        total += bytes.size();
    }
    for (const auto& record : catalog.records()) {
        if (!record.hasPayload || record.payloadShared) {
            continue;
        }
        const auto path = payloadPath(payloadDirectory, payloadForRecord(record));
        QFile payload(path);
        if (QFileInfo(path).isSymLink() || !payload.open(QIODevice::ReadOnly)
            || payload.size() > MaxSnapshotBytes - total) {
            error = message("A credential file is missing, unreadable, or exceeds the backup size limit.");
            return false;
        }
        const auto bytes = payload.read(MaxSnapshotBytes - total + 1);
        if (!payload.atEnd() || payload.error() != QFile::NoError || bytes.size() > MaxSnapshotBytes - total
            || !isDatabase(bytes) || record.payloadDigest.isEmpty()
            || QCryptographicHash::hash(bytes, QCryptographicHash::Sha256) != record.payloadDigest) {
            error = message("A credential file could not be verified. Unlock older credentials once before backing up, or recover the matching file.");
            return false;
        }
        const auto filename = QFileInfo(path).fileName();
        hashes.insert(filename, hash(bytes));
        files->set(filename, bytes);
        total += bytes.size();
    }
    QJsonObject manifest{{QStringLiteral("version"), 1},
                         {QStringLiteral("created"), QDateTime::currentDateTimeUtc().toString(Qt::ISODate)},
                         {QStringLiteral("files"), hashes}};
    files->set(Manifest, QJsonDocument(manifest).toJson(QJsonDocument::Compact));
    QSaveFile output(destination);
    output.setDirectWriteFallback(false);
    KeePass2Writer writer;
    if (!output.open(QIODevice::WriteOnly) || !writer.writeDatabase(&output, &archive)
        || QFileInfo::exists(destination) || QFileInfo(destination).isSymLink() || !output.commit()) {
        error = message("Could not write the encrypted backup.");
        return false;
    }
    return true;
}

std::unique_ptr<PreparedRestore> BackupService::prepare(const QDir& root,
                                                        const QString& source,
                                                        const QString& recoveryPassword,
                                                        const QString& originalCatalogPassword,
                                                        const QString& newCatalogPassword,
                                                        QString& error,
                                                        const SecondFactor& secondFactor)
{
    Database archive;
    KeePass2Reader reader;
    const QFileInfo file(source);
    if (recoveryPassword.trimmed().isEmpty() || !file.isFile() || file.size() > MaxSnapshotBytes + 16 * 1024 * 1024
        || !reader.readDatabase(source, keyFor(recoveryPassword), &archive)
        || archive.rootGroup()->uuid() != BackupRoot || archive.rootGroup()->entries().size() != 1) {
        error = message("Could not unlock a supported backup. Check the file and recovery password.");
        return {};
    }
    const auto* files = archive.rootGroup()->entries().first()->attachments();
    const auto manifest = QJsonDocument::fromJson(files->value(Manifest)).object();
    const auto created = QDateTime::fromString(manifest.value(QStringLiteral("created")).toString(), Qt::ISODate);
    const auto hashes = manifest.value(QStringLiteral("files")).toObject();
    if (manifest.value(QStringLiteral("version")).toInt() != 1 || !created.isValid()
        || !hashes.contains(CatalogName) || files->keys().size() != hashes.size() + 1) {
        error = message("The backup manifest is incomplete or unsupported.");
        return {};
    }
    if (!QDir().mkpath(root.filePath(RestoreFolder))) {
        error = message("Could not create the restore directory.");
        return {};
    }
    auto prepared = std::make_unique<PreparedRestore>(root.filePath(RestoreFolder + QStringLiteral("/vault-XXXXXX")));
    QDir stage(prepared->m_stage.path());
    if (!prepared->m_stage.isValid() || !stage.mkdir(PayloadFolder)) {
        error = message("Could not prepare the restore directory.");
        return {};
    }
    qint64 total = 0;
    for (auto file = hashes.constBegin(); file != hashes.constEnd(); ++file) {
        const bool isCatalog = file.key() == CatalogName;
        const auto bytes = files->value(file.key());
        if ((!isCatalog && !validPayloadName(file.key()) && !validSharedVaultName(file.key()))
            || bytes.size() > MaxSnapshotBytes - total
            || !isDatabase(bytes) || hash(bytes) != file.value().toString()
            || !saveBytes(stage.filePath(isCatalog ? CatalogName : PayloadFolder + QLatin1Char('/') + file.key()), bytes)) {
            error = message("A file in the backup is missing, damaged, or could not be staged.");
            return {};
        }
        total += bytes.size();
    }

    CatalogStore catalog(stage.filePath(CatalogName));
    QByteArray secret;
    const auto blob = catalog.protectionBlob();
    if (!blob.isEmpty()) {
        QString reason;
        if (secondFactor) {
            secret = secondFactor(blob, reason);
        }
        if (secret.isEmpty()) {
            error = reason.isEmpty() ? message("This backup needs Windows Hello or the recovery key.") : reason;
            return {};
        }
        prepared->m_protected = true;
    }
    const bool opened = catalog.open(originalCatalogPassword, false, error, secret);
    secret.fill(0);
    if (!opened) {
        return {};
    }
    QSet<QString> expected{CatalogName};
    const auto& shared = catalog.sharedVault();
    if (!shared.generation.isNull()) {
        // Backups made before the shared tier have no shared reference and skip this check.
        const auto name = QFileInfo(sharedVaultPath(stage, shared.generation)).fileName();
        if (hashes.value(name).toString() != QString::fromLatin1(shared.digest.toHex())) {
            error = message("The shared credential vault does not match the digest recorded in the catalog.");
            return {};
        }
        expected.insert(name);
    }
    for (const auto& record : catalog.records()) {
        if (record.hasPayload && !record.payloadShared) {
            const auto name = QFileInfo(payloadPath(stage, payloadForRecord(record))).fileName();
            if (record.payloadDigest.isEmpty()
                || hashes.value(name).toString() != QString::fromLatin1(record.payloadDigest.toHex())) {
                error = message("A credential file does not match the identity recorded in the catalog.");
                return {};
            }
            expected.insert(name);
        }
    }
    if (expected.size() != hashes.size()
        || !std::all_of(expected.cbegin(), expected.cend(), [&hashes](const QString& name) { return hashes.contains(name); })) {
        error = message("The backup contents do not match the recovered catalog.");
        return {};
    }
    if (!newCatalogPassword.isEmpty() && !catalog.changePassword(newCatalogPassword, error)) {
        return {};
    }
    if (!catalog.authenticator().isEmpty()) {
        auto required = catalog.authenticator();
        required.insert(QStringLiteral("recoveryRequired"), true);
        if (!catalog.saveAuthenticator(required, error)) {
            return {};
        }
        prepared->m_authenticator = true;
    }
    catalog.close();
    prepared->m_created = created;
    return prepared;
}
} // namespace ProjectVault
