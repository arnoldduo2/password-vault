/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/CatalogStore.h"
#include "projectvault/BackupService.h"
#include "projectvault/Authenticator.h"
#include "projectvault/PayloadStore.h"
#include "crypto/Crypto.h"
#include "core/Totp.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>

#include <cstdlib>

namespace
{
void require(bool condition, const char* context)
{
    if (!condition) {
        qCritical("Catalog regression: %s", context);
        std::exit(1);
    }
}
} // namespace

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    require(Crypto::init(), "cryptography initialization");
    QTemporaryDir directory;
    require(directory.isValid(), "fixture directory");
    const auto path = directory.filePath(QStringLiteral("catalog.kdbx"));
    const auto password = QStringLiteral("dummy-test-catalog-password");
    QString error;
    ProjectVault::CatalogStore store(path);
    require(store.open(password, true, error), "create encrypted catalog");
    ProjectVault::CatalogRecord row;
    row.name = QStringLiteral("Synthetic Claude credential");
    row.project = QStringLiteral("Test project");
    row.service = QStringLiteral("Anthropic");
    row.environment = QStringLiteral("Development");
    row.type = QStringLiteral("API key");
    row.variable = QStringLiteral("SYNTHETIC_ANTHROPIC_API_KEY");
    row.account = QStringLiteral("Catalog test account");
    row.consoleUrl = QStringLiteral("https://example.test/console");
    require(store.saveRecord(row, error) && !row.id.isNull(), "save record and assign ID");

    ProjectVault::CatalogStore other(path);
    require(!other.open(password, false, error), "second writer rejected");
    const auto matches = ProjectVault::searchCatalog(store.records(), QStringLiteral("synthetic_anthropic_api_key"), {});
    require(matches == QVector<int>{0}, "variable-name search");
    require(ProjectVault::searchCatalog(store.records(), QStringLiteral("test account"), {}).size() == 1, "account search");
    require(ProjectVault::searchCatalog(store.records(), password, {}).isEmpty(), "password excluded from search");
    require(ProjectVault::searchCatalog(store.records(),
                                        QString(),
                                        {QString(), QString(), QStringLiteral("Production"), QString()}).isEmpty(),
            "environment filter");
    require(!ProjectVault::validConsoleUrl(QStringLiteral("http://example.test/"))
                && !ProjectVault::validConsoleUrl(QStringLiteral("https://user@example.test/"))
                && !ProjectVault::validConsoleUrl(QStringLiteral("https://example.test/?token=sample"))
                && !ProjectVault::validConsoleUrl(QStringLiteral("https://example.test/#sample")),
            "reject unsafe management URLs");

    store.close();
    require(store.records().isEmpty() && !store.isOpen(), "lock releases catalog state");
    require(!store.open(QStringLiteral("wrong-test-password"), false, error), "wrong password rejected");
    require(!store.open(password, true, error), "create does not overwrite");
    require(store.open(password, false, error), "reopen encrypted catalog");
    require(store.records().size() == 1 && store.records().first().id == row.id
                && store.records().first().consoleUrl == row.consoleUrl,
            "stable ID and URL after restart");
    row.name = QStringLiteral("Renamed synthetic credential");
    require(store.saveRecord(row, error), "persist metadata edit");
    store.close();
    require(other.open(password, false, error) && other.records().first().name == row.name, "edit survives reopen");

    QFile encrypted(path);
    require(encrypted.open(QIODevice::ReadOnly), "read encrypted fixture");
    const auto originalBytes = encrypted.readAll();
    require(!originalBytes.isEmpty() && !originalBytes.contains(row.variable.toUtf8())
                && !originalBytes.contains(row.name.toUtf8()) && !originalBytes.contains(password.toUtf8()),
            "no plaintext markers inside KDBX file");
    encrypted.close();
    require(encrypted.open(QIODevice::Append), "simulate external file change");
    require(encrypted.write("changed-on-disk") == 15, "append external change");
    encrypted.close();
    auto attempted = row;
    attempted.name = QStringLiteral("Conflicting edit");
    require(!other.saveRecord(attempted, error) && other.records().first().name == row.name,
            "conflicting edit does not replace committed in-memory record");
    require(encrypted.open(QIODevice::ReadOnly) && encrypted.readAll() == originalBytes + "changed-on-disk",
            "conflicting edit leaves external file intact");

    const QDir payloads(directory.filePath(QStringLiteral("payloads")));
    const auto reference = ProjectVault::payloadForRecord(row.id);
    const auto firstKey = QSharedPointer<CompositeKey>::create();
    firstKey->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("dummy-first-payload-password")));
    const auto secondKey = QSharedPointer<CompositeKey>::create();
    secondKey->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("dummy-second-payload-password")));
    const auto before = QStringLiteral("dummy\nmultiline");
    const auto after = QStringLiteral("replacement\ndummy");
    require(ProjectVault::writePayloadPassword(payloads, reference, firstKey, before, false), "write separate payload");
    require(!ProjectVault::writePayloadPassword(payloads, reference, firstKey, after, false), "create refuses replacement");
    require(!ProjectVault::writePayloadPassword(payloads, reference, secondKey, after, true), "replacement rejects wrong password");
    require(ProjectVault::readPayloadPassword(payloads, reference, firstKey) == before, "failed write retains prior value");
    require(ProjectVault::writePayloadPassword(payloads, reference, firstKey, after, true), "authenticated replacement");
    require(ProjectVault::readPayloadPassword(payloads, reference, firstKey) == after, "read replacement");
    const auto secondReference = ProjectVault::payloadForRecord(QUuid::createUuid());
    require(ProjectVault::writePayloadPassword(payloads, secondReference, secondKey, before, false), "second payload");
    require(!ProjectVault::verifyPayload(payloads, secondReference, firstKey), "independent payload keys");
    const auto missing = ProjectVault::payloadForRecord(QUuid::createUuid());
    require(!ProjectVault::verifyPayload(payloads, missing, firstKey), "missing payload fails closed");
    require(QFile::copy(ProjectVault::payloadPath(payloads, reference), ProjectVault::payloadPath(payloads, missing)),
            "simulate a swapped payload file");
    require(!ProjectVault::verifyPayload(payloads, missing, firstKey), "wrong payload identity fails closed");
    const auto fileReference = ProjectVault::payloadForRecord(QUuid::createUuid());
    const QByteArray binary = QByteArray::fromHex("00ff0d0a80420100");
    require(ProjectVault::writePayloadFile(payloads, fileReference, secondKey, binary, false), "import binary credential");
    require(ProjectVault::payloadIsFile(payloads, fileReference, secondKey) == true, "recover file format after interrupted link");
    require(!ProjectVault::readPayloadFile(payloads, fileReference, firstKey), "reject wrong export password");
    require(ProjectVault::readPayloadFile(payloads, fileReference, secondKey) == binary, "binary export is byte-exact");
    require(!ProjectVault::readPayloadPassword(payloads, fileReference, secondKey), "binary credentials cannot be revealed as text");
    require(!ProjectVault::writePayloadPassword(payloads, fileReference, secondKey, after, true),
            "replacing text cannot silently discard a binary credential");

    const auto portablePath = directory.filePath(QStringLiteral("backup.vwbak"));
    const auto portablePassword = QStringLiteral("dummy-backup-recovery");
    ProjectVault::CatalogStore source(directory.filePath(QStringLiteral("source.kdbx")));
    require(source.open(password, true, error), "backup source catalog");
    auto backedUp = row;
    backedUp.id = {};
    backedUp.hasPayload = false;
    require(source.saveRecord(backedUp, error), "backup source record");
    const auto backedUpRef = ProjectVault::payloadForRecord(backedUp.id);
    require(ProjectVault::writePayloadFile(payloads, backedUpRef, firstKey, binary, false), "backup binary source");
    backedUp.hasPayload = true;
    backedUp.payloadFile = true;
    require(ProjectVault::verifyPayload(payloads, backedUpRef, firstKey, &backedUp.payloadDigest),
            "authenticate payload identity before committing its digest");
    require(source.saveRecord(backedUp, error), "commit backup payload reference");
    require(ProjectVault::BackupService::save(portablePath, portablePassword, source, payloads, error), "portable backup");
    QFile changedPayload(ProjectVault::payloadPath(payloads, backedUpRef));
    require(changedPayload.open(QIODevice::Append) && changedPayload.write("trailing-damage") == 15,
            "simulate changed live ciphertext");
    changedPayload.close();
    require(!ProjectVault::BackupService::save(directory.filePath(QStringLiteral("blocked.vwbak")),
                                               portablePassword, source, payloads, error),
            "reject changed ciphertext before backup");
    const QDir restoredRoot(directory.filePath(QStringLiteral("restored-profile")));
    const auto previousPath = restoredRoot.filePath(QStringLiteral("catalog.kdbx"));
    ProjectVault::CatalogStore previous(previousPath);
    require(previous.open(password, true, error), "previous live catalog");
    previous.close();
    require(!ProjectVault::BackupService::prepare(restoredRoot, portablePath, password, password, {}, error),
            "reject wrong backup recovery password");
    const auto newPassword = QStringLiteral("dummy-new-catalog-password");
    auto restore = ProjectVault::BackupService::prepare(restoredRoot, portablePath, portablePassword, password, newPassword, error);
    require(restore && restore->created().isValid(), "stage and validate backup");
    require(ProjectVault::BackupService::activeCatalog(restoredRoot, error) == previousPath, "staging does not activate");
    require(restore->activate(restoredRoot, error), "activate validated backup");
    const auto activePath = ProjectVault::BackupService::activeCatalog(restoredRoot, error);
    require(!activePath.isEmpty() && activePath != previousPath && QFile::exists(previousPath), "retain previous vault");
    ProjectVault::CatalogStore restored(activePath);
    require(!restored.open(password, false, error) && restored.open(newPassword, false, error), "rekey restored catalog");
    require(restored.records().size() == 1 && restored.records().first().id == backedUp.id, "restore catalog identity");
    const QDir restoredPayloads(QFileInfo(activePath).dir().filePath(QStringLiteral("payloads")));
    require(ProjectVault::readPayloadFile(restoredPayloads, backedUpRef, firstKey) == binary, "restore exact attachment bytes");

    const auto seed = QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    const auto factorRecovery = ProjectVault::Authenticator::newRecoveryCode();
    require(ProjectVault::Authenticator::matchesCode(seed, QStringLiteral("287082"), 59), "RFC TOTP reference code");
    require(ProjectVault::Authenticator::enroll(restored, seed, factorRecovery, {}, QStringLiteral("287082"), 59, error),
            "enroll authenticator");
    require(!ProjectVault::Authenticator::approve(restored, QStringLiteral("287082"), 59, error), "consume enrollment code");
    const auto nextCode = Totp::generateTotp(Totp::createSettings(seed), nullptr, 90);
    require(ProjectVault::Authenticator::approve(restored, nextCode, 90, error), "accept next code");
    restored.close();
    require(restored.open(newPassword, false, error), "reopen with authenticator state");
    require(!ProjectVault::Authenticator::approve(restored, nextCode, 90, error), "reject replay after restart");
    require(!ProjectVault::Authenticator::approve(restored, QStringLiteral("287082"), 59, error), "reject clock rollback");
    const auto factorBackup = directory.filePath(QStringLiteral("factor.vwbak"));
    require(ProjectVault::BackupService::save(factorBackup, portablePassword, restored, restoredPayloads, error),
            "back up enrolled vault");
    auto restoredFactor = ProjectVault::BackupService::prepare(
        restoredRoot, factorBackup, portablePassword, newPassword, {}, error);
    require(restoredFactor && restoredFactor->activate(restoredRoot, error), "restore authenticator as recovery required");
    ProjectVault::CatalogStore recovered(ProjectVault::BackupService::activeCatalog(restoredRoot, error));
    require(recovered.open(newPassword, false, error), "open recovered authenticator state");
    const auto laterCode = Totp::generateTotp(Totp::createSettings(seed), nullptr, 120);
    require(!ProjectVault::Authenticator::approve(recovered, laterCode, 120, error), "restore cannot revive old seed");
    const auto replacementSeed = ProjectVault::Authenticator::newSeed();
    const auto replacementCode = Totp::generateTotp(Totp::createSettings(replacementSeed), nullptr, 120);
    require(ProjectVault::Authenticator::enroll(recovered,
                                              replacementSeed,
                                              ProjectVault::Authenticator::newRecoveryCode(),
                                              factorRecovery,
                                              replacementCode,
                                              120,
                                              error),
            "separate recovery code allows fresh enrollment");
    return 0;
}
