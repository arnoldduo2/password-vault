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
#include <QCryptographicHash>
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
    // Shared Standard-tier vault keyed by the catalog password.
    {
        QTemporaryDir sharedRoot;
        require(sharedRoot.isValid(), "shared fixture directory");
        const auto sharedPath = QDir(sharedRoot.path()).filePath(QStringLiteral("catalog.kdbx"));
        const auto catalogPassword = QStringLiteral("dummy-shared-catalog-password");
        const auto catalogKey = QSharedPointer<CompositeKey>::create();
        catalogKey->addKey(QSharedPointer<PasswordKey>::create(catalogPassword));
        const auto wrongKey = QSharedPointer<CompositeKey>::create();
        wrongKey->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("dummy-wrong-shared-password")));
        ProjectVault::CatalogStore catalog(sharedPath);
        require(catalog.open(catalogPassword, true, error), "create shared-tier catalog");
        require(catalog.usesKey(*catalogKey) && !catalog.usesKey(*wrongKey), "catalog key check");
        const auto vaultDir = catalog.payloadDirectory();

        ProjectVault::CatalogRecord standard;
        standard.name = QStringLiteral("Synthetic standard key");
        standard.project = QStringLiteral("Website");
        standard.service = QStringLiteral("Example service");
        standard.environment = QStringLiteral("QA sandbox");
        standard.type = QStringLiteral("API key");
        standard.protection = QStringLiteral("Standard");
        standard.username = QStringLiteral("synthetic-login@example.test");
        standard.notes = QStringLiteral("Line one\nLine two");
        standard.rotated = QStringLiteral("2026-11-01");
        standard.due = QStringLiteral("2027-02-01");
        require(catalog.saveRecord(standard, error), "save standard metadata");
        const auto entry = ProjectVault::payloadForRecord(standard).entryId;
        const auto firstValue = QStringLiteral("dummy-shared-value");
        require(!ProjectVault::stageSharedPassword(vaultDir, catalog.sharedVault(), entry, catalogKey, firstValue, true),
                "first shared write cannot replace");
        auto staged = ProjectVault::stageSharedPassword(vaultDir, catalog.sharedVault(), entry, catalogKey, firstValue, false);
        require(staged.has_value(), "stage first shared vault generation");
        standard.hasPayload = true;
        standard.payloadShared = true;
        require(catalog.saveRecord(standard, error, &*staged), "publish shared generation with catalog");
        require(catalog.sharedVault().generation == staged->generation, "catalog references staged generation");
        require(ProjectVault::readSharedPassword(vaultDir, catalog.sharedVault(), entry, catalogKey) == firstValue,
                "read shared value with catalog key");
        require(!ProjectVault::readSharedPassword(vaultDir, catalog.sharedVault(), entry, wrongKey), "wrong password rejected");
        require(!ProjectVault::readSharedPassword(vaultDir, catalog.sharedVault(), QUuid::createUuid(), catalogKey),
                "unknown entry rejected");

        ProjectVault::CatalogRecord second = standard;
        second.id = {};
        second.hasPayload = false;
        second.payloadShared = false;
        second.name = QStringLiteral("Synthetic standard file");
        require(catalog.saveRecord(second, error), "save second standard record");
        const auto secondEntry = ProjectVault::payloadForRecord(second).entryId;
        const QByteArray binary = QByteArray::fromHex("00ff0d0a8042");
        const auto previousGeneration = catalog.sharedVault().generation;
        staged = ProjectVault::stageSharedFile(vaultDir, catalog.sharedVault(), secondEntry, catalogKey, binary, false);
        require(staged.has_value(), "stage shared file entry");
        second.hasPayload = true;
        second.payloadShared = true;
        second.payloadFile = true;
        require(catalog.saveRecord(second, error, &*staged), "publish shared file entry");
        require(!QFile::exists(ProjectVault::sharedVaultPath(vaultDir, previousGeneration)), "superseded generation removed");
        require(ProjectVault::readSharedFile(vaultDir, catalog.sharedVault(), secondEntry, catalogKey) == binary,
                "shared file entry byte-exact");
        require(ProjectVault::readSharedPassword(vaultDir, catalog.sharedVault(), entry, catalogKey) == firstValue,
                "earlier entry carried into new generation");
        require(!ProjectVault::readSharedPassword(vaultDir, catalog.sharedVault(), secondEntry, catalogKey),
                "file entry cannot be revealed as text");
        require(!ProjectVault::stageSharedPassword(vaultDir, catalog.sharedVault(), secondEntry, catalogKey, firstValue, true),
                "text replacement cannot discard a shared file");

        // Interrupted write: a staged generation that never reaches the catalog leaves the live one intact.
        const auto liveBefore = catalog.sharedVault();
        auto orphan = ProjectVault::stageSharedPassword(
            vaultDir, catalog.sharedVault(), entry, catalogKey, QStringLiteral("dummy-unpublished"), true);
        require(orphan.has_value(), "stage unpublished replacement");
        auto missing = standard;
        missing.id = QUuid::createUuid();
        require(!catalog.saveRecord(missing, error, &*orphan), "catalog rejects unknown record");
        require(!QFile::exists(ProjectVault::sharedVaultPath(vaultDir, orphan->generation)), "failed commit discards staged generation");
        require(catalog.sharedVault().generation == liveBefore.generation
                    && ProjectVault::readSharedPassword(vaultDir, catalog.sharedVault(), entry, catalogKey) == firstValue,
                "previous shared value retained after failed commit");
        auto crashed = ProjectVault::stageSharedPassword(
            vaultDir, catalog.sharedVault(), entry, catalogKey, QStringLiteral("dummy-crashed"), true);
        require(crashed.has_value(), "simulate crash after shared write");
        catalog.close();
        require(catalog.open(catalogPassword, false, error), "reopen after simulated crash");
        require(catalog.sharedVault().generation == liveBefore.generation
                    && ProjectVault::readSharedPassword(vaultDir, catalog.sharedVault(), entry, catalogKey) == firstValue,
                "crash before catalog commit keeps previous shared vault");

        // Replace and verify; the orphan from the simulated crash is cleaned up on the next commit.
        const auto replaced = QStringLiteral("dummy-shared-replacement");
        staged = ProjectVault::stageSharedPassword(vaultDir, catalog.sharedVault(), entry, catalogKey, replaced, true);
        auto reloaded = catalog.records().first();
        require(staged && catalog.saveRecord(reloaded, error, &*staged), "replace shared value");
        require(!QFile::exists(ProjectVault::sharedVaultPath(vaultDir, crashed->generation)), "orphaned generation cleaned");
        require(ProjectVault::readSharedPassword(vaultDir, catalog.sharedVault(), entry, catalogKey) == replaced,
                "read replaced shared value");

        // Metadata persistence: username, notes, dates, custom environment, shared marker.
        catalog.close();
        require(catalog.open(catalogPassword, false, error) && catalog.records().size() == 2, "reopen shared catalog");
        const auto& persisted = catalog.records().first();
        require(persisted.username == standard.username && persisted.notes == standard.notes
                    && persisted.rotated == standard.rotated && persisted.due == standard.due
                    && persisted.environment == QStringLiteral("QA sandbox") && persisted.payloadShared
                    && persisted.payloadDigest.isEmpty(),
                "username, notes, dates, environment and shared marker persist");
        require(ProjectVault::searchCatalog(catalog.records(), QStringLiteral("synthetic-login@"), {}).size() == 2,
                "username search");
        require(ProjectVault::searchCatalog(catalog.records(), QString(), {QString(), QString(), QStringLiteral("qa SANDBOX"), QString()})
                        .size()
                    == 2,
                "custom environment filter");
        require(ProjectVault::searchCatalog(catalog.records(), QString(), {QString(), QString(), QStringLiteral("Production"), QString()})
                    .isEmpty(),
                "custom environment excluded from Production filter");
        require(ProjectVault::isProductionEnvironment(QStringLiteral("prod"))
                    && ProjectVault::isProductionEnvironment(QStringLiteral("PRODUCTION"))
                    && !ProjectVault::isProductionEnvironment(QStringLiteral("Preproduction")),
                "production badge rule");

        // Backup includes the shared vault; restore with a new catalog password re-keys it.
        const auto sharedBackup = QDir(sharedRoot.path()).filePath(QStringLiteral("shared.vwbak"));
        const auto recoveryPassword = QStringLiteral("dummy-shared-backup-recovery");
        require(ProjectVault::BackupService::save(sharedBackup, recoveryPassword, catalog, vaultDir, error),
                "back up catalog with shared vault");

        // Catalog password change re-keys the shared vault as a new generation.
        const auto generationBeforeRekey = catalog.sharedVault().generation;
        const auto changedPassword = QStringLiteral("dummy-changed-catalog-password");
        const auto changedKey = QSharedPointer<CompositeKey>::create();
        changedKey->addKey(QSharedPointer<PasswordKey>::create(changedPassword));
        require(catalog.changePassword(changedPassword, error), "change catalog password");
        require(catalog.sharedVault().generation != generationBeforeRekey
                    && !QFile::exists(ProjectVault::sharedVaultPath(vaultDir, generationBeforeRekey)),
                "re-key publishes a new generation");
        require(!ProjectVault::readSharedPassword(vaultDir, catalog.sharedVault(), entry, catalogKey)
                    && ProjectVault::readSharedPassword(vaultDir, catalog.sharedVault(), entry, changedKey) == replaced,
                "shared vault follows new catalog password");
        catalog.close();
        require(!catalog.open(catalogPassword, false, error) && catalog.open(changedPassword, false, error),
                "catalog re-keyed");
        catalog.close();

        // Tampered shared vault is rejected on read and by backup.
        {
            ProjectVault::CatalogStore tampered(sharedPath);
            require(tampered.open(changedPassword, false, error), "open for tamper check");
            QFile vaultFile(ProjectVault::sharedVaultPath(vaultDir, tampered.sharedVault().generation));
            require(vaultFile.open(QIODevice::Append) && vaultFile.write("x") == 1, "tamper shared vault");
            vaultFile.close();
            require(!ProjectVault::readSharedPassword(vaultDir, tampered.sharedVault(), entry, changedKey),
                    "digest mismatch rejected");
            require(!ProjectVault::BackupService::save(QDir(sharedRoot.path()).filePath(QStringLiteral("tampered.vwbak")),
                                                       recoveryPassword, tampered, vaultDir, error),
                    "backup rejects tampered shared vault");
        }

        const QDir sharedRestoreRoot(QDir(sharedRoot.path()).filePath(QStringLiteral("restore-profile")));
        const auto restoredPassword = QStringLiteral("dummy-restored-catalog-password");
        const auto restoredKey = QSharedPointer<CompositeKey>::create();
        restoredKey->addKey(QSharedPointer<PasswordKey>::create(restoredPassword));
        auto sharedRestore = ProjectVault::BackupService::prepare(
            sharedRestoreRoot, sharedBackup, recoveryPassword, catalogPassword, restoredPassword, error);
        require(sharedRestore && sharedRestore->activate(sharedRestoreRoot, error), "restore backup with shared vault");
        ProjectVault::CatalogStore restoredShared(ProjectVault::BackupService::activeCatalog(sharedRestoreRoot, error));
        require(restoredShared.open(restoredPassword, false, error), "open restored shared catalog");
        const auto restoredDir = restoredShared.payloadDirectory();
        require(ProjectVault::readSharedPassword(restoredDir, restoredShared.sharedVault(), entry, restoredKey) == replaced
                    && ProjectVault::readSharedFile(restoredDir, restoredShared.sharedVault(), secondEntry, restoredKey) == binary,
                "restored shared vault re-keyed to new catalog password");
        require(!ProjectVault::readSharedPassword(restoredDir, restoredShared.sharedVault(), entry, catalogKey),
                "restored shared vault rejects old catalog password");
        const auto restoredFiles = restoredDir.entryList({QStringLiteral("standard-*.kdbx")}, QDir::Files);
        require(restoredFiles.size() == 1, "restore leaves one shared generation");

        // Removal stages a generation without the entry.
        auto removal = ProjectVault::stageSharedRemoval(restoredDir, restoredShared.sharedVault(), secondEntry, restoredKey);
        const auto secondId = restoredShared.records().last().id;
        require(removal && restoredShared.removeRecord(secondId, error, &*removal), "delete shared entry");
        require(!ProjectVault::readSharedFile(restoredDir, restoredShared.sharedVault(), secondEntry, restoredKey)
                    && ProjectVault::readSharedPassword(restoredDir, restoredShared.sharedVault(), entry, restoredKey) == replaced,
                "removal keeps other shared entries");
        restoredShared.close();

        // Old-format backup (made above without a shared vault) still restores.
        auto legacy = ProjectVault::BackupService::prepare(
            QDir(sharedRoot.path()).filePath(QStringLiteral("legacy-profile")), portablePath, portablePassword, password, {}, error);
        require(legacy != nullptr, "backup without shared vault still restores");

        // Website TOTP codes from a raw base32 seed and an otpauth URI (RFC 6238 SHA-1 vector).
        const auto rfcSeed = QStringLiteral("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        const auto raw = ProjectVault::Authenticator::websiteCodes(rfcSeed, 59);
        require(raw.size() == 1 && raw.first().code == QStringLiteral("287082") && raw.first().validUntil == 60,
                "TOTP code from raw base32 seed");
        const auto spaced = ProjectVault::Authenticator::websiteCodes(QStringLiteral("gezd gnbv gy3t qojq gezd gnbv gy3t qojq"), 59);
        require(spaced.size() == 1 && spaced.first().code == QStringLiteral("287082"), "TOTP code from formatted seed");
        const auto uri = ProjectVault::Authenticator::websiteCodes(
            QStringLiteral("otpauth://totp/Example:user?secret=%1&issuer=Example&digits=8").arg(rfcSeed), 59);
        require(uri.size() == 1 && uri.first().code == QStringLiteral("94287082"), "TOTP code from otpauth URI");
        const auto window = ProjectVault::Authenticator::websiteCodes(rfcSeed, 55, 15);
        require(window.size() == 2 && window[1].validFrom == 60, "codes cover the reveal window");
        require(ProjectVault::Authenticator::websiteCodes(QStringLiteral("otpauth://hotp/x?secret=%1").arg(rfcSeed), 59).isEmpty()
                    && ProjectVault::Authenticator::websiteCodes(QStringLiteral("ABC"), 59).isEmpty()
                    && ProjectVault::Authenticator::websiteCodes(QString(), 59).isEmpty(),
                "unusable seeds yield no code");
    }
    return 0;
}
