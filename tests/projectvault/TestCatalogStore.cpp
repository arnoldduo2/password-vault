/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/CatalogStore.h"
#include "projectvault/Navigation.h"
#include "projectvault/BackupService.h"
#include "projectvault/BrowserAccess.h"
#include "projectvault/Authenticator.h"
#include "projectvault/PayloadStore.h"
#include "crypto/Crypto.h"
#include "core/Totp.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "format/KeePass2Writer.h"
#include "format/KeePass2Reader.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDate>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QTemporaryDir>

#include <algorithm>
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
// Writes a catalog fixture with flat custom data per entry; schema 1 is what older builds wrote.
void writeFixture(const QString& path,
                  const QString& password,
                  const QVector<QMap<QString, QString>>& entries,
                  const QString& schema = QStringLiteral("1"),
                  const QMap<QString, QString>& metadata = {})
{
    Database db;
    db.metadata()->customData()->set(QStringLiteral("Vaultwerk.Catalog.Schema"), schema);
    for (auto it = metadata.cbegin(); it != metadata.cend(); ++it) {
        db.metadata()->customData()->set(it.key(), it.value());
    }
    db.rootGroup()->setAutoTypeEnabled(Group::Disable);
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(password));
    require(db.setKey(key), "schema 1 fixture key");
    for (const auto& fields : entries) {
        auto* entry = new Entry();
        entry->setUuid(QUuid::createUuid());
        entry->setTitle(fields.value(QStringLiteral("Title")));
        for (auto it = fields.cbegin(); it != fields.cend(); ++it) {
            if (it.key() != QStringLiteral("Title")) {
                entry->customData()->set(it.key(), it.value());
            }
        }
        entry->setGroup(db.rootGroup());
    }
    QFile file(path);
    KeePass2Writer writer;
    require(file.open(QIODevice::WriteOnly) && writer.writeDatabase(&file, &db), "write schema 1 fixture");
}

// One value of the catalog's metadata, as another program with the password would read it.
QString storedMetadata(const QString& path, const QString& password, const QString& name)
{
    QFile raw(path);
    Database db;
    KeePass2Reader reader;
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(password));
    require(raw.open(QIODevice::ReadOnly) && reader.readDatabase(&raw, key, &db), "read the raw catalog");
    return db.metadata()->customData()->value(name);
}

void testPinRules()
{
    using namespace ProjectVault;
    for (const auto* refused : {"", "12345", "111111", "123456", "654321", "234567", "12a456", "402 718", "-402718",
                                "\xd9\xa4\xd9\xa0\xd9\xa2\xd9\xa7\xd9\xa1\xd9\xa8"}) {
        require(!pinProblem(QString::fromUtf8(refused)).isEmpty(), "a weak or malformed PIN is refused");
    }
    require(pinProblem(QStringLiteral("402718")).isEmpty() && pinProblem(QStringLiteral("112233")).isEmpty()
                && pinProblem(QStringLiteral("40271890")).isEmpty(),
            "a six-digit PIN is accepted");

    const auto pin = QStringLiteral("402718");
    // A failed hash is no object at all, so it can't be saved over the paired browsers.
    static_assert(std::is_same_v<decltype(withPin({}, pin)), std::optional<QJsonObject>>);
    const auto one = withPin({}, pin).value_or(QJsonObject());
    const auto two = withPin({}, pin).value_or(QJsonObject());
    require(hasPin(one) && !hasPin({}) && one != two, "the same PIN gives two different stored hashes");
    require(pinMatches(one, pin) && pinMatches(two, pin), "the right PIN matches");
    require(!pinMatches(one, QStringLiteral("402719")) && !pinMatches(one, {}) && !pinMatches({}, pin)
                && !pinMatches({}, {}),
            "a wrong or missing PIN does not match");
    require(!QJsonDocument(one).toJson().contains(pin.toUtf8()), "the PIN is not stored");
}

// Schemas 1 to 4 open and become 5, and what the browser connection stores survives everything done to a vault.
void testBrowserAccess()
{
    using namespace ProjectVault;
    QTemporaryDir directory;
    require(directory.isValid(), "browser fixture directory");
    const auto password = QStringLiteral("dummy-browser-password");
    const auto schemaKey = QStringLiteral("Vaultwerk.Catalog.Schema");
    QString error;
    for (int schema = 1; schema <= 4; ++schema) {
        const auto path = directory.filePath(QStringLiteral("schema%1.kdbx").arg(schema));
        writeFixture(path, password,
                     {{{QStringLiteral("Title"), QStringLiteral("Login")}, {QStringLiteral("Type"), QStringLiteral("Password")},
                       {QStringLiteral("Project"), QStringLiteral("Website")},
                       {QStringLiteral("ProjectTags"), QStringLiteral("[\"Website\"]")}}},
                     QString::number(schema));
        CatalogStore store(path);
        require(store.open(password, false, error) && store.loadedSchema() == schema && store.browserAccess().isEmpty(),
                "an older schema opens and says which it is");
        store.close();
        require(storedMetadata(path, password, schemaKey) == QString::number(schema), "opening alone changes nothing");
        require(store.open(password, false, error), "open the older schema again");
        auto record = store.records().first();
        require(store.saveRecord(record, error), "save the older schema");
        store.close();
        require(storedMetadata(path, password, schemaKey) == QStringLiteral("5"), "an older schema is saved as 5");
        require(store.open(password, false, error) && store.loadedSchema() == 5 && store.records().size() == 1,
                "schema 5 opens");
    }

    const auto path = directory.filePath(QStringLiteral("browser.kdbx"));
    CatalogStore store(path);
    require(!store.saveBrowserAccess({{QStringLiteral("a"), 1}}, error), "a locked catalog takes no browser data");
    require(store.open(password, true, error) && store.loadedSchema() == 5, "a new catalog has schema 5");
    const auto pin = QStringLiteral("402718");
    const QByteArray token("dummy-pairing-token-0123456789ab");
    auto access = withPin({{QStringLiteral("later"), QStringLiteral("kept")}}, pin).value_or(QJsonObject());
    access = withBrowser(access, QStringLiteral("Chrome"), token);
    access = withBrowser(access, QStringLiteral("Edge"), QByteArray("dummy-second-token"));
    access = withNever(access, QStringLiteral("Example.com"), true);
    access = withNever(access, QStringLiteral("example.com"), true);
    require(store.saveBrowserAccess(access, error), "save the browser data");

    const auto intact = [&](const CatalogStore& opened) {
        const auto& kept = opened.browserAccess();
        return kept == access && pinMatches(kept, pin) && knowsToken(kept, token)
               && !knowsToken(kept, QByteArray("another-token")) && !knowsToken(kept, {})
               && isNever(kept, QStringLiteral("EXAMPLE.com")) && !isNever(kept, QStringLiteral("www.example.com"))
               && kept.value(QStringLiteral("later")).toString() == QStringLiteral("kept");
    };
    store.close();
    require(store.browserAccess().isEmpty(), "locking forgets the browser data");
    const auto stored = storedMetadata(path, password, QStringLiteral("Vaultwerk.Browser")).toUtf8();
    require(!stored.isEmpty() && !stored.contains(pin.toUtf8()) && !stored.contains(token)
                && !stored.contains(token.toBase64()) && !stored.contains(token.toHex()),
            "the catalog holds neither the PIN nor a token");

    require(store.open(password, false, error) && intact(store), "the browser data loads back");
    CatalogRecord record;
    record.name = QStringLiteral("Login");
    record.type = QStringLiteral("Password");
    record.isAccount = true;
    require(store.saveRecord(record, error) && intact(store), "saving a record keeps it");
    const auto second = QStringLiteral("dummy-second-browser-password");
    require(store.changePassword(second, error), "change the password");
    store.close();
    require(store.open(second, false, error) && intact(store), "a password change keeps it");
    const QByteArray secret(32, 's');
    require(store.setProtection(second, secret, QByteArray("dummy-blob"), error), "turn the second factor on");
    store.close();
    require(store.open(second, false, error, secret) && intact(store), "re-keying keeps it");
    require(store.setProtection(second, {}, {}, error), "turn the second factor off");

    const auto backup = directory.filePath(QStringLiteral("browser.vwbak"));
    const auto recovery = QStringLiteral("dummy-browser-recovery");
    require(BackupService::save(backup, recovery, store, store.payloadDirectory(), error), "back up the browser data");
    const QDir root(directory.filePath(QStringLiteral("restore")));
    const auto third = QStringLiteral("dummy-third-browser-password");
    auto prepared = BackupService::prepare(root, backup, recovery, second, third, error);
    require(prepared && prepared->activate(root, error), "restore the browser data");
    CatalogStore restored(BackupService::activeCatalog(root, error));
    require(restored.open(third, false, error) && intact(restored), "a restored backup keeps it");

    // Removing one browser or site leaves the rest alone.
    const auto first = QUuid(access.value(QStringLiteral("browsers")).toArray().first().toObject()
                                 .value(QStringLiteral("id")).toString());
    require(!first.isNull(), "a paired browser has an id");
    const auto fewer = withoutBrowser(access, first);
    require(!knowsToken(fewer, token) && knowsToken(fewer, QByteArray("dummy-second-token")) && pinMatches(fewer, pin),
            "one browser is forgotten");
    const auto allowed = withNever(access, QStringLiteral("example.com"), false);
    require(!isNever(allowed, QStringLiteral("example.com")) && knowsToken(allowed, token), "a site is allowed again");

    const auto paired = pairedBrowsers(access);
    require(paired.size() == 2 && paired.first().id == first && paired.first().name == QStringLiteral("Chrome")
                && paired.first().added == QDate::currentDate() && paired.last().name == QStringLiteral("Edge"),
            "the paired browsers are listed");
    require(neverSites(withNever(access, QStringLiteral("a.example.com"), true))
                == QStringList({QStringLiteral("a.example.com"), QStringLiteral("example.com")}),
            "the excluded sites are listed by name");
    const auto off = withoutConnection(access);
    require(!hasPin(off) && !pinMatches(off, pin) && !knowsToken(off, token) && pairedBrowsers(off).isEmpty()
                && isNever(off, QStringLiteral("example.com"))
                && off.value(QStringLiteral("later")).toString() == QStringLiteral("kept"),
            "turning off forgets the PIN and the browsers, not the sites");

    const auto damaged = directory.filePath(QStringLiteral("damaged.kdbx"));
    writeFixture(damaged, password, {}, QStringLiteral("5"), {{QStringLiteral("Vaultwerk.Browser"), QStringLiteral("[1]")}});
    CatalogStore broken(damaged);
    require(!broken.open(password, false, error), "damaged browser data is refused");
}
} // namespace

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    require(Crypto::init(), "cryptography initialization");
    testPinRules();
    testBrowserAccess();
    QTemporaryDir directory;
    require(directory.isValid(), "fixture directory");
    const auto path = directory.filePath(QStringLiteral("catalog.kdbx"));
    const auto password = QStringLiteral("dummy-test-catalog-password");
    QString error;
    ProjectVault::CatalogStore store(path);
    require(store.open(password, true, error), "create encrypted catalog");
    ProjectVault::CatalogRecord row;
    row.name = QStringLiteral("Synthetic Claude credential");
    row.projects = {QStringLiteral("Test project")};
    row.service = QStringLiteral("Anthropic");
    row.environment = QStringLiteral("Development");
    row.type = QStringLiteral("API key");
    row.variable = QStringLiteral("SYNTHETIC_ANTHROPIC_API_KEY");
    row.account = QStringLiteral("Catalog test account");
    row.consoleUrl = QStringLiteral("https://example.test/console");
    require(store.saveRecord(row, error) && !row.id.isNull(), "save record and assign ID");

    ProjectVault::CatalogStore other(path);
    require(!other.open(password, false, error), "second writer rejected");
    const auto matches = ProjectVault::itemsFor(store.records(), {}, QStringLiteral("synthetic_anthropic_api_key"));
    require(matches == QVector<int>{0}, "variable-name search");
    require(ProjectVault::itemsFor(store.records(), {}, QStringLiteral("anthropic")).size() == 1, "service search");
    require(ProjectVault::itemsFor(store.records(), {}, password).isEmpty(), "password excluded from search");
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
        standard.projects = {QStringLiteral("Website")};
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
        require(ProjectVault::itemsFor(catalog.records(), {}, QStringLiteral("synthetic-login@")).size() == 2,
                "username search");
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

    // Catalog schema 2.
    {
        QTemporaryDir schemaRoot;
        require(schemaRoot.isValid(), "schema fixture directory");
        const auto schemaPath = schemaRoot.filePath(QStringLiteral("catalog.kdbx"));
        const auto schemaPassword = QStringLiteral("dummy-schema-password");
        writeFixture(schemaPath,
                     schemaPassword,
                     {{{QStringLiteral("Title"), QStringLiteral("Legacy key")},
                       {QStringLiteral("Project"), QStringLiteral("Website")},
                       {QStringLiteral("Service"), QStringLiteral("Example")},
                       {QStringLiteral("Environment"), QStringLiteral("Production")},
                       {QStringLiteral("Type"), QStringLiteral("API key")},
                       {QStringLiteral("Variable"), QStringLiteral("LEGACY_KEY")},
                       {QStringLiteral("Rotated"), QStringLiteral("2026-11-01")},
                       {QStringLiteral("RotationDue"), QStringLiteral("2027-01-30")}},
                      {{QStringLiteral("Title"), QStringLiteral("Legacy login")},
                       {QStringLiteral("Project"), QStringLiteral("Website")},
                       {QStringLiteral("Service"), QStringLiteral("Example")},
                       {QStringLiteral("Environment"), QStringLiteral("Production")},
                       {QStringLiteral("Type"), QStringLiteral("Password")},
                       {QStringLiteral("Username"), QStringLiteral("someone@example.test")}},
                      {{QStringLiteral("Title"), QStringLiteral("Due only")},
                       {QStringLiteral("Project"), QStringLiteral("Website")},
                       {QStringLiteral("Service"), QStringLiteral("Example")},
                       {QStringLiteral("Environment"), QStringLiteral("Production")},
                       {QStringLiteral("Type"), QStringLiteral("API key")},
                       {QStringLiteral("Variable"), QStringLiteral("DUE_ONLY")},
                       {QStringLiteral("RotationDue"), QStringLiteral("2027-02-15")}}});
        ProjectVault::CatalogStore migrated(schemaPath);
        require(migrated.open(schemaPassword, false, error), "schema 1 catalog opens");
        require(migrated.records().size() == 3, "schema 1 records load");
        const auto& legacyKey = migrated.records()[0];
        require(legacyKey.projects == QStringList{QStringLiteral("Website")} && !legacyKey.isAccount,
                "schema1CatalogMigrates: project becomes a tag");
        require(legacyKey.rotationDays == 90 && legacyKey.due.isEmpty(), "schema1CatalogMigrates: rotation days derived");
        require(migrated.records()[1].isAccount, "schema1CatalogMigrates: password login becomes an account");
        const auto& dueOnly = migrated.records()[2];
        require(dueOnly.rotationDays == 0 && dueOnly.due == QStringLiteral("2027-02-15"), "dueWithoutRotatedIsKept");

        // Migration persists on the next save, and schema 2 is what gets written.
        auto legacyCopy = migrated.records()[0];
        legacyCopy.name = QStringLiteral("Legacy key renamed");
        require(migrated.saveRecord(legacyCopy, error), "save migrated record");
        require(legacyCopy.updated == QDate::currentDate().toString(Qt::ISODate), "updated is stamped on save");
        migrated.close();
        require(migrated.open(schemaPassword, false, error), "reopen schema 2 catalog");
        require(migrated.records()[0].projects == QStringList{QStringLiteral("Website")}
                    && migrated.records()[0].rotationDays == 90 && migrated.records()[1].isAccount,
                "migration persisted");
        migrated.close();
        {
            QFile raw(schemaPath);
            Database db;
            KeePass2Reader reader;
            auto key = QSharedPointer<CompositeKey>::create();
            key->addKey(QSharedPointer<PasswordKey>::create(schemaPassword));
            require(raw.open(QIODevice::ReadOnly) && reader.readDatabase(&raw, key, &db), "read raw schema 2 catalog");
            require(db.metadata()->customData()->value(QStringLiteral("Vaultwerk.Catalog.Schema")) == QStringLiteral("5"),
                    "schema5IsWritten");
        }


        // Schema-1 fixture with a blank project, an imported-file record and a shared-payload record.
        {
            const auto fileId = QUuid::createUuid().toString(QUuid::WithoutBraces);
            const auto digest = QString::fromLatin1(QCryptographicHash::hash("x", QCryptographicHash::Sha256).toHex());
            const auto generation = QUuid::createUuid().toString(QUuid::WithoutBraces);
            const auto sharedDigest = QString::fromLatin1(QCryptographicHash::hash("y", QCryptographicHash::Sha256).toHex());
            const auto mixedPath = schemaRoot.filePath(QStringLiteral("mixed.kdbx"));
            const QMap<QString, QString> base{{QStringLiteral("Service"), QStringLiteral("Example")},
                                              {QStringLiteral("Environment"), QStringLiteral("Production")},
                                              {QStringLiteral("Type"), QStringLiteral("SSH private key")},
                                              {QStringLiteral("Project"), QStringLiteral("Website")}};
            auto fileRecord = base;
            fileRecord.insert(QStringLiteral("Title"), QStringLiteral("Imported file"));
            fileRecord.insert(QStringLiteral("Vaultwerk.Payload"), QStringLiteral("file"));
            fileRecord.insert(QStringLiteral("Vaultwerk.PayloadId"), fileId);
            fileRecord.insert(QStringLiteral("Vaultwerk.PayloadSha256"), digest);
            auto sharedRecord = base;
            sharedRecord.insert(QStringLiteral("Title"), QStringLiteral("Shared value"));
            sharedRecord.insert(QStringLiteral("Vaultwerk.Payload"), QStringLiteral("1"));
            sharedRecord.insert(QStringLiteral("Vaultwerk.PayloadStore"), QStringLiteral("shared"));
            auto blankProject = base;
            blankProject.insert(QStringLiteral("Title"), QStringLiteral("Blank project"));
            blankProject.insert(QStringLiteral("Project"), QStringLiteral("   "));
            auto hugeInterval = base;
            hugeInterval.insert(QStringLiteral("Title"), QStringLiteral("Huge interval"));
            hugeInterval.insert(QStringLiteral("Rotated"), QStringLiteral("2000-01-01"));
            hugeInterval.insert(QStringLiteral("RotationDue"), QStringLiteral("2026-01-01"));
            writeFixture(mixedPath,
                         schemaPassword,
                         {fileRecord, sharedRecord, blankProject, hugeInterval},
                         QStringLiteral("1"),
                         {{QStringLiteral("Vaultwerk.SharedVault"), generation},
                          {QStringLiteral("Vaultwerk.SharedVaultSha256"), sharedDigest}});
            ProjectVault::CatalogStore mixed(mixedPath);
            require(mixed.open(schemaPassword, false, error) && mixed.records().size() == 4, "mixed schema 1 loads");
            const auto& file = mixed.records()[0];
            require(file.hasPayload && file.payloadFile && !file.payloadShared && file.payloadId == QUuid(fileId)
                        && file.payloadDigest.toHex() == digest.toLatin1(),
                    "schema 1 imported-file record loads intact");
            require(mixed.records()[1].hasPayload && mixed.records()[1].payloadShared, "schema 1 shared record loads intact");
            require(mixed.records()[2].projects == QStringList{QStringLiteral("Unsorted")}, "blank schema 1 project becomes Unsorted");
            require(mixed.records()[3].rotationDays == 0 && mixed.records()[3].due == QStringLiteral("2026-01-01"),
                    "out-of-range derived rotation keeps the legacy due date");
            // Save every record so the migration is persisted, then confirm payload references survived.
            for (auto record : QVector<ProjectVault::CatalogRecord>(mixed.records())) {
                require(mixed.saveRecord(record, error), "re-save migrated record");
            }
            mixed.close();
            require(mixed.open(schemaPassword, false, error), "reopen re-saved catalog");
            require(mixed.records()[0].payloadFile && mixed.records()[0].payloadId == QUuid(fileId)
                        && mixed.records()[0].payloadDigest.toHex() == digest.toLatin1()
                        && mixed.records()[1].payloadShared && mixed.sharedVault().generation == QUuid(generation),
                    "payload references survive migration re-save");
            mixed.close();
        }

        // (e) A schema-1 catalog can be backed up and restored.
        {
            const auto legacyPath = schemaRoot.filePath(QStringLiteral("legacy.kdbx"));
            writeFixture(legacyPath,
                         schemaPassword,
                         {{{QStringLiteral("Title"), QStringLiteral("Old key")},
                           {QStringLiteral("Project"), QStringLiteral("Website")},
                           {QStringLiteral("Type"), QStringLiteral("API key")},
                           {QStringLiteral("Service"), QStringLiteral("Example")},
                           {QStringLiteral("Environment"), QStringLiteral("Production")}}});
            ProjectVault::CatalogStore legacy(legacyPath);
            require(legacy.open(schemaPassword, false, error), "open schema 1 for backup");
            const auto legacyBackup = schemaRoot.filePath(QStringLiteral("legacy.vwbak"));
            require(ProjectVault::BackupService::save(legacyBackup, QStringLiteral("dummy-legacy-recovery"), legacy,
                                                      legacy.payloadDirectory(), error),
                    "back up schema 1 catalog");
            const QDir legacyRoot(schemaRoot.filePath(QStringLiteral("legacy-restore")));
            auto restoredLegacy = ProjectVault::BackupService::prepare(
                legacyRoot, legacyBackup, QStringLiteral("dummy-legacy-recovery"), schemaPassword, {}, error);
            require(restoredLegacy && restoredLegacy->activate(legacyRoot, error), "restore schema 1 backup");
            ProjectVault::CatalogStore restoredStore(ProjectVault::BackupService::activeCatalog(legacyRoot, error));
            require(restoredStore.open(schemaPassword, false, error)
                        && restoredStore.records().first().projects == QStringList{QStringLiteral("Website")},
                    "restored schema 1 catalog migrates");
            legacy.close();
        }

        // Schema 2 with out-of-range stored intervals: silently clamped on load.
        {
            const auto clampPath = schemaRoot.filePath(QStringLiteral("clamp.kdbx"));
            const auto entryFor = [](const QString& title, const QString& days) {
                return QMap<QString, QString>{{QStringLiteral("Title"), title},
                                              {QStringLiteral("Type"), QStringLiteral("API key")},
                                              {QStringLiteral("ProjectTags"), QStringLiteral("[\"Website\"]")},
                                              {QStringLiteral("RotationDays"), days}};
            };
            writeFixture(clampPath,
                         schemaPassword,
                         {entryFor(QStringLiteral("Huge"), QStringLiteral("999999")),
                          entryFor(QStringLiteral("Junk"), QStringLiteral("abc")),
                          entryFor(QStringLiteral("Negative"), QStringLiteral("-5"))},
                         QStringLiteral("2"));
            ProjectVault::CatalogStore clamp(clampPath);
            require(clamp.open(schemaPassword, false, error) && clamp.records().size() == 3, "open schema 2 fixture");
            require(clamp.records()[0].rotationDays == 3650 && clamp.records()[1].rotationDays == 0
                        && clamp.records()[2].rotationDays == 0,
                    "stored rotation days are clamped on load");
            clamp.close();
        }

        // Schema 2 (1.0.0) opens and is upgraded to 5 on the next save, so 1.0.0 refuses it rather than
        // dropping the original file name. Newer schemas are refused.
        {
            const auto upgradePath = schemaRoot.filePath(QStringLiteral("upgrade.kdbx"));
            const QMap<QString, QString> stored{{QStringLiteral("Title"), QStringLiteral("Env")},
                                                {QStringLiteral("Type"), QStringLiteral("Env file")},
                                                {QStringLiteral("ProjectTags"), QStringLiteral("[\"Website\"]")}};
            writeFixture(upgradePath, schemaPassword, {stored}, QStringLiteral("2"));
            ProjectVault::CatalogStore upgrade(upgradePath);
            require(upgrade.open(schemaPassword, false, error) && upgrade.records().size() == 1
                        && upgrade.records().first().originalName.isEmpty(),
                    "schema 2 catalog opens");
            auto named = upgrade.records().first();
            named.originalName = QStringLiteral(".env.production");
            require(upgrade.saveRecord(named, error), "save upgraded record");
            upgrade.close();
            require(upgrade.open(schemaPassword, false, error)
                        && upgrade.records().first().originalName == QStringLiteral(".env.production"),
                    "the upgraded catalog keeps the original file name");
            upgrade.close();
            QFile raw(upgradePath);
            Database db;
            KeePass2Reader reader;
            auto key = QSharedPointer<CompositeKey>::create();
            key->addKey(QSharedPointer<PasswordKey>::create(schemaPassword));
            require(raw.open(QIODevice::ReadOnly) && reader.readDatabase(&raw, key, &db)
                        && db.metadata()->customData()->value(QStringLiteral("Vaultwerk.Catalog.Schema"))
                               == QStringLiteral("5"),
                    "schema 2 to 5 upgrade is written");
            const auto futurePath = schemaRoot.filePath(QStringLiteral("future.kdbx"));
            writeFixture(futurePath, schemaPassword, {stored}, QStringLiteral("6"));
            ProjectVault::CatalogStore future(futurePath);
            require(!future.open(schemaPassword, false, error), "a newer schema is refused");
        }

        // Schema 3 (1.1.0) opens unchanged and becomes 5 on the next save, which keeps the payment summary.
        {
            const auto paymentPath = schemaRoot.filePath(QStringLiteral("payments.kdbx"));
            const QMap<QString, QString> stored{{QStringLiteral("Title"), QStringLiteral("Env")},
                                                {QStringLiteral("Type"), QStringLiteral("Env file")},
                                                {QStringLiteral("OriginalName"), QStringLiteral(".env.local")},
                                                {QStringLiteral("LastFour"), QStringLiteral("9999")},
                                                {QStringLiteral("ProjectTags"), QStringLiteral("[\"Website\"]")}};
            writeFixture(paymentPath, schemaPassword, {stored}, QStringLiteral("3"));
            ProjectVault::CatalogStore payments(paymentPath);
            require(payments.open(schemaPassword, false, error) && payments.records().size() == 1
                        && payments.records().first().originalName == QStringLiteral(".env.local")
                        && payments.records().first().lastFour.isEmpty(),
                    "schema 3 catalog opens, and only payment items have a payment summary");
            // A backup made by 1.1.0 holds a schema 3 catalog: nothing was saved here yet.
            const auto oldBackup = schemaRoot.filePath(QStringLiteral("schema3.vwbak"));
            const auto recovery = QStringLiteral("dummy-schema3-recovery");
            require(ProjectVault::BackupService::save(oldBackup, recovery, payments, payments.payloadDirectory(), error),
                    "back up a schema 3 catalog");
            const QDir oldRoot(schemaRoot.filePath(QStringLiteral("schema3-restore")));
            auto oldRestore =
                ProjectVault::BackupService::prepare(oldRoot, oldBackup, recovery, schemaPassword, {}, error);
            require(oldRestore && oldRestore->activate(oldRoot, error), "restore a schema 3 backup");
            {
                ProjectVault::CatalogStore restored(ProjectVault::BackupService::activeCatalog(oldRoot, error));
                require(restored.open(schemaPassword, false, error) && restored.records().size() == 1
                            && restored.records().first().originalName == QStringLiteral(".env.local")
                            && restored.records().first().projects == QStringList{QStringLiteral("Website")},
                        "the restored schema 3 catalog opens");
                ProjectVault::CatalogRecord added;
                added.name = QStringLiteral("Test card");
                added.type = QStringLiteral("Payment card");
                added.lastFour = QStringLiteral("1111");
                require(restored.saveRecord(added, error), "it takes a payment item");
                restored.close();
                require(restored.open(schemaPassword, false, error) && restored.records().size() == 2,
                        "and opens again after the upgrade");
            }
            ProjectVault::CatalogRecord card;
            card.name = QStringLiteral("Test card");
            card.type = QStringLiteral("Payment card");
            card.service = QStringLiteral("Example Bank");
            card.lastFour = QStringLiteral("1111");
            card.expires = QStringLiteral("2027-09");
            require(payments.saveRecord(card, error), "a payment item needs no tag");
            ProjectVault::CatalogRecord wallet;
            wallet.name = QStringLiteral("Test wallet");
            wallet.type = QStringLiteral("Crypto wallet");
            wallet.network = QStringLiteral("Bitcoin");
            // More than the end of a number, or anything but a month, never reaches the catalog.
            wallet.lastFour = QStringLiteral("4111111111111111");
            wallet.expires = QStringLiteral("2027-09-01");
            require(payments.saveRecord(wallet, error), "save a crypto wallet");
            payments.close();
            require(payments.open(schemaPassword, false, error) && payments.records().size() == 3, "reopen schema 5 catalog");
            for (const auto& record : payments.records()) {
                if (record.id == card.id) {
                    require(record.lastFour == QStringLiteral("1111") && record.expires == QStringLiteral("2027-09")
                                && record.service == QStringLiteral("Example Bank"),
                            "the payment summary is kept");
                }
                if (record.id == wallet.id) {
                    require(record.network == QStringLiteral("Bitcoin") && record.lastFour.isEmpty()
                                && record.expires.isEmpty(),
                            "a malformed summary is dropped");
                }
            }
            payments.close();
            QFile raw(paymentPath);
            Database db;
            KeePass2Reader reader;
            auto key = QSharedPointer<CompositeKey>::create();
            key->addKey(QSharedPointer<PasswordKey>::create(schemaPassword));
            require(raw.open(QIODevice::ReadOnly) && reader.readDatabase(&raw, key, &db)
                        && db.metadata()->customData()->value(QStringLiteral("Vaultwerk.Catalog.Schema"))
                               == QStringLiteral("5"),
                    "schema 3 to 5 upgrade is written");
        }

        // The suggested export name: the imported file's own name, else the record name plus an extension by type.
        {
            const auto name = [](const QString& record, const QString& type, const QString& original = {}) {
                ProjectVault::CatalogRecord exported;
                exported.name = record;
                exported.type = type;
                exported.originalName = original;
                return ProjectVault::exportFileName(exported);
            };
            require(name(QStringLiteral("Website env"), QStringLiteral("Env file"), QStringLiteral(".env"))
                        == QStringLiteral(".env"),
                    "original name preserved");
            require(name(QStringLiteral("Key"), QStringLiteral("API key"), QStringLiteral("notes.txt"))
                        == QStringLiteral("notes.txt"),
                    "original name beats the type");
            require(name(QStringLiteral("Website"), QStringLiteral("Env file")) == QStringLiteral("Website.env"), "env");
            require(name(QStringLiteral("App config"), QStringLiteral("Config (JSON)"))
                        == QStringLiteral("App config.json"),
                    "json");
            require(name(QStringLiteral("Deploy"), QStringLiteral("SSH private key")) == QStringLiteral("Deploy.pem")
                        && name(QStringLiteral("TLS"), QStringLiteral("Certificate")) == QStringLiteral("TLS.pem"),
                    "pem");
            require(name(QStringLiteral("GitHub codes"), QStringLiteral("Recovery codes"))
                        == QStringLiteral("GitHub codes.txt"),
                    "txt");
            require(name(QStringLiteral("Blob"), QStringLiteral("API key")) == QStringLiteral("Blob.bin"), "bin");
            require(name(QStringLiteral("prod.env"), QStringLiteral("Env file")) == QStringLiteral("prod.env"),
                    "extension not doubled");
            // A name never becomes a path or an invalid Windows file name.
            require(name(QStringLiteral("a/b\\c:d*e?"), QStringLiteral("API key")) == QStringLiteral("a_b_c_d_e_.bin"),
                    "unsafe characters replaced");
            require(name(QStringLiteral("x"), QStringLiteral("API key"), QStringLiteral("..\\..\\evil.exe"))
                        == QStringLiteral("evil.exe"),
                    "stored path reduced to its file name");
            require(name(QStringLiteral("CON"), QStringLiteral("API key")) == QStringLiteral("_CON.bin"), "device name");
            require(name(QStringLiteral(". . ."), QStringLiteral("API key")) == QStringLiteral("credential.bin"),
                    "nothing usable left");
        }

        ProjectVault::CatalogStore fresh(schemaRoot.filePath(QStringLiteral("fresh.kdbx")));
        require(fresh.open(schemaPassword, true, error), "create schema 2 catalog");
        ProjectVault::CatalogRecord untagged;
        untagged.name = QStringLiteral("Needs a tag");
        untagged.type = QStringLiteral("API key");
        require(!fresh.saveRecord(untagged, error), "developerSecretNeedsATag");
        untagged.projects = {QStringLiteral("  "), QString()};
        require(!fresh.saveRecord(untagged, error), "blank tags do not count");

        ProjectVault::CatalogRecord account;
        account.name = QStringLiteral("Hosting login");
        account.type = QStringLiteral("Password");
        account.isAccount = true;
        require(fresh.saveRecord(account, error), "accountNeedsNoProjectServiceEnvironment");

        ProjectVault::CatalogRecord tagged;
        tagged.name = QStringLiteral("Tagged key");
        tagged.type = QStringLiteral("API key");
        tagged.projects = {QStringLiteral(" Website "), QStringLiteral("website"), QStringLiteral("Mobile"), QString()};
        tagged.apps = {QStringLiteral("Stripe"), QStringLiteral("STRIPE")};
        tagged.rotationDays = 99999;
        tagged.history = {QStringLiteral("2026-12-01"), QStringLiteral("2026-11-01")};
        tagged.linkedId = account.id;
        require(fresh.saveRecord(tagged, error), "save tagged record");
        require(tagged.projects == QStringList({QStringLiteral("Website"), QStringLiteral("Mobile")})
                    && tagged.apps == QStringList{QStringLiteral("Stripe")} && tagged.rotationDays == 3650,
                "tags trimmed, de-duplicated, rotation capped");
        QStringList longHistory;
        for (int i = 0; i < 30; ++i) {
            longHistory.append(QDate(2026, 1, 1).addDays(30 - i).toString(Qt::ISODate));
        }
        tagged.history = longHistory;
        require(fresh.saveRecord(tagged, error) && tagged.history.size() == 20 && tagged.history.first() == longHistory.first(),
                "history capped at 20, newest first");
        fresh.close();
        require(fresh.open(schemaPassword, false, error), "reopen fresh catalog");
        const auto& stored = fresh.records()[1];
        require(stored.projects == tagged.projects && stored.apps == tagged.apps && stored.history == tagged.history
                    && stored.rotationDays == 3650 && stored.linkedId == account.id && stored.updated == tagged.updated
                    && !stored.isAccount && fresh.records()[0].isAccount,
                "tagsAndHistoryRoundTrip");
        require(ProjectVault::itemsFor(fresh.records(), {ProjectVault::Page::List, ProjectVault::Category::Project, QStringLiteral("mobile")}, QString()).size() == 1,
                "tag filter matches any project tag");

        // App-only secret round-trips; the same name as project and app tag stays separate; removing the last tag is refused.
        {
            ProjectVault::CatalogRecord appOnly;
            appOnly.name = QStringLiteral("App only");
            appOnly.type = QStringLiteral("API key");
            appOnly.apps = {QStringLiteral("Stripe")};
            require(fresh.saveRecord(appOnly, error), "app-only secret saves");
            ProjectVault::CatalogRecord projectNamed;
            projectNamed.name = QStringLiteral("Project named Stripe");
            projectNamed.type = QStringLiteral("API key");
            projectNamed.projects = {QStringLiteral("Stripe")};
            require(fresh.saveRecord(projectNamed, error), "project tag named like an app");
            fresh.close();
            require(fresh.open(schemaPassword, false, error), "reopen with app-only secret");
            QVector<ProjectVault::CatalogRecord> reread = fresh.records();
            const auto appIt = std::find_if(reread.cbegin(), reread.cend(), [&appOnly](const ProjectVault::CatalogRecord& r) {
                return r.id == appOnly.id;
            });
            require(appIt != reread.cend() && appIt->apps == appOnly.apps && appIt->projects.isEmpty(), "app-only round trip");
            const auto byTag = ProjectVault::itemsFor(fresh.records(), {ProjectVault::Page::List, ProjectVault::Category::Project, QStringLiteral("Stripe")}, QString());
            require(byTag.size() == 1 && fresh.records()[byTag.first()].id == projectNamed.id,
                    "project tag filter ignores an app tag of the same name");
            auto stripped = fresh.records()[byTag.first()];
            stripped.projects.clear();
            require(!fresh.saveRecord(stripped, error), "removing the last tag is refused");
            require(fresh.records()[byTag.first()].projects == QStringList{QStringLiteral("Stripe")},
                    "refused edit leaves the stored record unchanged");
            fresh.close();
            require(fresh.open(schemaPassword, false, error) && fresh.records().size() == 4, "refused edit not persisted");

            // An account's 2FA seed is linked to the account instead of tagged, and loads back.
            ProjectVault::CatalogRecord linkedSeed;
            linkedSeed.name = QStringLiteral("Hosting login 2FA seed");
            linkedSeed.type = QStringLiteral("OTP seed");
            linkedSeed.linkedId = fresh.records()[0].id;
            require(fresh.saveRecord(linkedSeed, error), "linkedSeedNeedsNoTag");
            // Unlinking leaves the seed without a tag, which is fine too.
            linkedSeed.linkedId = QUuid();
            require(fresh.saveRecord(linkedSeed, error), "unlinkedSeedNeedsNoTag");
            // Several records change in one commit: all or none.
            auto renamed = fresh.records()[0];
            renamed.notes = QStringLiteral("changed together");
            linkedSeed.linkedId = renamed.id;
            ProjectVault::CatalogRecord gone;
            gone.id = QUuid::createUuid();
            gone.name = QStringLiteral("Not in this catalog");
            gone.type = QStringLiteral("OTP seed");
            QVector<ProjectVault::CatalogRecord> batch{renamed, linkedSeed, gone};
            require(!fresh.saveRecords(batch, error) && fresh.records()[0].notes != renamed.notes
                        && fresh.records().last().linkedId.isNull(),
                    "a refused batch changes nothing");
            batch.removeLast();
            require(fresh.saveRecords(batch, error) && fresh.records()[0].notes == renamed.notes
                        && fresh.records().last().linkedId == renamed.id,
                    "a batch saves every record");
            // Only seeds and recovery codes are exempt: any other developer secret with a linkedId still needs a tag.
            ProjectVault::CatalogRecord linkedKey;
            linkedKey.name = QStringLiteral("Linked but untagged key");
            linkedKey.type = QStringLiteral("API key");
            linkedKey.linkedId = fresh.records()[0].id;
            require(!fresh.saveRecord(linkedKey, error), "linkedIdExemptsOnlyOtpSeeds");
            fresh.close();
            require(fresh.open(schemaPassword, false, error) && fresh.records().size() == 5, "linked seed loads back");

            // Recovery codes may be personal: no project or app tag, linked or not.
            const auto find = [&fresh](const QUuid& id) {
                for (const auto& record : fresh.records()) {
                    if (record.id == id) {
                        return record;
                    }
                }
                return ProjectVault::CatalogRecord();
            };
            const auto account = fresh.records()[0].id;
            ProjectVault::CatalogRecord codes;
            codes.name = QStringLiteral("Hosting recovery codes");
            codes.type = QStringLiteral("Recovery codes");
            codes.username = QStringLiteral("someone@example.test");
            require(fresh.saveRecord(codes, error), "personal recovery codes need no tag");
            // Link, unlink, link again; each survives a reload.
            codes.linkedId = account;
            require(fresh.saveRecord(codes, error), "link codes to a login");
            fresh.close();
            require(fresh.open(schemaPassword, false, error) && find(codes.id).linkedId == account
                        && find(codes.id).username == codes.username,
                    "link loads back");
            codes.linkedId = QUuid();
            require(fresh.saveRecord(codes, error) && find(codes.id).linkedId.isNull(), "unlink codes");
            codes.linkedId = account;
            require(fresh.saveRecord(codes, error), "relink codes");
            // Deleting the login keeps its codes and unlinks them in the same commit; its seed goes with it.
            QVector<QUuid> removed{account};
            for (const auto& record : fresh.records()) {
                if (record.linkedId == account && record.type == QStringLiteral("OTP seed")) {
                    removed.append(record.id);
                }
            }
            require(fresh.removeRecords(removed, error), "delete a login with linked codes");
            fresh.close();
            require(fresh.open(schemaPassword, false, error) && find(codes.id).id == codes.id
                        && find(codes.id).linkedId.isNull() && find(account).id.isNull(),
                    "codes are kept and unlinked");
        }
    }
    return 0;
}
