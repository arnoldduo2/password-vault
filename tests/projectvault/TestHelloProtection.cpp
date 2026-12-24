/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "FakeHello.h"
#include "crypto/Crypto.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"
#include "projectvault/BackupService.h"
#include "projectvault/CatalogStore.h"
#include "projectvault/ImportService.h"
#include "projectvault/PayloadStore.h"
#include "projectvault/SignInPolicy.h"

#include <QCoreApplication>
#include <QFile>
#include <QTimer>
#include <QTemporaryDir>

#include <cstdlib>

using namespace ProjectVault;

namespace
{
void require(bool condition, const char* context)
{
    if (!condition) {
        qCritical("Hello protection regression: %s", context);
        std::exit(1);
    }
}

const auto Password = QStringLiteral("dummy-hello-password");
const auto Value = QStringLiteral("dummy shared value");

QByteArray readAll(const QString& path)
{
    QFile file(path);
    require(file.open(QIODevice::ReadOnly), "read file");
    return file.readAll();
}

void writeAll(const QString& path, const QByteArray& bytes)
{
    QFile file(path);
    require(file.open(QIODevice::WriteOnly) && file.write(bytes) == bytes.size(), "write file");
}

QSharedPointer<CompositeKey> passwordOnly(const QString& password)
{
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(password));
    return key;
}

CatalogRecord sharedRecord(CatalogStore& store)
{
    CatalogRecord record;
    record.name = QStringLiteral("Synthetic key");
    record.type = QStringLiteral("API key");
    record.projects = {QStringLiteral("Website")};
    QString error;
    require(store.saveRecord(record, error), "save record");
    const auto staged = stageSharedPassword(store.payloadDirectory(), store.sharedVault(), payloadForRecord(record).entryId,
                                            store.keyFor(Password), Value, false);
    require(staged.has_value(), "stage value");
    record.hasPayload = true;
    record.payloadShared = true;
    require(store.saveRecord(record, error, &*staged), "commit value");
    return record;
}

QString sharedValue(CatalogStore& store, const CatalogRecord& record, const QSharedPointer<CompositeKey>& key)
{
    return readSharedPassword(store.payloadDirectory(), store.sharedVault(), payloadForRecord(record).entryId, key)
        .value_or(QString());
}

void testWrapAndRecoveryKey()
{
    FakeHello hello;
    QString error;
    const auto secret = newVaultSecret();
    require(secret.size() == 32 && secret != newVaultSecret(), "random 32 byte secret");
    const auto blob = wrapSecret(hello, secret, error);
    require(!blob.isEmpty() && !blob.contains(secret), "secret is stored only encrypted");
    require(unwrapSecret(hello, blob, error) == secret, "unwrap");
    auto damaged = blob;
    damaged[damaged.size() - 1] = static_cast<char>(damaged.back() ^ 1);
    require(unwrapSecret(hello, damaged, error).isEmpty() && !error.isEmpty(), "damaged blob refused");
    require(unwrapSecret(hello, blob.left(10), error).isEmpty(), "short blob refused");
    FakeHello other;
    other.seed = QByteArrayLiteral("another PC");
    other.hasKey = true;
    require(unwrapSecret(other, blob, error).isEmpty(), "another credential cannot unwrap");
    FakeHello reset;
    require(unwrapSecret(reset, blob, error).isEmpty() && !reset.hasKey, "unwrapping never creates a credential");
    hello.cancel = true;
    require(unwrapSecret(hello, blob, error).isEmpty() && !error.isEmpty(), "cancel");
    require(wrapSecret(hello, secret, error).isEmpty(), "cancel while wrapping");

    const auto text = formatRecoveryKey(secret);
    require(text.count(QLatin1Char(' ')) == 7 && parseRecoveryKey(text) == secret, "recovery key round trip");
    require(parseRecoveryKey(QStringLiteral(" ") + text.toLower().remove(QLatin1Char(' ')) + QStringLiteral("\n")) == secret,
            "recovery key is forgiving about spaces and case");
    require(parseRecoveryKey(text.left(text.size() - 1)).isEmpty() && parseRecoveryKey(QStringLiteral("zz")).isEmpty(),
            "bad recovery key refused");
}

void testEnableUnlockDisable()
{
    QTemporaryDir directory;
    require(directory.isValid(), "directory");
    const auto path = directory.filePath(QStringLiteral("catalog.kdbx"));
    FakeHello hello;
    QString error;
    CatalogStore store(path);
    require(store.open(Password, true, error), "create");
    auto record = sharedRecord(store);
    require(store.protectionBlob().isEmpty() && !store.isProtected(), "off by default");
    const auto before = store.sharedVault().generation;

    const auto secret = newVaultSecret();
    const auto blob = wrapSecret(hello, secret, error);
    require(!store.setProtection(QStringLiteral("wrong"), secret, blob, error) && !store.isProtected(), "needs the password");
    require(store.setProtection(Password, secret, blob, error), "enable");
    require(store.isProtected() && store.protectionBlob() == blob && store.matchesSecret(secret), "enabled");
    require(!store.matchesSecret(newVaultSecret()), "another secret does not match");
    require(store.sharedVault().generation != before && !QFile::exists(sharedVaultPath(store.payloadDirectory(), before)),
            "shared vault re-keyed, old generation removed");
    require(sharedValue(store, record, store.keyFor(Password)) == Value, "value readable with both factors");
    require(sharedValue(store, record, passwordOnly(Password)).isEmpty(), "password alone cannot open the shared vault");
    require(store.usesKey(*store.keyFor(Password)) && !store.usesKey(*passwordOnly(Password)), "catalog key");

    // Later saves keep the factor.
    require(store.saveRecord(record, error), "save while protected");
    store.close();
    require(store.protectionBlob() == blob, "blob readable while locked");
    require(!store.open(Password, false, error), "password alone does not open");
    require(!store.open(Password, false, error, newVaultSecret()), "wrong secret does not open");
    require(!store.open(QStringLiteral("wrong"), false, error, secret), "secret alone does not open");
    require(store.open(Password, false, error, unwrapSecret(hello, blob, error)), "unlock with Hello");
    store.close();
    require(store.open(Password, false, error, parseRecoveryKey(formatRecoveryKey(secret))), "unlock with recovery key");

    // A new master password keeps the factor.
    const auto next = QStringLiteral("dummy-next-password");
    require(store.changePassword(next, error) && store.protectionBlob() == blob, "change password");
    store.close();
    require(!store.open(next, false, error) && store.open(next, false, error, secret), "both factors after change");
    require(sharedValue(store, record, store.keyFor(next)) == Value, "value after change");
    require(store.changePassword(Password, error), "change back");

    // Turning it off and dropping its ticks is one catalog write: a failed one keeps both.
    const auto ticked = withFactor({}, GatedAction::Reveal, Factor::Hello, true);
    require(store.saveSignInPolicy(ticked, error), "tick");
    const auto unticked = withoutFactor(ticked, Factor::Hello);
    const auto bytes = readAll(path);
    writeAll(path, QByteArrayLiteral("changed elsewhere"));
    require(!store.setProtection(Password, {}, {}, error, &unticked), "failed disable");
    require(store.isProtected() && store.signInPolicy() == ticked, "failed disable keeps factor and ticks");
    writeAll(path, bytes);

    require(store.setProtection(Password, {}, {}, error, &unticked), "disable");
    require(!store.isProtected() && store.protectionBlob().isEmpty() && store.signInPolicy() == unticked, "disabled");
    store.close();
    require(store.open(Password, false, error) && store.signInPolicy() == unticked, "ticks saved with the re-key");
    require(sharedValue(store, record, passwordOnly(Password)) == Value,
            "password alone opens again");
}

// The catalog commit is the only switch: whatever stops the re-key before it leaves the old key working.
void testInterruptedRekey()
{
    QTemporaryDir directory;
    require(directory.isValid(), "directory");
    const auto path = directory.filePath(QStringLiteral("catalog.kdbx"));
    FakeHello hello;
    QString error;
    CatalogStore store(path);
    require(store.open(Password, true, error), "create");
    const auto record = sharedRecord(store);
    const auto secret = newVaultSecret();
    const auto blob = wrapSecret(hello, secret, error);
    const auto live = store.sharedVault().generation;

    // The catalog cannot be committed (changed on disk).
    const auto bytes = readAll(path);
    writeAll(path, QByteArrayLiteral("changed elsewhere"));
    require(!store.setProtection(Password, secret, blob, error) && !store.isProtected(), "refused");
    require(store.sharedVault().generation == live, "live generation kept");
    require(store.payloadDirectory().entryList({QStringLiteral("standard-*.kdbx")}).size() == 1, "staged one discarded");
    writeAll(path, bytes);
    require(sharedValue(store, record, passwordOnly(Password)) == Value, "old key still opens");

    // Power loss between the two writes: a re-keyed generation exists that no catalog points at.
    require(rekeySharedVault(store.payloadDirectory(), store.sharedVault(), passwordOnly(Password),
                             passwordOnly(QStringLiteral("dummy-orphan")))
                .has_value(),
            "stage only");
    store.close();
    require(store.open(Password, false, error) && sharedValue(store, record, store.keyFor(Password)) == Value,
            "reopens with the old key");
    require(store.setProtection(Password, secret, blob, error), "retry succeeds");
    require(store.payloadDirectory().entryList({QStringLiteral("standard-*.kdbx")}).size() == 1, "orphan removed");

    // The same on the way off.
    const auto protectedBytes = readAll(path);
    writeAll(path, QByteArrayLiteral("changed elsewhere"));
    require(!store.setProtection(Password, {}, {}, error) && store.isProtected(), "disable refused");
    writeAll(path, protectedBytes);
    store.close();
    require(store.open(Password, false, error, secret) && sharedValue(store, record, store.keyFor(Password)) == Value,
            "still protected and readable");
}

// Reading the shared vault runs a nested event loop, so the app can lock in the middle of a re-key.
void testLockDuringRekey()
{
    QTemporaryDir directory;
    require(directory.isValid(), "directory");
    const auto path = directory.filePath(QStringLiteral("catalog.kdbx"));
    QString error;
    CatalogStore store(path);
    require(store.open(Password, true, error), "create");
    const auto record = sharedRecord(store);
    const auto bytes = readAll(path);
    const auto payloads = store.payloadDirectory();
    const auto generations = [&payloads] { return payloads.entryList({QStringLiteral("standard-*.kdbx")}).size(); };

    bool locked = false;
    QTimer lockNow;
    lockNow.setInterval(0);
    QObject::connect(&lockNow, &QTimer::timeout, [&] {
        // The new generation is on disk and being verified.
        if (generations() == 2) {
            locked = true;
            lockNow.stop();
            store.close();
        }
    });
    lockNow.start();
    require(!store.changePassword(QStringLiteral("dummy-locked-password"), error) && !error.isEmpty(),
            "re-key refused after a lock");
    require(locked, "locked during the re-key");
    require(!store.isOpen(), "a locked store stays locked and holds no key");
    require(generations() == 1 && readAll(path) == bytes, "nothing changed on disk");
    require(store.open(Password, false, error) && sharedValue(store, record, passwordOnly(Password)) == Value,
            "reopens with the old password");
}

void testBackupRestoreAndImport()
{
    QTemporaryDir directory;
    require(directory.isValid(), "directory");
    const QDir root(directory.path());
    FakeHello hello;
    QString error;
    CatalogStore store(root.filePath(QStringLiteral("catalog.kdbx")));
    require(store.open(Password, true, error), "create");
    sharedRecord(store);

    const auto plainBackup = root.filePath(QStringLiteral("before.vwbak"));
    const auto recovery = QStringLiteral("dummy-backup-password");
    require(BackupService::save(plainBackup, recovery, store, store.payloadDirectory(), error), "backup before");
    const auto secret = newVaultSecret();
    require(store.setProtection(Password, secret, wrapSecret(hello, secret, error), error), "enable");

    ImportItem item;
    item.name = QStringLiteral("Imported");
    item.url = QStringLiteral("https://imported.example.test");
    item.username = QStringLiteral("ada");
    item.password = QStringLiteral("dummy imported value");
    require(!commitImport(store, store.payloadDirectory(), passwordOnly(Password), {item}, error),
            "import refuses a password-only key");
    require(commitImport(store, store.payloadDirectory(), store.keyFor(Password), {item}, error), "import");
    require(sharedValue(store, store.records().last(), passwordOnly(Password)).isEmpty(), "imported value needs Hello");

    const auto backup = root.filePath(QStringLiteral("after.vwbak"));
    require(BackupService::save(backup, recovery, store, store.payloadDirectory(), error), "backup while protected");
    store.close();

    const auto prepare = [&](const QString& source, const QString& newPassword,
                             const BackupService::SecondFactor& factor) {
        return BackupService::prepare(root, source, recovery, Password, newPassword, error, factor);
    };
    require(!prepare(backup, {}, {}), "no factor, no restore");
    int asked = 0;
    require(!prepare(backup, {}, [&asked](const QByteArray&, QString&) {
                ++asked;
                return QByteArray();
            }) && asked == 1,
            "cancelled factor");
    const auto fromHello = [&hello](const QByteArray& blob, QString& reason) { return unwrapSecret(hello, blob, reason); };
    auto restored = prepare(backup, QStringLiteral("dummy-restored-password"), fromHello);
    require(restored && restored->isProtected(), "restore with Hello and a new password");
    require(restored->activate(root, error), "activate");
    CatalogStore reopened(BackupService::activeCatalog(root, error));
    require(!reopened.open(QStringLiteral("dummy-restored-password"), false, error)
                && reopened.open(QStringLiteral("dummy-restored-password"), false, error, secret),
            "restored vault keeps the factor");
    require(sharedValue(reopened, reopened.records().first(), reopened.keyFor(QStringLiteral("dummy-restored-password")))
                == Value,
            "restored value");
    reopened.close();

    // Another PC: only the recovery key works.
    QTemporaryDir elsewhere;
    auto moved = BackupService::prepare(QDir(elsewhere.path()), backup, recovery, Password, {}, error,
                                        [&secret](const QByteArray&, QString&) { return secret; });
    require(moved && moved->isProtected(), "restore with the recovery key");

    // A backup from before Hello was turned on still opens with the password alone, and says so.
    auto old = prepare(plainBackup, {}, {});
    require(old && !old->isProtected(), "old backup");
}

// Nothing ticked means today's behaviour; a saved choice is kept in the encrypted catalog.
void testSignInPolicy()
{
    const QJsonObject none;
    for (const auto action : {GatedAction::Unlock, GatedAction::Reveal, GatedAction::Export}) {
        require(!factorRequired(none, action, Factor::Hello, true), "Hello is off by default");
        require(!factorRequired(none, action, Factor::Authenticator, false), "no code without an authenticator");
        require(factorRequired(none, action, Factor::Authenticator, true) == (action != GatedAction::Unlock),
                "an enrolled authenticator guards reveal and export, not unlock");
    }
    require(backupFactors(none).isEmpty(), "backups ask for nothing extra until a choice is saved");

    auto policy = withFactor(none, GatedAction::Reveal, Factor::Authenticator, false);
    policy = withFactor(policy, GatedAction::Export, Factor::Hello, true);
    require(!factorRequired(policy, GatedAction::Reveal, Factor::Authenticator, true), "unticked stays unticked");
    require(factorRequired(policy, GatedAction::Export, Factor::Authenticator, true), "untouched rows keep the default");
    require(backupFactors(policy) == QSet<Factor>{Factor::Hello}, "backups follow the saved Export row");
    require(strictestFactors(policy, true) == QSet<Factor>({Factor::Hello, Factor::Authenticator}),
            "strictest set is the union of the rows");
    require(strictestFactors(none, false).isEmpty(), "nothing ticked");

    QTemporaryDir directory;
    require(directory.isValid(), "directory");
    const auto path = directory.filePath(QStringLiteral("catalog.kdbx"));
    QString error;
    CatalogStore store(path);
    require(store.open(Password, true, error) && store.signInPolicy().isEmpty(), "no policy in a new vault");
    require(store.saveSignInPolicy(policy, error), "save policy");
    store.close();
    require(store.signInPolicy().isEmpty(), "a locked catalog shows no policy");
    require(store.open(Password, false, error) && store.signInPolicy() == policy, "policy loads back");
}
} // namespace

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    require(Crypto::init(), "cryptography initialization");
    testWrapAndRecoveryKey();
    testEnableUnlockDisable();
    testInterruptedRekey();
    testLockDuringRekey();
    testBackupRestoreAndImport();
    testSignInPolicy();
    return 0;
}
