/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/CatalogStore.h"
#include "projectvault/ImportService.h"
#include "projectvault/PayloadStore.h"
#include "projectvault/VaultSession.h"
#include "crypto/Crypto.h"
#include "keys/CompositeKey.h"

#include <QCoreApplication>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>

using namespace ProjectVault;

namespace
{
const auto Password = QStringLiteral("dummy-session-password");
const auto Value = QStringLiteral("dummy session value");
const QByteArray Secret(32, 's');

// Creates a vault with one Standard login and leaves it open.
std::unique_ptr<CatalogStore> openVault(const QTemporaryDir& directory)
{
    auto store = std::make_unique<CatalogStore>(directory.filePath(QStringLiteral("catalog.kdbx")));
    QString error;
    if (!store->open(Password, true, error)) {
        qFatal("Session fixture: %s", qPrintable(error));
    }
    CatalogRecord record;
    record.id = QUuid::createUuid();
    record.name = QStringLiteral("Example");
    record.type = QStringLiteral("Password");
    record.protection = QStringLiteral("Standard");
    record.isAccount = true;
    record.hasPayload = true;
    record.payloadShared = true;
    const auto staged = stageSharedPassword(store->payloadDirectory(), {}, payloadForRecord(record.id).entryId,
                                            store->keyFor(Password), Value, false);
    QVector<CatalogRecord> records{record};
    if (!staged || !store->addRecords(records, error, &*staged)) {
        qFatal("Session record fixture: %s", qPrintable(error));
    }
    return store;
}

QString readValue(const CatalogStore& store)
{
    const auto record = store.records().value(0);
    const auto vault = store.sharedVault();
    return readSharedPassword(store.payloadDirectory(), vault, payloadForRecord(record).entryId, KeyAccess(store).key())
        .value_or(QString());
}

// What the window does: it hands its store over and goes on with a closed one.
struct Window
{
    explicit Window(VaultSession& target, std::unique_ptr<CatalogStore> opened)
        : session(target)
        , store(std::move(opened))
    {
        QObject::connect(&session, &VaultSession::lockRequested, &context, [this] { lock(); });
        session.windowUnlocked(store.get());
    }
    void lock()
    {
        auto next = std::make_unique<CatalogStore>(store->path());
        std::swap(next, store);
        session.windowLocked(std::move(next));
    }
    VaultSession& session;
    std::unique_ptr<CatalogStore> store;
    QObject context;
};
} // namespace

class TestVaultSession : public QObject
{
    Q_OBJECT

private slots:
    void sealsTheKey();
    void refusesAnImportOnceSealed();
    void keepsTheVaultBehindALockedWindow();
    void closesWhenOff();
    void turningOffClosesAKeptVault();
    void endsAfterTheLimit();
    void endsAfterASleep();
    void countsTheTimeAsleep();
    void tellsTheTimeLeft();
    void renewsWithTheMasterPassword();
    void lockAllClosesEverything();
    void closesDuringARead();
};

void TestVaultSession::sealsTheKey()
{
    QTemporaryDir directory;
    auto store = openVault(directory);
    QString error;
    for (const bool hello : {false, true}) {
        if (hello) {
            QVERIFY2(store->setProtection(Password, Secret, QByteArray("dummy-blob"), error), qPrintable(error));
        }
        store->sealKey();
        QVERIFY(store->isOpen() && store->isSealed());
        QCOMPARE(store->isProtected(), hello);
        QCOMPARE(readValue(*store), Value);
        QVERIFY(store->usesKey(*store->keyFor(Password)));
        QVERIFY(!store->usesKey(*store->keyFor(QStringLiteral("dummy-wrong-password"))));
        QCOMPARE(store->matchesSecret(Secret), hello);
        QVERIFY(!store->matchesSecret(QByteArray(32, 'x')));
        QVERIFY(!store->changePassword(QStringLiteral("dummy-other-password"), error));
        QVERIFY(!store->setProtection(Password, {}, {}, error));

        // A save while sealed is what a browser save does.
        auto record = store->records().first();
        record.notes = QStringLiteral("saved while sealed");
        QVERIFY2(store->saveRecord(record, error), qPrintable(error));
        store->unsealKey();
        QVERIFY(store->isOpen() && !store->isSealed());
        QCOMPARE(readValue(*store), Value);
        store->close();
        QVERIFY(KeyAccess(*store).key().isNull());
        QVERIFY2(store->open(Password, false, error, hello ? Secret : QByteArray()), qPrintable(error));
        QCOMPARE(store->records().first().notes, record.notes);
    }
    store->sealKey();
    store->close();
    QVERIFY(!store->isOpen() && !store->isSealed());
}

void TestVaultSession::refusesAnImportOnceSealed()
{
    QTemporaryDir directory;
    auto store = openVault(directory);
    const auto before = store->sharedVault().generation;
    ImportItem item;
    item.name = QStringLiteral("Imported");
    item.password = QStringLiteral("dummy imported value");
    const auto key = store->keyFor(Password);
    // The window locks while the import reads the shared vault.
    QTimer::singleShot(0, [&store] { store->sealKey(); });
    QString error;
    QVERIFY(!commitImport(*store, store->payloadDirectory(), key, {item}, error));
    QVERIFY(!error.isEmpty());
    QCOMPARE(store->records().size(), 1);
    QCOMPARE(store->sharedVault().generation, before);
    QCOMPARE(readValue(*store), Value);
}

void TestVaultSession::keepsTheVaultBehindALockedWindow()
{
    QTemporaryDir directory;
    VaultSession session;
    QSignalSpy states(&session, &VaultSession::stateChanged);
    session.setEnabled(true);
    QVERIFY(!session.store() && !session.windowOpen());
    Window window(session, openVault(directory));
    QCOMPARE(session.store(), window.store.get());
    QVERIFY(session.windowOpen());
    QCOMPARE(states.count(), 1);
    QCOMPARE(states.last().at(0).toBool(), true);

    auto* original = window.store.get();
    auto epoch = session.epoch();
    window.lock();
    QVERIFY(session.epoch() != epoch);
    QVERIFY(!window.store->isOpen());
    QVERIFY(!session.windowOpen());
    QCOMPARE(session.store(), original);
    QCOMPARE(session.held(), original);
    QVERIFY(original->isSealed());
    QCOMPARE(readValue(*session.store()), Value);
    // Still unlocked for the browser.
    QCOMPARE(states.count(), 1);

    epoch = session.epoch();
    auto back = session.takeBack();
    QVERIFY(session.epoch() != epoch);
    QCOMPARE(back.get(), original);
    QVERIFY(back->isOpen() && !back->isSealed());
    QVERIFY(!session.held() && !session.takeBack());
    session.retire(std::exchange(window.store, std::move(back)));
    session.windowUnlocked(window.store.get());
    QCOMPARE(session.store(), original);
}

void TestVaultSession::closesWhenOff()
{
    QTemporaryDir directory;
    VaultSession session;
    Window window(session, openVault(directory));
    QVERIFY(!session.store());
    auto* original = window.store.get();
    window.lock();
    QVERIFY(!session.store() && !session.held());
    QVERIFY(!original->isOpen());
    // Nothing holds the file, so the window opens it as before.
    QString error;
    QVERIFY2(window.store->open(Password, false, error), qPrintable(error));
}

void TestVaultSession::turningOffClosesAKeptVault()
{
    QTemporaryDir directory;
    VaultSession session;
    Window window(session, openVault(directory));
    // Turning it on while the window is open counts from the unlock.
    session.setEnabled(true);
    QVERIFY(session.store());
    window.lock();
    auto* held = session.held();
    QVERIFY(held);
    const auto epoch = session.epoch();
    session.setEnabled(false);
    QVERIFY(session.epoch() != epoch);
    QVERIFY(!session.store() && !session.held());
    QVERIFY(!held->isOpen());
}

void TestVaultSession::endsAfterTheLimit()
{
    QTemporaryDir directory;
    VaultSession session;
    session.setEnabled(true);
    session.limitMs = 200;
    QSignalSpy states(&session, &VaultSession::stateChanged);
    Window window(session, openVault(directory));
    QVERIFY(session.store());
    const auto epoch = session.epoch();
    QTRY_VERIFY(!session.store());
    QVERIFY(session.epoch() != epoch);
    QCOMPARE(states.last().at(0).toBool(), false);
    // The window stays open and usable, and locking it closes the vault now.
    QVERIFY(session.windowOpen() && window.store->isOpen());
    QCOMPARE(readValue(*window.store), Value);
    auto* original = window.store.get();
    window.lock();
    QVERIFY(!original->isOpen() && !session.held());

    // A kept vault closes by itself.
    QString error;
    QVERIFY2(window.store->open(Password, false, error), qPrintable(error));
    session.windowUnlocked(window.store.get());
    window.lock();
    auto* held = session.held();
    QVERIFY(held);
    QTRY_VERIFY(!session.held());
    QVERIFY(!held->isOpen());
}

// A PC with Modern Standby can sleep without telling a desktop program (docs/project-vault-browser-design.md).
void TestVaultSession::endsAfterASleep()
{
    QTemporaryDir directory;
    VaultSession session;
    QVERIFY(session.clock && session.clock() > 0);
    qint64 now = 1000;
    session.clock = [&now] { return now; };
    session.tickMs = 20;
    session.setEnabled(true);
    Window window(session, openVault(directory));
    const auto reopen = [&] {
        QString error;
        if (!window.store->open(Password, false, error)) {
            qFatal("Reopening failed: %s", qPrintable(error));
        }
        session.windowUnlocked(window.store.get());
    };

    // Late ticks alone are no sleep, however many there are.
    for (int i = 0; i < 5; ++i) {
        now += 30 * 1000;
        QTest::qWait(50);
        QVERIFY(session.store());
    }
    now += 2 * 60 * 1000;
    QTRY_VERIFY(!session.store());
    QVERIFY(!session.windowOpen() && !session.held() && !window.store->isOpen());

    // A kept vault too.
    reopen();
    window.lock();
    auto* held = session.held();
    QVERIFY(held);
    now += 2 * 60 * 1000;
    QTRY_VERIFY(!session.held());
    QVERIFY(!held->isOpen());

    // At once when it is asked for, without waiting for the timer. The window locking is no reason to keep the vault.
    session.tickMs = 60 * 60 * 1000;
    reopen();
    now += 2 * 60 * 1000;
    QVERIFY(!session.keeps());
    session.checkTime();
    QVERIFY(!session.store() && !window.store->isOpen());

    // With the browser connection off this is not the session's business.
    session.tickMs = 20;
    session.setEnabled(false);
    reopen();
    now += 2 * 60 * 1000;
    QTest::qWait(100);
    QVERIFY(session.windowOpen());
    session.setEnabled(true);
    QVERIFY(session.store());
}

void TestVaultSession::countsTheTimeAsleep()
{
    QTemporaryDir directory;
    VaultSession session;
    qint64 now = 1000;
    session.clock = [&now] { return now; };
    session.tickMs = 20;
    session.setEnabled(true);
    Window window(session, openVault(directory));
    // Naps that are too short to notice add up, although the timer of 4 hours has hardly started.
    const auto end = now + session.limitMs;
    while (now + 50 * 1000 < end) {
        now += 50 * 1000;
        session.checkTime();
        QVERIFY(session.store());
    }
    now = end;
    session.checkTime();
    QVERIFY(!session.store());
    // As after 4 hours of use: the window stays open.
    QVERIFY(session.windowOpen());
    now += 60 * 60 * 1000;
    QTest::qWait(50);
    QVERIFY(session.windowOpen());
    auto password = Password;
    QVERIFY(session.renew(password));
    QTest::qWait(50);
    QVERIFY(session.store());
}

void TestVaultSession::tellsTheTimeLeft()
{
    QTemporaryDir directory;
    VaultSession session;
    qint64 now = 1000;
    session.clock = [&now] { return now; };
    // The jump past the end below is not a sleep.
    session.maxGapMs = 24 * 60 * 60 * 1000;
    session.setEnabled(true);
    QCOMPARE(session.remainingMs(), qint64(0));
    Window window(session, openVault(directory));
    QCOMPARE(session.remainingMs(), qint64(session.limitMs));
    now += 60 * 1000;
    QCOMPARE(session.remainingMs(), qint64(session.limitMs - 60 * 1000));
    // The master password starts the time again.
    auto password = Password;
    QVERIFY(session.renew(password));
    QCOMPARE(session.remainingMs(), qint64(session.limitMs));
    // Never below 0, and 0 once the browser may not use the vault.
    now += session.limitMs + 5000;
    QCOMPARE(session.remainingMs(), qint64(0));
    session.checkTime();
    QVERIFY(!session.store());
    QCOMPARE(session.remainingMs(), qint64(0));
    // A locked window leaves the time running.
    password = Password;
    QVERIFY(session.renew(password));
    window.lock();
    QVERIFY(session.store());
    QVERIFY(session.remainingMs() > 0);
    session.lockAll();
    QCOMPARE(session.remainingMs(), qint64(0));
}

void TestVaultSession::renewsWithTheMasterPassword()
{
    QTemporaryDir directory;
    VaultSession session;
    session.setEnabled(true);
    session.limitMs = 50;
    auto password = Password;
    QVERIFY(!session.renew(password));
    Window window(session, openVault(directory));
    QTRY_VERIFY(!session.store());
    session.limitMs = 60000;
    auto wrong = QStringLiteral("dummy-wrong-password");
    QVERIFY(!session.renew(wrong));
    QVERIFY(wrong.isEmpty());
    QVERIFY(!session.store());
    password = Password;
    const auto epoch = session.epoch();
    QVERIFY(session.renew(password));
    QVERIFY(password.isEmpty());
    QVERIFY(session.epoch() != epoch);
    QCOMPARE(session.store(), window.store.get());
}

void TestVaultSession::lockAllClosesEverything()
{
    QTemporaryDir directory;
    VaultSession session;
    session.setEnabled(true);
    QSignalSpy states(&session, &VaultSession::stateChanged);
    Window window(session, openVault(directory));
    auto* original = window.store.get();
    auto epoch = session.epoch();
    session.lockAll();
    QVERIFY(session.epoch() != epoch);
    QVERIFY(!original->isOpen() && !window.store->isOpen() && !session.store() && !session.windowOpen());
    QCOMPARE(states.count(), 2);

    // With the window locked already.
    QString error;
    QVERIFY2(window.store->open(Password, false, error), qPrintable(error));
    session.windowUnlocked(window.store.get());
    window.lock();
    auto* held = session.held();
    QVERIFY(held);
    epoch = session.epoch();
    session.lockAll();
    QVERIFY(session.epoch() != epoch);
    QVERIFY(!held->isOpen() && !session.store() && !session.held());
    QVERIFY(session.isEnabled());
}

// The window can lock, and the session close the vault, while a call into the store waits for a read.
void TestVaultSession::closesDuringARead()
{
    QTemporaryDir directory;
    VaultSession session;
    session.setEnabled(true);
    Window window(session, openVault(directory));
    auto* store = window.store.get();
    QString error;
    bool locked = false;
    QTimer::singleShot(0, [&] {
        window.lock();
        session.lockAll();
        locked = true;
    });
    QVERIFY(!store->changePassword(QStringLiteral("dummy-other-password"), error));
    QVERIFY(locked);
    QVERIFY(!store->isOpen());
    QVERIFY2(window.store->open(Password, false, error), qPrintable(error));
    session.windowUnlocked(window.store.get());
    store = window.store.get();
    QTimer::singleShot(0, [&] { window.lock(); });
    // Handed over, not closed: the change is refused and the vault stays as it was.
    QVERIFY(!store->changePassword(QStringLiteral("dummy-other-password"), error));
    QVERIFY(store->isOpen());
    QCOMPARE(readValue(*session.store()), Value);
}

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    if (!Crypto::init()) {
        return 1;
    }
    TestVaultSession test;
    return QTest::qExec(&test, argc, argv);
}
#include "TestVaultSession.moc"
