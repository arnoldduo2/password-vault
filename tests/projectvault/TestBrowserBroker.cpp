/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "FakeHello.h"
#include "projectvault/Authenticator.h"
#include "projectvault/BridgeProtocol.h"
#include "projectvault/BrowserAccess.h"
#include "projectvault/BrowserBroker.h"
#include "projectvault/BrowserLink.h"
#include "projectvault/BrowserPrompt.h"
#include "projectvault/CatalogStore.h"
#include "projectvault/ItemTypes.h"
#include "projectvault/PayloadStore.h"
#include "projectvault/PaymentData.h"
#include "projectvault/VaultSession.h"
#include "crypto/Crypto.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QApplication>
#include <QDate>
#include <QDateTime>
#include <QDialog>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QLocalSocket>
#include <QPushButton>
#include <QRegularExpression>
#include <QScreen>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>

using namespace ProjectVault;

namespace
{
const auto Password = QStringLiteral("dummy-broker-password");
const auto OwnPassword = QStringLiteral("dummy-broker-own-password");
const auto Pin = QStringLiteral("402718");
const auto WrongPin = QStringLiteral("402719");
const auto Origin = QStringLiteral("https://login.example.com");
const QByteArray Token("dummy-pairing-token-0123456789ab");
const auto SeedName = QStringLiteral("Dummy 2FA item");
// Made up: base32 of nothing in particular.
const auto Seed = QStringLiteral("DUMMYSEEDDUMMYSEEDDUMMYSEED22222");

// Answers from a list, and notes what was asked in which order.
class FakePrompt final : public BrowserPrompt
{
public:
    std::optional<QString> pin(const ApprovalRequest& request, const QString& problem) override
    {
        last = request;
        return next(QStringLiteral("pin"), problem);
    }
    std::optional<QString> masterPassword(const QString& reason, const QString& problem) override
    {
        lastReason = reason;
        return next(QStringLiteral("master"), problem);
    }
    std::optional<QString> ownPassword(const ApprovalRequest& request, const QString& problem) override
    {
        last = request;
        return next(QStringLiteral("own"), problem);
    }
    void dismiss() override
    {
        ++dismissals;
        dismissed = true;
    }

    // An empty list cancels, and so does being dismissed while asking.
    QStringList answers;
    QStringList asked;
    QStringList problems;
    ApprovalRequest last;
    QString lastReason;
    std::function<void()> onAsk;
    int dismissals = 0;
    bool dismissed = false;

private:
    std::optional<QString> next(const QString& kind, const QString& problem)
    {
        asked.append(kind);
        problems.append(problem);
        dismissed = false;
        if (onAsk) {
            // Once, so that a request it makes does not run it again.
            std::exchange(onAsk, {})();
        }
        if (dismissed || answers.isEmpty()) {
            return std::nullopt;
        }
        return answers.takeFirst();
    }
};

struct Fixture
{
    Fixture()
        : store(std::make_unique<CatalogStore>(directory.filePath(QStringLiteral("catalog.kdbx"))))
        , broker(session, hello, prompt)
    {
        hello.hasKey = true;
        hello.onPrompt = [this] {
            prompt.asked.append(QStringLiteral("hello"));
            if (onHello) {
                std::exchange(onHello, {})();
            }
        };
        broker.showWindow = [this] { ++shown; };
        QObject::connect(&session, &VaultSession::lockRequested, &context, [this] { lockWindow(); });
        QString error;
        if (!store->open(Password, true, error)) {
            qFatal("Broker fixture: %s", qPrintable(error));
        }
        auto access = withPin({}, Pin);
        if (!access || !store->saveBrowserAccess(withBrowser(*access, QStringLiteral("Test"), Token), error)) {
            qFatal("Broker PIN fixture: %s", qPrintable(error));
        }
        session.setEnabled(true);
        session.windowUnlocked(store.get());
    }

    QUuid add(const QString& name, const QString& url, const QString& username, const QString& value, bool own = false)
    {
        CatalogRecord record;
        record.id = QUuid::createUuid();
        record.name = name;
        record.type = TypeName::Password;
        record.isAccount = true;
        record.consoleUrl = url;
        record.username = username;
        return addValue(record, value, own);
    }
    QUuid addValue(CatalogRecord record, const QString& value, bool own = false)
    {
        QString error;
        record.hasPayload = true;
        record.payloadShared = !own;
        record.protection = own ? QStringLiteral("Independent vault") : QStringLiteral("Standard");
        const auto directoryOf = store->payloadDirectory();
        QVector<CatalogRecord> records{record};
        if (own) {
            auto key = QSharedPointer<CompositeKey>::create();
            key->addKey(QSharedPointer<PasswordKey>::create(OwnPassword));
            if (!writePayloadPassword(directoryOf, payloadForRecord(record), key, value, false)
                || !store->addRecords(records, error)) {
                qFatal("Broker own item fixture: %s", qPrintable(error));
            }
            return record.id;
        }
        const auto vault = store->sharedVault();
        const auto staged = stageSharedPassword(directoryOf, vault, payloadForRecord(record).entryId,
                                                store->keyFor(Password), value, false);
        if (!staged || !store->addRecords(records, error, &*staged)) {
            qFatal("Broker item fixture: %s", qPrintable(error));
        }
        return record.id;
    }

    void lockWindow()
    {
        auto next = std::make_unique<CatalogStore>(store->path());
        std::swap(next, store);
        session.windowLocked(std::move(next));
    }

    QJsonObject send(QJsonObject request, quint64 client = 1)
    {
        request.insert(QStringLiteral("v"), BridgeVersion);
        request.insert(QStringLiteral("id"), ++lastId);
        QJsonObject answer;
        int answers = 0;
        broker.handle(client, request, [&](const QJsonObject& reply) {
            // As the browser gets it: the broker wipes its own copy.
            answer = QJsonDocument::fromJson(QJsonDocument(reply).toJson()).object();
            ++answers;
        });
        if (answers != 1 || answer.value(QStringLiteral("id")).toInt() != request.value(QStringLiteral("id")).toInt()
            || answer.value(QStringLiteral("v")).toInt() != BridgeVersion) {
            qFatal("A request did not get its one answer");
        }
        return answer;
    }
    static QJsonObject request(const QString& type, QJsonObject fields = {})
    {
        fields.insert(QStringLiteral("type"), type);
        if (!fields.contains(QStringLiteral("token"))) {
            fields.insert(QStringLiteral("token"), QString::fromLatin1(Token.toBase64()));
        }
        return fields;
    }
    QJsonArray find(const QString& origin = Origin, quint64 client = 1, int tab = 7)
    {
        const auto reply = send(request(QStringLiteral("find"), {{QStringLiteral("origin"), origin}, {QStringLiteral("tab"), tab}}),
                                client);
        if (!reply.value(QStringLiteral("ok")).toBool()) {
            qFatal("find failed: %s", qPrintable(reply.value(QStringLiteral("error")).toString()));
        }
        return reply.value(QStringLiteral("accounts")).toArray();
    }
    QString handleFor(const QString& name)
    {
        for (const auto& account : find()) {
            if (account.toObject().value(QStringLiteral("name")).toString() == name) {
                return account.toObject().value(QStringLiteral("handle")).toString();
            }
        }
        qFatal("Account not offered: %s", qPrintable(name));
        return {};
    }
    QJsonObject fill(const QString& handle, quint64 client = 1)
    {
        return send(request(QStringLiteral("fill"), {{QStringLiteral("handle"), handle}}), client);
    }
    QUuid addSeed(const QUuid& login, const QString& seed, bool own = false)
    {
        CatalogRecord record;
        record.id = QUuid::createUuid();
        record.name = SeedName;
        record.type = TypeName::OtpSeed;
        record.linkedId = login;
        return addValue(record, seed, own);
    }
    QJsonObject code(const QString& handle, const QString& origin = Origin, int tab = 7, quint64 client = 1)
    {
        return send(request(QStringLiteral("code"), {{QStringLiteral("handle"), handle},
                                                     {QStringLiteral("origin"), origin},
                                                     {QStringLiteral("tab"), tab}}),
                    client);
    }
    // Fills the login and returns the handle for its code. Forgets what was asked for it.
    QString filledCodeHandle(const QString& name)
    {
        prompt.answers = {Pin};
        const auto handle = fill(handleFor(name)).value(QStringLiteral("codeHandle")).toString();
        prompt.answers.clear();
        prompt.asked.clear();
        return handle;
    }
    CatalogRecord record(const QUuid& id) const
    {
        for (const auto& one : store->records()) {
            if (one.id == id) {
                return one;
            }
        }
        return {};
    }
    // The value kept in the shared vault.
    QString stored(const QUuid& id) const
    {
        return readSharedPassword(store->payloadDirectory(), store->sharedVault(), payloadForRecord(record(id)).entryId,
                                  store->keyFor(Password)).value_or(QString());
    }
    QString storedOwn(const QUuid& id) const
    {
        const auto one = record(id);
        return readPayloadPassword(store->payloadDirectory(), payloadForRecord(one), ownKey(), one.payloadDigest)
            .value_or(QString());
    }
    static QSharedPointer<CompositeKey> ownKey()
    {
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(OwnPassword));
        return key;
    }
    // What ProjectVaultWidget::storeIndependentValue does, with its path for the new file and its recovery.
    void replaceOwnInWindow(const QUuid& id, const QString& value)
    {
        const auto files = store->payloadDirectory();
        auto one = record(id);
        const auto previous = payloadForRecord(one);
        const auto next = payloadForRecord(QUuid::createUuidV5(previous.vaultId, QByteArrayLiteral("replacement")));
        QString error;
        if ((!QFile::exists(payloadPath(files, next))
             && !writePayloadPassword(files, next, ownKey(), value, false, true, previous))
            || !verifyPayload(files, next, ownKey(), &one.payloadDigest)) {
            qFatal("The window could not replace the value");
        }
        one.payloadId = next.vaultId;
        if (!store->saveRecord(one, error)) {
            qFatal("The window could not link the value: %s", qPrintable(error));
        }
        QFile::remove(payloadPath(files, previous));
    }

    QTemporaryDir directory;
    VaultSession session;
    std::unique_ptr<CatalogStore> store;
    FakeHello hello;
    FakePrompt prompt;
    BrowserBroker broker;
    QObject context;
    std::function<void()> onHello;
    int shown = 0;
    int lastId = 0;
};

QJsonObject login(const QString& type, const QString& username, const QString& password, const QString& origin = Origin)
{
    return Fixture::request(type, {{QStringLiteral("origin"), origin},
                                   {QStringLiteral("username"), username},
                                   {QStringLiteral("password"), password}});
}
QJsonObject checkOf(const QString& username, const QString& password, const QString& origin = Origin)
{
    return login(QStringLiteral("check"), username, password, origin);
}
QJsonObject saveOf(const QString& username, const QString& password, const QString& origin = Origin)
{
    return login(QStringLiteral("save"), username, password, origin);
}
QJsonObject with(QJsonObject request, const QString& field, const QJsonValue& value)
{
    request.insert(field, value);
    return request;
}
QJsonObject asNew(const QJsonObject& request)
{
    return with(request, QStringLiteral("asNew"), true);
}
// The handle of the account `name` a "choose" reply offers.
QString offered(const QJsonObject& reply, const QString& name)
{
    for (const auto& account : reply.value(QStringLiteral("accounts")).toArray()) {
        if (account.toObject().value(QStringLiteral("name")).toString() == name) {
            return account.toObject().value(QStringLiteral("handle")).toString();
        }
    }
    return {};
}
QJsonObject updating(const QJsonObject& request, const QJsonObject& reply, const QString& name)
{
    return with(request, QStringLiteral("handle"), offered(reply, name));
}
QStringList namesOf(const QJsonObject& reply)
{
    QStringList names;
    for (const auto& account : reply.value(QStringLiteral("accounts")).toArray()) {
        names.append(account.toObject().value(QStringLiteral("name")).toString());
    }
    names.sort();
    return names;
}
// The "result", or the error in brackets.
QString resultOf(const QJsonObject& reply)
{
    return reply.value(QStringLiteral("ok")).toBool()
               ? reply.value(QStringLiteral("result")).toString()
               : QStringLiteral("(%1)").arg(reply.value(QStringLiteral("error")).toString());
}

QString errorOf(const QJsonObject& reply)
{
    if (reply.value(QStringLiteral("ok")).toBool()) {
        return QStringLiteral("no error");
    }
    // A refusal carries nothing but v, ok, error and the id, if there was one.
    return reply.size() == (reply.contains(QStringLiteral("id")) ? 4 : 3) ? reply.value(QStringLiteral("error")).toString() : QStringLiteral("extra fields");
}

const auto Example = QStringLiteral("Example");
const auto Value = QStringLiteral("dummy example value");
} // namespace

class TestBrowserBroker : public QObject
{
    Q_OBJECT

private slots:
    void refusesMalformedRequests();
    void needsATokenOfAPairedBrowser();
    void tellsItsStatus();
    void pairsWithTheMasterPassword();
    void listsLoginsOfTheSite();
    void fillsAfterPinAndHello();
    void usesAHandleOnce();
    void countsWrongPins();
    void needsHelloOrTheMasterPassword();
    void asksForTheOwnPassword();
    void stopsWhenLocked();
    void givesACodeAfterAFill();
    void bindsACodeToItsFill();
    void approvesACodeOnItsOwn();
    void asksForTheOwnPasswordOfASeed();
    void stopsACodeWhenLocked();
    void generatesAPassword();
    void unlocksThroughTheWindow();
    void approvesOneRequestAtATime();
    void endsTheRequestOfARemovedBrowser();
    void checksAPassword();
    void limitsGuessing();
    void remembersNever();
    void savesANewLogin();
    void updatesAKnownLogin();
    void updatesAnItemWithItsOwnPassword();
    void savesOnlyWhenItCan();
    void leavesAWindowSaveAlone_data();
    void leavesAWindowSaveAlone();
    void choosesAmongSeveral();
    void choosesForAnotherHost();
    void leavesAnIndependentItemWithoutAValue();
    void endsWhenThePcSlept();
    void wipesItsReplies();
    void refusesMalformedCardRequests();
    void listsCards();
    void fillsACardAfterPinAndHello();
    void namesShopAndPayee();
    void givesSecretsOnlyToThePayee();
    void saysWhatEachPartyCanGet();
    void usesACardHandleOnce();
    void asksForTheOwnPasswordOfACard();
    void stopsACardWhenLocked();
    void approvesACardWithTheMasterPassword();
    void refusesACardItCantRead();
    void leavesACardThatWasReplaced();
    void refusesABadCard();
    void checksACard();
    void limitsGuessingCards();
    void limitsGuessingACode();
    void savesANewCard();
    void updatesACard();
    void savesACardOnlyWhenItCan();
    void leavesACardTheWindowSaved();
    void answersNothingWhileTurnedOff();
    void knowsTheLoginsOfAPageWithoutAUserName();
    void limitsGuessingWithoutAUserName();
    void remembersWhatItFilled();
    void isReachedOnlyWhileABrowserIsRegistered();
    void leavesThePipeToAnotherVaultwerk();
    void showsThePrompt();
    void showsTheEndOfALongAddress();
};

namespace
{
QString testPipe()
{
    return QStringLiteral("vaultwerk-test-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
}

// Stands in for the helper of one browser.
class Browser
{
public:
    explicit Browser(const QString& pipe)
    {
        m_pipe.connectToServer(pipe);
        m_reached = m_pipe.waitForConnected(500);
    }
    bool reached() const
    {
        return m_reached;
    }
    bool isConnected() const
    {
        return m_pipe.state() == QLocalSocket::ConnectedState;
    }
    // The next message from Vaultwerk, empty when none comes.
    QJsonObject next()
    {
        std::optional<QJsonObject> message;
        [[maybe_unused]] const bool came = QTest::qWaitFor(
            [&] {
                m_reader.feed(m_pipe.readAll());
                message = m_reader.next();
                return message.has_value();
            },
            2000);
        return message.value_or(QJsonObject());
    }
    QJsonObject ask(QJsonObject request)
    {
        request.insert(QStringLiteral("v"), BridgeVersion);
        request.insert(QStringLiteral("id"), 1);
        m_pipe.write(frame(request));
        return next();
    }

private:
    QLocalSocket m_pipe;
    FrameReader m_reader;
    bool m_reached = false;
};
} // namespace

void TestBrowserBroker::isReachedOnlyWhileABrowserIsRegistered()
{
    Fixture f;
    const auto pipe = testPipe();
    const auto status = Fixture::request(QStringLiteral("status"));
    const auto state = [](const QJsonObject& message) { return message.value(QStringLiteral("state")).toString(); };
    const auto locked = QStringLiteral("locked");
    bool registered = false;
    f.session.lockAll();
    BrowserLink link(f.session, f.broker, [](quint32) { return true; }, pipe, [&registered] { return registered; });
    link.refresh();
    QVERIFY(!Browser(pipe).reached());

    // Started while a browser is registered and not unlocked yet: it tells that, and shows the unlock page.
    registered = true;
    link.refresh();
    Browser early(pipe);
    QVERIFY(early.reached());
    const auto reply = early.ask(status);
    QCOMPARE(state(reply), locked);
    QVERIFY(!reply.contains(QStringLiteral("paired")));
    QCOMPARE(errorOf(early.ask(Fixture::request(QStringLiteral("generate")))), locked);
    QCOMPARE(errorOf(early.ask(Fixture::request(QStringLiteral("unlock")))), QStringLiteral("no error"));
    QCOMPARE(f.shown, 1);
    QString error;
    QVERIFY(f.store->open(Password, false, error));
    f.session.windowUnlocked(f.store.get());
    QCOMPARE(state(early.next()), QStringLiteral("unlocked"));
    QCOMPARE(early.ask(status).value(QStringLiteral("paired")).toBool(), true);

    // Turned off: the browsers are gone at once, and so is the pipe.
    registered = false;
    f.session.setEnabled(false);
    QTRY_VERIFY(!early.isConnected());
    QVERIFY(!Browser(pipe).reached());

    // Turned on again.
    registered = true;
    f.session.setEnabled(true);
    Browser other(pipe);
    QVERIFY(other.reached());
    // Other browsers were chosen: a helper started by one that is no longer registered must not stay.
    f.session.notifyBrowsersChanged();
    QTRY_VERIFY(!other.isConnected());
    Browser again(pipe);
    QVERIFY(again.reached());
    QCOMPARE(state(again.ask(status)), QStringLiteral("unlocked"));

    // A restored vault without a PIN: the browsers are still registered. They learn that they are not connected.
    f.session.lockAll();
    QCOMPARE(state(again.next()), locked);
    f.session.setEnabled(false);
    QTRY_VERIFY(!again.isConnected());
    Browser after(pipe);
    QVERIFY(after.reached());
    QCOMPARE(state(after.ask(status)), locked);
    QVERIFY(f.store->open(Password, false, error));
    f.session.windowUnlocked(f.store.get());
    // Told, because the extension waits for the unlock and only asks again after an event.
    QCOMPARE(state(after.next()), locked);
    QCOMPARE(after.ask(status).value(QStringLiteral("paired")), QJsonValue(false));
    QCOMPARE(errorOf(after.ask(saveOf(QStringLiteral("user"), Value))), QStringLiteral("notPaired"));
}

void TestBrowserBroker::leavesThePipeToAnotherVaultwerk()
{
    Fixture f;
    Fixture g;
    const auto pipe = testPipe();
    const auto trusted = [](quint32) { return true; };
    const auto registered = [] { return true; };
    auto first = std::make_unique<BrowserLink>(f.session, f.broker, trusted, pipe, registered);
    first->refresh();
    BrowserLink second(g.session, g.broker, trusted, pipe, registered);
    QSignalSpy taken(&second, &BrowserLink::takenChanged);
    second.refresh();
    QCOMPARE(taken.count(), 1);
    QCOMPARE(taken.last().first().toBool(), true);
    // Tried again at every lock and unlock.
    g.lockWindow();
    QCOMPARE(taken.count(), 1);
    first.reset();
    g.session.lockAll();
    QCOMPARE(taken.count(), 2);
    QCOMPARE(taken.last().first().toBool(), false);
    Browser browser(pipe);
    QVERIFY(browser.reached());
    QCOMPARE(browser.ask(Fixture::request(QStringLiteral("status"))).value(QStringLiteral("state")).toString(),
             QStringLiteral("locked"));
}

// The window is open, but the vault has no Vaultwerk PIN: a browser must stop asking, not wait for an unlock.
void TestBrowserBroker::answersNothingWhileTurnedOff()
{
    Fixture f;
    f.add(Example, Origin, QStringLiteral("user"), Value);
    f.session.setEnabled(false);
    const auto status = f.send(Fixture::request(QStringLiteral("status")));
    QCOMPARE(status.value(QStringLiteral("state")).toString(), QStringLiteral("locked"));
    QCOMPARE(status.value(QStringLiteral("paired")), QJsonValue(false));
    const auto notPaired = QStringLiteral("notPaired");
    const QJsonObject site{{QStringLiteral("origin"), Origin}, {QStringLiteral("tab"), 1}};
    QCOMPARE(errorOf(f.send(Fixture::request(QStringLiteral("find"), site))), notPaired);
    QCOMPARE(errorOf(f.send(Fixture::request(QStringLiteral("unlock")))), notPaired);
    QCOMPARE(errorOf(f.send(Fixture::request(QStringLiteral("generate")))), notPaired);
    QCOMPARE(errorOf(f.send(checkOf(QStringLiteral("user"), Value))), notPaired);
    QCOMPARE(errorOf(f.send(saveOf(QStringLiteral("user"), Value))), notPaired);
    QCOMPARE(errorOf(f.send(Fixture::request(QStringLiteral("pair"), {{QStringLiteral("browser"), QStringLiteral("Edge")}}))),
             notPaired);
    QCOMPARE(errorOf(f.send(Fixture::request(QStringLiteral("launch")))), QStringLiteral("no error"));
    QVERIFY(f.prompt.asked.isEmpty() && f.shown == 0);
    // With the window locked it is not known whether the vault has a PIN.
    f.lockWindow();
    QVERIFY(!f.send(Fixture::request(QStringLiteral("status"))).contains(QStringLiteral("paired")));
    QCOMPARE(errorOf(f.send(Fixture::request(QStringLiteral("find"), site))), QStringLiteral("locked"));
}

// As on a page that asks for the password again, or some that change it.
void TestBrowserBroker::knowsTheLoginsOfAPageWithoutAUserName()
{
    const auto next = QStringLiteral("dummy next value");
    const auto choose = QStringLiteral("choose");
    {
        Fixture f;
        const auto id = f.add(Example, Origin, QStringLiteral("user"), Value);
        QCOMPARE(resultOf(f.send(checkOf({}, Value))), QStringLiteral("same"));
        QCOMPARE(resultOf(f.send(checkOf(QStringLiteral("  "), Value))), QStringLiteral("same"));
        // Also when there is only one: it could be a login that is not saved yet.
        const auto reply = f.send(checkOf({}, next));
        QCOMPARE(resultOf(reply), choose);
        QCOMPARE(namesOf(reply), QStringList{Example});
        QCOMPARE(reply.value(QStringLiteral("canAdd")).toBool(), true);
        QCOMPARE(resultOf(f.send(saveOf({}, next))), choose);
        QVERIFY(f.prompt.asked.isEmpty());
        QCOMPARE(f.stored(id), Value);
        QCOMPARE(f.store->records().size(), 1);

        f.prompt.answers = {Pin};
        QCOMPARE(resultOf(f.send(updating(saveOf({}, next), reply, Example))), QStringLiteral("updated"));
        QCOMPARE(f.stored(id), next);
        QCOMPARE(f.record(id).username, QStringLiteral("user"));
    }
    Fixture f;
    f.add(QStringLiteral("Other host"), QStringLiteral("https://shop.example.com"), QStringLiteral("user"),
          QStringLiteral("dummy shop value"));
    // Of exactly this host only: another one of the domain has other logins.
    QCOMPARE(resultOf(f.send(checkOf({}, QStringLiteral("dummy shop value")))), QStringLiteral("new"));
    const auto first = f.add(QStringLiteral("First"), Origin, QStringLiteral("first"), Value);
    f.add(QStringLiteral("Second"), Origin, QStringLiteral("second"), QStringLiteral("dummy second value"));
    f.add(QStringLiteral("Own"), Origin, QStringLiteral("own"), Value, true);
    const QStringList names{QStringLiteral("First"), QStringLiteral("Own"), QStringLiteral("Second")};
    QCOMPARE(resultOf(f.send(checkOf({}, QStringLiteral("dummy second value")))), QStringLiteral("same"));
    QCOMPARE(namesOf(f.send(checkOf({}, next))), names);
    QCOMPARE(namesOf(f.send(saveOf({}, next))), names);
    QCOMPARE(resultOf(f.send(asNew(saveOf({}, next)))), QStringLiteral("saved"));
    QCOMPARE(f.store->records().size(), 5);
    QCOMPARE(f.store->records().last().username, QString());
    // The one without a user name is no clearer than the others.
    const auto more = QStringLiteral("dummy later value");
    QCOMPARE(resultOf(f.send(saveOf({}, more))), choose);
    QCOMPARE(resultOf(f.send(checkOf({}, more))), choose);
    QCOMPARE(resultOf(f.send(asNew(saveOf({}, more)))), QStringLiteral("saved"));
    QVERIFY(f.prompt.asked.isEmpty());
    QCOMPARE(f.stored(first), Value);
    // With a user name nothing is different.
    QCOMPARE(resultOf(f.send(asNew(saveOf(QStringLiteral("first"), more)))), choose);
}

void TestBrowserBroker::limitsGuessingWithoutAUserName()
{
    Fixture f;
    f.add(Example, Origin, QStringLiteral("user"), Value);
    f.add(QStringLiteral("Other"), Origin, QStringLiteral("other"), QStringLiteral("dummy other value"));
    for (int i = 0; i < 5; ++i) {
        // The tries with and without a user name are counted together.
        const auto username = i < 2 ? QStringLiteral("user") : QString();
        QVERIFY(resultOf(f.send(checkOf(username, QStringLiteral("dummy guess %1").arg(i)))) != QStringLiteral("(limit)"));
    }
    QCOMPARE(resultOf(f.send(checkOf({}, Value))), QStringLiteral("(limit)"));
    QCOMPARE(resultOf(f.send(checkOf(QStringLiteral("user"), Value))), QStringLiteral("(limit)"));
}

// Its own password is not asked for by a check, so only what was filled is known.
void TestBrowserBroker::remembersWhatItFilled()
{
    Fixture f;
    const auto own = QStringLiteral("Own");
    const auto user = QStringLiteral("own");
    const auto same = QStringLiteral("same");
    const auto changed = QStringLiteral("changed");
    const auto id = f.add(own, Origin, user, Value, true);
    const auto check = [&](const QString& value) { return resultOf(f.send(checkOf(user, value))); };
    const auto fill = [&] {
        f.prompt.answers = {Pin, OwnPassword};
        return errorOf(f.fill(f.handleFor(own)));
    };
    QCOMPARE(check(Value), changed);
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.fill(f.handleFor(own))), QStringLiteral("cancelled"));
    QCOMPARE(check(Value), changed);
    QCOMPARE(fill(), QStringLiteral("no error"));
    f.prompt.asked.clear();
    QCOMPARE(check(Value), same);
    QCOMPARE(resultOf(f.send(checkOf({}, Value))), same);
    QCOMPARE(check(QStringLiteral("dummy wrong value")), changed);
    // Behind a locked window too.
    f.lockWindow();
    QCOMPARE(check(Value), same);
    QVERIFY(f.prompt.asked.isEmpty());

    // Forgotten when everything locks.
    const auto reopen = [&f] {
        f.session.lockAll();
        QString error;
        QVERIFY(f.store->open(Password, false, error));
        f.session.windowUnlocked(f.store.get());
    };
    reopen();
    QCOMPARE(check(Value), changed);

    // When the login changes, in the window or from the browser.
    QCOMPARE(fill(), QStringLiteral("no error"));
    const auto next = QStringLiteral("dummy window value");
    f.replaceOwnInWindow(id, next);
    QCOMPARE(check(Value), changed);
    QCOMPARE(fill(), QStringLiteral("no error"));
    QCOMPARE(check(next), same);
    f.prompt.answers = {Pin, OwnPassword};
    QCOMPARE(resultOf(f.send(saveOf(user, Value))), QStringLiteral("updated"));
    QCOMPARE(check(next), changed);

    // And when the browser it was filled in is removed.
    reopen();
    QCOMPARE(fill(), QStringLiteral("no error"));
    QCOMPARE(check(Value), same);
    const QByteArray other("dummy-other-token-0123456789abcd");
    const auto first = QUuid(f.store->browserAccess().value(QStringLiteral("browsers")).toArray().first().toObject()
                                 .value(QStringLiteral("id")).toString());
    QString error;
    QVERIFY(f.store->saveBrowserAccess(
        withBrowser(withoutBrowser(f.store->browserAccess(), first), QStringLiteral("Other"), other), error));
    f.session.notifyAccessChanged();
    const auto token = QString::fromLatin1(other.toBase64());
    QCOMPARE(resultOf(f.send(with(checkOf(user, Value), QStringLiteral("token"), token))), changed);

    // Wrong tries count, so that a page can't find out what was filled.
    Fixture limited;
    limited.add(own, Origin, user, Value, true);
    limited.prompt.answers = {Pin, OwnPassword};
    QCOMPARE(errorOf(limited.fill(limited.handleFor(own))), QStringLiteral("no error"));
    for (int i = 0; i < 5; ++i) {
        QCOMPARE(resultOf(limited.send(checkOf(user, QStringLiteral("dummy guess %1").arg(i)))), changed);
    }
    QCOMPARE(resultOf(limited.send(checkOf(user, Value))), QStringLiteral("(limit)"));
}

void TestBrowserBroker::refusesMalformedRequests()
{
    Fixture f;
    const auto refused = [&f](QJsonObject request) {
        QString error;
        f.broker.handle(1, request, [&error](const QJsonObject& reply) { error = errorOf(reply); });
        return error == QStringLiteral("badRequest");
    };
    auto good = Fixture::request(QStringLiteral("status"));
    good.insert(QStringLiteral("v"), 1);
    good.insert(QStringLiteral("id"), 1);
    QVERIFY(!refused(good));
    for (const auto& [field, value] : QList<std::pair<QString, QJsonValue>>{
             {QStringLiteral("v"), 2}, {QStringLiteral("v"), QStringLiteral("1")}, {QStringLiteral("v"), QJsonValue::Undefined},
             {QStringLiteral("id"), QStringLiteral("1")}, {QStringLiteral("id"), 1.5}, {QStringLiteral("id"), QJsonValue::Undefined},
             {QStringLiteral("type"), QStringLiteral("other")}, {QStringLiteral("type"), 1},
             {QStringLiteral("type"), QJsonValue::Undefined}}) {
        auto bad = good;
        bad.insert(field, value);
        QVERIFY2(refused(bad), qPrintable(field));
    }
    const auto send = [&f](const QString& type, const QJsonObject& fields) {
        return errorOf(f.send(Fixture::request(type, fields)));
    };
    const auto bad = QStringLiteral("badRequest");
    const auto find = QStringLiteral("find");
    const auto origin = QStringLiteral("origin");
    const auto tab = QStringLiteral("tab");
    QCOMPARE(send(find, {{tab, 1}}), bad);
    QCOMPARE(send(find, {{origin, Origin}}), bad);
    QCOMPARE(send(find, {{origin, Origin}, {tab, QStringLiteral("1")}}), bad);
    QCOMPARE(send(find, {{origin, 5}, {tab, 1}}), bad);
    QCOMPARE(send(find, {{origin, QStringLiteral("http://login.example.com")}, {tab, 1}}), bad);
    QCOMPARE(send(QStringLiteral("fill"), {}), bad);
    QCOMPARE(send(QStringLiteral("fill"), {{QStringLiteral("handle"), 1}}), bad);
    QCOMPARE(send(QStringLiteral("pair"), {}), bad);
    QCOMPARE(send(QStringLiteral("pair"), {{QStringLiteral("browser"), QStringLiteral("  ")}}), bad);
    QCOMPARE(send(QStringLiteral("pair"), {{QStringLiteral("browser"), QString(101, QLatin1Char('x'))}}), bad);
    const auto save = saveOf(QStringLiteral("user"), Value);
    QCOMPARE(errorOf(f.send(with(save, QStringLiteral("handle"), 1))), bad);
    QCOMPARE(errorOf(f.send(with(save, QStringLiteral("handle"), QString()))), bad);
    QCOMPARE(errorOf(f.send(with(save, QStringLiteral("asNew"), 1))), bad);
    QCOMPARE(errorOf(f.send(asNew(with(save, QStringLiteral("handle"), QStringLiteral("x"))))), bad);
    QVERIFY(f.store->records().isEmpty());
    QVERIFY(f.prompt.asked.isEmpty());
}

void TestBrowserBroker::needsATokenOfAPairedBrowser()
{
    Fixture f;
    f.add(Example, Origin, QStringLiteral("user"), Value);
    const auto handle = f.handleFor(Example);
    for (const auto& token : {QJsonValue(), QJsonValue(QString()), QJsonValue(5), QJsonValue(QStringLiteral("eHh4"))}) {
        const auto type = [&token](const QString& name, QJsonObject fields) {
            fields.insert(QStringLiteral("token"), token);
            return Fixture::request(name, fields);
        };
        const auto notPaired = QStringLiteral("notPaired");
        QCOMPARE(errorOf(f.send(type(QStringLiteral("find"), {{QStringLiteral("origin"), Origin}, {QStringLiteral("tab"), 1}}))),
                 notPaired);
        QCOMPARE(errorOf(f.send(type(QStringLiteral("fill"), {{QStringLiteral("handle"), handle}}))), notPaired);
        QCOMPARE(errorOf(f.send(type(QStringLiteral("unlock"), {}))), notPaired);
        QCOMPARE(errorOf(f.send(type(QStringLiteral("status"), {}))), QStringLiteral("no error"));
        QCOMPARE(errorOf(f.send(type(QStringLiteral("launch"), {}))), QStringLiteral("no error"));
    }
    QVERIFY(f.prompt.asked.isEmpty() && f.shown == 0);
    // Forgetting the browser ends its access at once.
    QString error;
    const auto id = QUuid(f.store->browserAccess().value(QStringLiteral("browsers")).toArray().first().toObject()
                              .value(QStringLiteral("id")).toString());
    QVERIFY(f.store->saveBrowserAccess(withoutBrowser(f.store->browserAccess(), id), error));
    QCOMPARE(errorOf(f.fill(handle)), QStringLiteral("notPaired"));
}

void TestBrowserBroker::tellsItsStatus()
{
    Fixture f;
    auto reply = f.send(Fixture::request(QStringLiteral("status")));
    QCOMPARE(reply.value(QStringLiteral("state")).toString(), QStringLiteral("unlocked"));
    QCOMPARE(reply.value(QStringLiteral("paired")).toBool(), true);
    reply = f.send({{QStringLiteral("type"), QStringLiteral("status")}});
    QCOMPARE(reply.value(QStringLiteral("paired")), QJsonValue(false));
    // The window locks; the browser's use goes on.
    f.lockWindow();
    reply = f.send(Fixture::request(QStringLiteral("status")));
    QCOMPARE(reply.value(QStringLiteral("state")).toString(), QStringLiteral("unlocked"));
    f.session.lockAll();
    reply = f.send(Fixture::request(QStringLiteral("status")));
    QCOMPARE(reply.value(QStringLiteral("state")).toString(), QStringLiteral("locked"));
    QVERIFY(!reply.contains(QStringLiteral("paired")));
    QCOMPARE(errorOf(f.send(Fixture::request(QStringLiteral("find"), {{QStringLiteral("origin"), Origin},
                                                                       {QStringLiteral("tab"), 1}}))),
             QStringLiteral("locked"));
}

void TestBrowserBroker::pairsWithTheMasterPassword()
{
    Fixture f;
    f.hello.hasKey = false;
    const QJsonObject pair{{QStringLiteral("type"), QStringLiteral("pair")}, {QStringLiteral("browser"), QStringLiteral("Edge")}};
    const auto browsers = [&f] { return f.store->browserAccess().value(QStringLiteral("browsers")).toArray(); };
    QCOMPARE(errorOf(f.send(pair)), QStringLiteral("cancelled"));
    QCOMPARE(f.prompt.asked, QStringList{QStringLiteral("master")});
    QCOMPARE(f.prompt.lastReason,
             QStringLiteral("Connect Edge to Vaultwerk? Only continue if you just clicked Connect in the browser.\n"
                            "While Vaultwerk is unlocked, this browser can then see your user names for a site and save "
                            "new logins without asking you. Filling a password or replacing a saved one needs your "
                            "approval each time."));
    QCOMPARE(browsers().size(), 1);

    f.prompt.answers = {Pin, QStringLiteral("dummy-wrong-password"), Password};
    f.prompt.asked.clear();
    f.prompt.problems.clear();
    const auto reply = f.send(pair);
    QCOMPARE(f.prompt.asked, (QStringList{QStringLiteral("master"), QStringLiteral("master"), QStringLiteral("master"),
                                          QStringLiteral("hello")}));
    QVERIFY(f.prompt.problems.first().isEmpty() && !f.prompt.problems.at(1).isEmpty());
    const auto token = reply.value(QStringLiteral("token")).toString();
    QCOMPARE(QByteArray::fromBase64(token.toLatin1()).size(), 32);
    QCOMPARE(browsers().size(), 2);
    // Later fills need the Windows Hello key this made.
    QVERIFY(f.hello.hasKey);
    const auto status = f.send({{QStringLiteral("type"), QStringLiteral("status")}, {QStringLiteral("token"), token}});
    QVERIFY(status.value(QStringLiteral("paired")).toBool());

    f.prompt.answers = {Password};
    f.hello.cancel = true;
    QCOMPARE(errorOf(f.send(pair)), QStringLiteral("cancelled"));
    f.hello.cancel = false;
    // Another failure is no reason not to pair: a fill then asks for the master password.
    f.hello.failure = QStringLiteral("dummy failure");
    f.prompt.answers = {Password};
    QCOMPARE(errorOf(f.send(pair)), QStringLiteral("no error"));
    QCOMPARE(browsers().size(), 3);
    f.hello.failure.clear();
    f.prompt.answers = {Password};
    f.prompt.onAsk = [&f] { f.session.lockAll(); };
    QCOMPARE(errorOf(f.send(pair)), QStringLiteral("locked"));
    f.prompt.answers = {Password};
    QCOMPARE(errorOf(f.send(pair)), QStringLiteral("locked"));
    QString error;
    QVERIFY(f.store->open(Password, false, error));
    QCOMPARE(browsers().size(), 3);
    f.session.windowUnlocked(f.store.get());
    f.session.windowBusy = [] { return true; };
    QCOMPARE(errorOf(f.send(pair)), QStringLiteral("busy"));
}

void TestBrowserBroker::listsLoginsOfTheSite()
{
    Fixture f;
    const auto seedValue = QStringLiteral("dummy seed value");
    f.add(QStringLiteral("A shop"), QStringLiteral("https://shop.example.com/login"), QStringLiteral("shopper"), Value);
    const auto id = f.add(QStringLiteral("Z login"), Origin, QStringLiteral("user"), Value);
    f.add(QStringLiteral("Elsewhere"), QStringLiteral("https://example.org"), QStringLiteral("other"), Value);
    f.add(QStringLiteral("Look-alike"), QStringLiteral("https://login.example.com.evil.test"), QStringLiteral("other"), Value);
    CatalogRecord seed;
    seed.id = QUuid::createUuid();
    seed.name = QStringLiteral("Seed");
    seed.type = TypeName::OtpSeed;
    seed.linkedId = id;
    seed.consoleUrl = Origin;
    f.addValue(seed, seedValue);
    CatalogRecord empty;
    empty.name = QStringLiteral("No password");
    empty.type = TypeName::Password;
    empty.isAccount = true;
    empty.consoleUrl = Origin;
    QString error;
    QVERIFY(f.store->saveRecord(empty, error));

    const auto accounts = f.find();
    QCOMPARE(accounts.size(), 2);
    const auto first = accounts.at(0).toObject();
    QCOMPARE(first.value(QStringLiteral("name")).toString(), QStringLiteral("Z login"));
    QCOMPARE(first.value(QStringLiteral("username")).toString(), QStringLiteral("user"));
    QCOMPARE(first.value(QStringLiteral("host")).toString(), QStringLiteral("login.example.com"));
    QCOMPARE(first.value(QStringLiteral("sameHost")), QJsonValue(true));
    QCOMPARE(first.value(QStringLiteral("hasCode")), QJsonValue(true));
    const auto second = accounts.at(1).toObject();
    QCOMPARE(second.value(QStringLiteral("name")).toString(), QStringLiteral("A shop"));
    QCOMPARE(second.value(QStringLiteral("host")).toString(), QStringLiteral("shop.example.com"));
    QCOMPARE(second.value(QStringLiteral("sameHost")), QJsonValue(false));
    QCOMPARE(second.value(QStringLiteral("hasCode")), QJsonValue(false));
    QVERIFY(first.value(QStringLiteral("handle")).toString() != second.value(QStringLiteral("handle")).toString());
    const auto sent = QJsonDocument(accounts).toJson();
    QVERIFY(!sent.contains(Value.toUtf8()) && !sent.contains(seedValue.toUtf8())
            && !sent.contains(id.toByteArray(QUuid::WithoutBraces)));
    QVERIFY(f.find(QStringLiteral("https://unknown.test")).isEmpty());
    QVERIFY(f.prompt.asked.isEmpty());

    // Behind a locked window too.
    f.lockWindow();
    QCOMPARE(f.find().size(), 2);
}

void TestBrowserBroker::fillsAfterPinAndHello()
{
    Fixture f;
    f.add(Example, Origin, QStringLiteral("user"), Value);
    f.add(QStringLiteral("Other host"), QStringLiteral("https://shop.example.com"), QStringLiteral("shopper"),
          QStringLiteral("dummy other value"));
    f.prompt.answers = {Pin};
    auto reply = f.fill(f.handleFor(Example));
    QCOMPARE(errorOf(reply), QStringLiteral("no error"));
    QCOMPARE(reply.value(QStringLiteral("username")).toString(), QStringLiteral("user"));
    QCOMPARE(reply.value(QStringLiteral("password")).toString(), Value);
    QCOMPARE(f.prompt.asked, (QStringList{QStringLiteral("pin"), QStringLiteral("hello")}));
    QCOMPARE(f.prompt.last.site, QStringLiteral("login.example.com"));
    QCOMPARE(f.prompt.last.storedSite, QStringLiteral("login.example.com"));
    QCOMPARE(f.prompt.last.account, QStringLiteral("user"));
    QVERIFY(!f.prompt.last.needsOwnPassword);

    // Every fill is approved on its own, also behind a locked window.
    f.lockWindow();
    f.prompt.answers = {Pin};
    f.prompt.asked.clear();
    reply = f.fill(f.handleFor(QStringLiteral("Other host")));
    QCOMPARE(reply.value(QStringLiteral("password")).toString(), QStringLiteral("dummy other value"));
    QCOMPARE(f.prompt.asked, (QStringList{QStringLiteral("pin"), QStringLiteral("hello")}));
    QCOMPARE(f.prompt.last.storedSite, QStringLiteral("shop.example.com"));
    QVERIFY(f.session.held()->isSealed());

    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("cancelled"));
}

void TestBrowserBroker::usesAHandleOnce()
{
    Fixture f;
    const auto id = f.add(Example, Origin, QStringLiteral("user"), Value);
    const auto expired = QStringLiteral("expired");
    auto handle = f.handleFor(Example);
    // Another client can neither use it nor use it up.
    QCOMPARE(errorOf(f.fill(handle, 2)), expired);
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.fill(handle)), QStringLiteral("no error"));
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.fill(handle)), expired);
    QCOMPARE(errorOf(f.fill(QStringLiteral("made up"))), expired);

    // Also after a cancelled approval.
    handle = f.handleFor(Example);
    f.prompt.answers.clear();
    QCOMPARE(errorOf(f.fill(handle)), QStringLiteral("cancelled"));
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.fill(handle)), expired);

    f.broker.handleMs = 1;
    handle = f.handleFor(Example);
    QTest::qWait(20);
    QCOMPARE(errorOf(f.fill(handle)), expired);
    f.broker.handleMs = 60000;

    // A newer list for the tab, a client that left, and a lock each end it.
    handle = f.handleFor(Example);
    f.find();
    QCOMPARE(errorOf(f.fill(handle)), expired);
    handle = f.handleFor(Example);
    f.find(Origin, 1, 8);
    f.broker.clientLeft(2);
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.fill(handle)), QStringLiteral("no error"));
    handle = f.handleFor(Example);
    f.broker.clientLeft(1);
    QCOMPARE(errorOf(f.fill(handle)), expired);

    // The login was moved to another site meanwhile.
    handle = f.handleFor(Example);
    QString error;
    auto record = f.store->records().first();
    QCOMPARE(record.id, id);
    record.consoleUrl = QStringLiteral("https://example.org");
    QVERIFY(f.store->saveRecord(record, error));
    f.prompt.asked.clear();
    QCOMPARE(errorOf(f.fill(handle)), expired);
    record.consoleUrl = Origin;
    QVERIFY(f.store->saveRecord(record, error));
    handle = f.handleFor(Example);
    f.session.lockAll();
    QCOMPARE(errorOf(f.fill(handle)), QStringLiteral("locked"));
    QVERIFY(f.store->open(Password, false, error));
    f.session.windowUnlocked(f.store.get());
    QCOMPARE(errorOf(f.fill(handle)), expired);
    QVERIFY(f.prompt.asked.isEmpty());
}

void TestBrowserBroker::countsWrongPins()
{
    Fixture f;
    f.add(Example, Origin, QStringLiteral("user"), Value);
    f.prompt.answers = {WrongPin, WrongPin, Pin};
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("no error"));
    // The right one started the count again.
    f.prompt.problems.clear();
    f.prompt.answers = {WrongPin, WrongPin, Pin};
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("no error"));
    QVERIFY(f.session.store());
    QCOMPARE(f.prompt.problems.first(), QString());

    // Cancelling and another browser do not.
    f.prompt.answers = {WrongPin};
    f.prompt.asked.clear();
    f.hello.prompts = 0;
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("cancelled"));
    // The first prompt of the next request tells of them, whoever asks: someone else may have tried.
    f.prompt.problems.clear();
    f.prompt.answers = {WrongPin};
    const auto other = f.find(Origin, 2).first().toObject().value(QStringLiteral("handle")).toString();
    QCOMPARE(errorOf(f.fill(other, 2)), QStringLiteral("cancelled"));
    QCOMPARE(f.prompt.problems.first(), QStringLiteral("1 wrong PIN was entered since the last right one."));
    f.prompt.problems.clear();
    f.prompt.answers = {WrongPin, Pin};
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("locked"));
    QCOMPARE(f.prompt.problems, QStringList{QStringLiteral("2 wrong PINs were entered since the last right one. "
                                                           "One more wrong PIN locks the vault.")});
    QCOMPARE(f.prompt.answers.size(), 1);
    QCOMPARE(f.hello.prompts, 0);
    QVERIFY(!f.session.store() && !f.session.held() && !f.session.windowOpen() && !f.store->isOpen());

    // The lock gives three new tries, but is no right PIN.
    QString error;
    QVERIFY(f.store->open(Password, false, error));
    f.session.windowUnlocked(f.store.get());
    f.prompt.problems.clear();
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("no error"));
    QCOMPARE(f.prompt.problems, QStringList{QStringLiteral("3 wrong PINs were entered since the last right one.")});
    f.prompt.problems.clear();
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("no error"));
    QCOMPARE(f.prompt.problems, QStringList{QString()});
}

void TestBrowserBroker::needsHelloOrTheMasterPassword()
{
    Fixture f;
    f.add(Example, QStringLiteral("https://shop.example.com"), QStringLiteral("user"), Value);
    f.hello.cancel = true;
    f.prompt.answers = {Pin};
    f.prompt.asked.clear();
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("cancelled"));
    QCOMPARE(f.prompt.asked, (QStringList{QStringLiteral("pin"), QStringLiteral("hello")}));
    f.hello.cancel = false;

    // Paired before Windows Hello was set up, or it was reset: the first fill makes the key.
    f.hello.hasKey = false;
    f.prompt.answers = {Pin};
    QCOMPARE(f.fill(f.handleFor(Example)).value(QStringLiteral("password")).toString(), Value);
    QVERIFY(f.hello.hasKey);
    // It works no more for another reason: the master password instead, with that reason.
    f.hello.failure = QStringLiteral("dummy failure");
    f.prompt.asked.clear();
    f.prompt.answers = {Pin, Password};
    QCOMPARE(f.fill(f.handleFor(Example)).value(QStringLiteral("password")).toString(), Value);
    QCOMPARE(f.prompt.asked, (QStringList{QStringLiteral("pin"), QStringLiteral("hello"), QStringLiteral("master")}));
    QVERIFY(f.prompt.lastReason.contains(f.hello.failure) && f.prompt.lastReason.contains(Example));
    f.hello.failure.clear();

    f.hello.reason = QStringLiteral("not set up");
    f.prompt.asked.clear();
    f.prompt.answers = {Pin, Password};
    const auto reply = f.fill(f.handleFor(Example));
    QCOMPARE(reply.value(QStringLiteral("password")).toString(), Value);
    QCOMPARE(f.prompt.asked, (QStringList{QStringLiteral("master"), QStringLiteral("master")}));
    // It says as much as the PIN prompt does.
    for (const auto* part : {"login.example.com", "shop.example.com", "user"}) {
        QVERIFY(f.prompt.lastReason.contains(QString::fromLatin1(part)));
    }
    f.prompt.answers = {QStringLiteral("dummy-wrong-password")};
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("cancelled"));
    // The vault behind a locked window knows its password too.
    f.lockWindow();
    f.prompt.answers = {QStringLiteral("dummy-wrong-password"), Password};
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("no error"));
    QVERIFY(f.prompt.answers.isEmpty());
}

void TestBrowserBroker::asksForTheOwnPassword()
{
    Fixture f;
    f.add(Example, Origin, QStringLiteral("user"), Value, true);
    f.prompt.answers = {Pin, Password, OwnPassword};
    const auto reply = f.fill(f.handleFor(Example));
    QCOMPARE(reply.value(QStringLiteral("password")).toString(), Value);
    QCOMPARE(f.prompt.asked, (QStringList{QStringLiteral("pin"), QStringLiteral("hello"), QStringLiteral("own"),
                                          QStringLiteral("own")}));
    QVERIFY(f.prompt.last.needsOwnPassword);
    QVERIFY(!f.prompt.problems.last().isEmpty());
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("cancelled"));
}

void TestBrowserBroker::stopsWhenLocked()
{
    Fixture f;
    f.add(Example, Origin, QStringLiteral("user"), Value);
    f.add(QStringLiteral("Own"), Origin, QStringLiteral("own"), Value, true);
    const auto locked = QStringLiteral("locked");
    const auto reopen = [&f] {
        QString error;
        if (!f.store->open(Password, false, error)) {
            qFatal("Reopening failed: %s", qPrintable(error));
        }
        f.session.windowUnlocked(f.store.get());
    };
    const auto lock = [&f] { f.session.lockAll(); };

    // During the PIN: the prompt closes as well.
    auto handle = f.handleFor(Example);
    f.prompt.answers = {Pin};
    f.prompt.onAsk = lock;
    QCOMPARE(errorOf(f.fill(handle)), locked);
    QVERIFY(f.prompt.dismissals > 0);
    QVERIFY(!f.store->isOpen());
    reopen();

    // During Windows Hello, which then succeeds.
    handle = f.handleFor(Example);
    f.prompt.answers = {Pin};
    f.onHello = lock;
    QCOMPARE(errorOf(f.fill(handle)), locked);
    reopen();

    // During the read.
    handle = f.handleFor(Example);
    f.prompt.answers = {Pin};
    f.onHello = [&f, lock] { QTimer::singleShot(0, &f.context, lock); };
    QCOMPARE(errorOf(f.fill(handle)), locked);
    QVERIFY(!f.store->isOpen());
    reopen();

    // During the item's own password, and while that is read.
    for (const bool reading : {false, true}) {
        handle = f.handleFor(QStringLiteral("Own"));
        f.prompt.answers = {Pin, OwnPassword};
        f.onHello = [&f, lock, reading] {
            f.prompt.onAsk = [&f, lock, reading] {
                if (reading) {
                    QTimer::singleShot(0, &f.context, lock);
                } else {
                    lock();
                }
            };
        };
        QCOMPARE(errorOf(f.fill(handle)), locked);
        reopen();
    }

    // The window locking alone also ends an approval, but not the browser's use.
    handle = f.handleFor(Example);
    f.prompt.answers = {Pin};
    f.prompt.onAsk = [&f] { f.lockWindow(); };
    QCOMPARE(errorOf(f.fill(handle)), locked);
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("no error"));
}

namespace
{
// Whether `reply` holds the code of Seed that is valid now, and nothing else of it.
bool isCurrentCode(const QJsonObject& reply)
{
    const auto now = QDateTime::currentSecsSinceEpoch();
    // The step can end between the reply and this.
    for (const auto at : {now, now - 5}) {
        const auto codes = Authenticator::websiteCodes(Seed, at);
        if (codes.size() == 1 && reply.value(QStringLiteral("code")).toString() == codes.first().code
            && reply.value(QStringLiteral("validUntil")).toInteger() == codes.first().validUntil) {
            return reply.size() == 5 && !QJsonDocument(reply).toJson().contains(Seed.toUtf8());
        }
    }
    return false;
}
} // namespace

void TestBrowserBroker::givesACodeAfterAFill()
{
    Fixture f;
    const auto id = f.add(Example, Origin, QStringLiteral("user"), Value);
    f.add(QStringLiteral("Without"), Origin, QStringLiteral("other"), Value);
    f.addSeed(id, Seed);
    f.prompt.answers = {Pin};
    QVERIFY(!f.fill(f.handleFor(QStringLiteral("Without"))).contains(QStringLiteral("codeHandle")));

    f.prompt.answers = {Pin};
    const auto filled = f.fill(f.handleFor(Example));
    const auto handle = filled.value(QStringLiteral("codeHandle")).toString();
    QVERIFY(!handle.isEmpty());
    QVERIFY(!QJsonDocument(filled).toJson().contains(Seed.toUtf8()));
    f.prompt.asked.clear();
    // It is for the code alone.
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.fill(handle)), QStringLiteral("expired"));
    QVERIFY(isCurrentCode(f.code(handle)));
    QVERIFY(f.prompt.asked.isEmpty());
    // Once.
    QCOMPARE(errorOf(f.code(handle)), QStringLiteral("expired"));

    // Behind a locked window too, with the key sealed again after it.
    const auto second = f.filledCodeHandle(Example);
    f.lockWindow();
    QVERIFY(isCurrentCode(f.code(second)));
    QVERIFY(f.prompt.asked.isEmpty());
    QVERIFY(f.session.held()->isSealed());
}

void TestBrowserBroker::bindsACodeToItsFill()
{
    Fixture f;
    const auto id = f.add(Example, Origin, QStringLiteral("user"), Value);
    const auto seed = f.addSeed(id, Seed);
    const auto expired = QStringLiteral("expired");
    auto handle = f.filledCodeHandle(Example);
    // Another browser can neither use it nor use it up.
    QCOMPARE(errorOf(f.code(handle, Origin, 7, 2)), expired);
    QVERIFY(isCurrentCode(f.code(handle)));
    QCOMPARE(errorOf(f.code(f.filledCodeHandle(Example), Origin, 8)), expired);
    QCOMPARE(errorOf(f.code(f.filledCodeHandle(Example), QStringLiteral("https://shop.example.com"))), expired);
    QCOMPARE(errorOf(f.code(f.filledCodeHandle(Example), QStringLiteral("https://login.example.com:8443"))), expired);
    // The browser closed, or the login was moved to another site.
    handle = f.filledCodeHandle(Example);
    f.broker.clientLeft(1);
    QCOMPARE(errorOf(f.code(handle)), expired);
    handle = f.filledCodeHandle(Example);
    QString error;
    auto record = f.record(id);
    record.consoleUrl = QStringLiteral("https://example.org");
    QVERIFY(f.store->saveRecord(record, error));
    QCOMPARE(errorOf(f.code(handle)), expired);
    record.consoleUrl = Origin;
    QVERIFY(f.store->saveRecord(record, error));
    // The 2FA item was unlinked.
    handle = f.filledCodeHandle(Example);
    record = f.record(seed);
    record.linkedId = {};
    QVERIFY(f.store->saveRecord(record, error));
    QCOMPARE(errorOf(f.code(handle)), expired);
    QVERIFY(f.prompt.asked.isEmpty());

    for (const auto& [field, value] : QList<std::pair<QString, QJsonValue>>{{QStringLiteral("handle"), QString()},
                                                                         {QStringLiteral("tab"), QStringLiteral("7")},
                                                                         {QStringLiteral("tab"), QJsonValue::Undefined},
                                                                         {QStringLiteral("origin"), QJsonValue::Undefined}}) {
        auto request = Fixture::request(QStringLiteral("code"), {{QStringLiteral("handle"), QStringLiteral("x")},
                                                                {QStringLiteral("origin"), Origin},
                                                                {QStringLiteral("tab"), 7}});
        request.insert(field, value);
        QCOMPARE(errorOf(f.send(request)), QStringLiteral("badRequest"));
    }
}

void TestBrowserBroker::approvesACodeOnItsOwn()
{
    Fixture f;
    const auto id = f.add(Example, Origin, QStringLiteral("user"), Value);
    f.add(QStringLiteral("Without"), Origin, QStringLiteral("other"), Value);
    f.addSeed(id, Seed);
    const QStringList both{QStringLiteral("pin"), QStringLiteral("hello")};
    // The minute since the fill is over.
    f.broker.codeMs = 1;
    auto handle = f.filledCodeHandle(Example);
    QTest::qWait(20);
    f.prompt.answers = {WrongPin, Pin};
    QVERIFY(isCurrentCode(f.code(handle)));
    QCOMPARE(f.prompt.asked, QStringList{QStringLiteral("pin")} + both);
    QCOMPARE(f.prompt.last.name, Example);
    QCOMPARE(f.prompt.last.seed, SeedName);
    f.broker.codeMs = 60000;

    // Without a fill before, for a site that asks for the code alone.
    f.prompt.asked.clear();
    f.prompt.answers = {Pin};
    QVERIFY(isCurrentCode(f.code(f.handleFor(Example))));
    QCOMPARE(f.prompt.asked, both);
    f.prompt.answers.clear();
    QCOMPARE(errorOf(f.code(f.handleFor(Example))), QStringLiteral("cancelled"));
    f.prompt.asked.clear();
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.code(f.handleFor(QStringLiteral("Without")))), QStringLiteral("expired"));
    QVERIFY(f.prompt.asked.isEmpty());

    f.hello.reason = QStringLiteral("not set up");
    f.prompt.answers = {Password};
    QVERIFY(isCurrentCode(f.code(f.handleFor(Example))));
    QVERIFY(f.prompt.lastReason.contains(QStringLiteral("2FA")) && f.prompt.lastReason.contains(Example));
    f.hello.reason.clear();

    // It lives no longer than any other handle.
    f.broker.handleMs = 1;
    handle = f.filledCodeHandle(Example);
    QTest::qWait(20);
    QCOMPARE(errorOf(f.code(handle)), QStringLiteral("expired"));
}

void TestBrowserBroker::asksForTheOwnPasswordOfASeed()
{
    Fixture f;
    const auto id = f.add(Example, Origin, QStringLiteral("user"), Value);
    f.addSeed(id, Seed, true);
    // The approval of the fill does not open it.
    auto handle = f.filledCodeHandle(Example);
    f.prompt.answers = {Password, OwnPassword};
    QVERIFY(isCurrentCode(f.code(handle)));
    QCOMPARE(f.prompt.asked, (QStringList{QStringLiteral("own"), QStringLiteral("own")}));
    QCOMPARE(f.prompt.last.seed, SeedName);
    QVERIFY(!f.prompt.problems.last().isEmpty());
    QCOMPARE(errorOf(f.code(f.filledCodeHandle(Example))), QStringLiteral("cancelled"));
}

void TestBrowserBroker::stopsACodeWhenLocked()
{
    Fixture f;
    const auto id = f.add(Example, Origin, QStringLiteral("user"), Value);
    f.addSeed(id, Seed);
    const auto reopen = [&f] {
        QString error;
        QVERIFY(f.store->open(Password, false, error));
        f.session.windowUnlocked(f.store.get());
    };
    auto handle = f.filledCodeHandle(Example);
    f.session.lockAll();
    QCOMPARE(errorOf(f.code(handle)), QStringLiteral("locked"));
    reopen();
    QCOMPARE(errorOf(f.code(handle)), QStringLiteral("expired"));

    // During the read.
    handle = f.filledCodeHandle(Example);
    QTimer::singleShot(0, &f.context, [&f] { f.session.lockAll(); });
    QCOMPARE(errorOf(f.code(handle)), QStringLiteral("locked"));
    reopen();

    // The other request waits its turn, and keeps its handle.
    handle = f.filledCodeHandle(Example);
    const auto other = f.find(Origin, 2).first().toObject().value(QStringLiteral("handle")).toString();
    QString during;
    f.prompt.answers = {Pin};
    f.prompt.onAsk = [&] { during = errorOf(f.code(handle)); };
    QCOMPARE(errorOf(f.fill(other, 2)), QStringLiteral("no error"));
    QCOMPARE(during, QStringLiteral("busy"));
    QVERIFY(isCurrentCode(f.code(handle)));
}

void TestBrowserBroker::generatesAPassword()
{
    Fixture f;
    const auto generate = Fixture::request(QStringLiteral("generate"));
    const auto one = f.send(generate).value(QStringLiteral("password")).toString();
    QCOMPARE(one.size(), 20);
    for (const auto* kind : {"[a-z]", "[A-Z]", "[0-9]", "[^a-zA-Z0-9]"}) {
        QVERIFY(one.contains(QRegularExpression(QString::fromLatin1(kind))));
    }
    QVERIFY(f.send(generate).value(QStringLiteral("password")).toString() != one);
    // A field that takes fewer characters gets fewer, of the same kinds.
    const auto sized = [](const QJsonValue& length) {
        return Fixture::request(QStringLiteral("generate"), {{QStringLiteral("maxLength"), length}});
    };
    for (const auto& [most, size] : {std::pair{12, 12}, {16, 16}, {20, 20}, {64, 20}, {1000000, 20}}) {
        const auto password = f.send(sized(most)).value(QStringLiteral("password")).toString();
        QCOMPARE(password.size(), size);
        for (const auto* kind : {"[a-z]", "[A-Z]", "[0-9]", "[^a-zA-Z0-9]"}) {
            QVERIFY(password.contains(QRegularExpression(QString::fromLatin1(kind))));
        }
    }
    QCOMPARE(errorOf(f.send(sized(11))), QStringLiteral("tooShort"));
    QCOMPARE(errorOf(f.send(sized(0))), QStringLiteral("tooShort"));
    for (const auto& bad : {QJsonValue(-1), QJsonValue(16.5), QJsonValue(QStringLiteral("16")), QJsonValue()}) {
        QCOMPARE(errorOf(f.send(sized(bad))), QStringLiteral("badRequest"));
    }
    QVERIFY(f.prompt.asked.isEmpty());
    QCOMPARE(errorOf(f.send(Fixture::request(QStringLiteral("generate"), {{QStringLiteral("token"), QStringLiteral("eHh4")}}))),
             QStringLiteral("notPaired"));
    f.session.lockAll();
    QCOMPARE(errorOf(f.send(generate)), QStringLiteral("locked"));
}

void TestBrowserBroker::unlocksThroughTheWindow()
{
    Fixture f;
    const auto unlock = Fixture::request(QStringLiteral("unlock"));
    QCOMPARE(errorOf(f.send(unlock)), QStringLiteral("no error"));
    QCOMPARE(f.shown, 0);
    f.session.lockAll();
    QCOMPARE(errorOf(f.send(unlock)), QStringLiteral("no error"));
    QCOMPARE(f.shown, 1);
    QVERIFY(f.prompt.asked.isEmpty());
    QVERIFY(!f.session.store());

    // The window is open, but the browser's time is over.
    QString error;
    QVERIFY(f.store->open(Password, false, error));
    f.session.limitMs = 1;
    f.session.windowUnlocked(f.store.get());
    QTRY_VERIFY(!f.session.store());
    f.session.limitMs = 60 * 60 * 1000;
    QCOMPARE(errorOf(f.send(Fixture::request(QStringLiteral("unlock"), {{QStringLiteral("token"), QStringLiteral("eHh4")}}))),
             QStringLiteral("notPaired"));
    QCOMPARE(errorOf(f.send(unlock)), QStringLiteral("cancelled"));
    f.prompt.answers = {QStringLiteral("dummy-wrong-password"), Password};
    QCOMPARE(errorOf(f.send(unlock)), QStringLiteral("no error"));
    QCOMPARE(f.prompt.asked, (QStringList{QStringLiteral("master"), QStringLiteral("master"), QStringLiteral("master")}));
    QCOMPARE(f.session.store(), f.store.get());
    QCOMPARE(f.shown, 1);
}

void TestBrowserBroker::approvesOneRequestAtATime()
{
    Fixture f;
    f.add(Example, Origin, QStringLiteral("user"), Value);
    auto handle = f.handleFor(Example);
    const auto second = f.find(Origin, 2).first().toObject().value(QStringLiteral("handle")).toString();
    f.prompt.answers = {Pin};
    QString during;
    QString pairing;
    int listed = 0;
    f.prompt.onAsk = [&] {
        during = errorOf(f.fill(second, 2));
        pairing = errorOf(f.send({{QStringLiteral("type"), QStringLiteral("pair")},
                                  {QStringLiteral("browser"), QStringLiteral("Edge")}}, 2));
        // What needs no approval still works.
        listed = f.find(Origin, 2, 9).size();
        f.broker.clientLeft(3);
    };
    QCOMPARE(errorOf(f.fill(handle)), QStringLiteral("no error"));
    QCOMPARE(during, QStringLiteral("busy"));
    QCOMPARE(pairing, QStringLiteral("busy"));
    QCOMPARE(listed, 1);
    // A refused request keeps its handle.
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.fill(second, 2)), QStringLiteral("no error"));

    // The browser closes while the prompt is open, or during Windows Hello.
    handle = f.handleFor(Example);
    f.prompt.answers = {Pin};
    f.prompt.dismissals = 0;
    f.prompt.onAsk = [&f] { f.broker.clientLeft(1); };
    QCOMPARE(errorOf(f.fill(handle)), QStringLiteral("cancelled"));
    QCOMPARE(f.prompt.dismissals, 1);
    handle = f.handleFor(Example);
    f.prompt.answers = {Pin};
    f.onHello = [&f] { f.broker.clientLeft(1); };
    QCOMPARE(errorOf(f.fill(handle)), QStringLiteral("cancelled"));
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("no error"));
}

void TestBrowserBroker::endsTheRequestOfARemovedBrowser()
{
    Fixture f;
    f.add(Example, Origin, QStringLiteral("user"), Value);
    QString error;
    const auto access = f.store->browserAccess();
    const auto change = [&](const QJsonObject& next) {
        QVERIFY2(f.store->saveBrowserAccess(next, error), qPrintable(error));
        f.session.notifyAccessChanged();
    };
    const auto remove = [&] { change(withoutBrowser(access, pairedBrowsers(access).first().id)); };

    // During the prompt, which closes, and during Windows Hello, which can't be closed.
    f.prompt.answers = {Pin};
    f.prompt.onAsk = remove;
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("notPaired"));
    QCOMPARE(f.prompt.dismissals, 1);
    change(access);
    f.prompt.answers = {Pin};
    f.onHello = remove;
    auto reply = f.fill(f.handleFor(Example));
    QCOMPARE(errorOf(reply), QStringLiteral("notPaired"));
    QVERIFY(!reply.contains(QStringLiteral("password")));
    // A save that waits for its approval writes nothing, and neither does one that is being written.
    change(access);
    f.prompt.answers = {Pin};
    f.prompt.onAsk = remove;
    QCOMPARE(errorOf(f.send(saveOf(QStringLiteral("user"), QStringLiteral("dummy new value")))), QStringLiteral("notPaired"));
    change(access);
    const auto before = f.store->records().size();
    QTimer::singleShot(0, &f.context, remove);
    QCOMPARE(errorOf(f.send(saveOf(QStringLiteral("someone"), QStringLiteral("dummy new value"), QStringLiteral("https://new.test")))),
             QStringLiteral("notPaired"));
    QCOMPARE(f.store->records().size(), before);
    // The same for an item with its own password, whose new file goes away again.
    change(access);
    const auto own = f.add(QStringLiteral("Own"), QStringLiteral("https://own.test"), QStringLiteral("own"), Value, true);
    const auto files = [&f] { return f.store->payloadDirectory().entryList({QStringLiteral("*.kdbx")}, QDir::Files).size(); };
    const auto filesBefore = files();
    QTimer timer;
    QObject::connect(&timer, &QTimer::timeout, &f.context, [&] {
        if (files() > filesBefore) {
            timer.stop();
            remove();
        }
    });
    f.prompt.answers = {Pin, OwnPassword};
    f.prompt.onAsk = [&timer] { timer.start(0); };
    QCOMPARE(errorOf(f.send(saveOf(QStringLiteral("own"), QStringLiteral("dummy new value"), QStringLiteral("https://own.test")))),
             QStringLiteral("notPaired"));
    QVERIFY(!timer.isActive());
    QCOMPARE(f.storedOwn(own), Value);
    QCOMPARE(files(), filesBefore);

    // Another change leaves a request alone.
    change(access);
    f.prompt.answers = {Pin};
    f.prompt.dismissals = 0;
    f.prompt.onAsk = [&] { change(withNever(access, QStringLiteral("other.test"), true)); };
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("no error"));
    QCOMPARE(f.prompt.dismissals, 0);

    // The Settings page is told what a browser changes.
    int told = 0;
    QObject::connect(&f.session, &VaultSession::accessChanged, &f.context, [&told] { ++told; });
    QCOMPARE(errorOf(f.send(Fixture::request(QStringLiteral("never"), {{QStringLiteral("origin"), Origin}}))),
             QStringLiteral("no error"));
    QCOMPARE(told, 1);
    f.prompt.answers = {Password};
    QCOMPARE(errorOf(f.send({{QStringLiteral("type"), QStringLiteral("pair")},
                             {QStringLiteral("browser"), QStringLiteral("Edge")}})), QStringLiteral("no error"));
    QCOMPARE(told, 2);
}

void TestBrowserBroker::checksAPassword()
{
    Fixture f;
    const auto user = QStringLiteral("User@Example.com");
    f.add(QStringLiteral("Other host"), QStringLiteral("https://shop.example.com"), user, QStringLiteral("dummy shop value"));
    f.add(Example, Origin, user, Value);
    f.add(QStringLiteral("Own"), Origin, QStringLiteral("own"), Value, true);
    const auto wrong = QStringLiteral("dummy wrong value");
    QCOMPARE(resultOf(f.send(checkOf(user, Value))), QStringLiteral("same"));
    QCOMPARE(resultOf(f.send(checkOf(QStringLiteral(" user@example.COM"), Value))), QStringLiteral("same"));
    QCOMPARE(resultOf(f.send(checkOf(user, wrong))), QStringLiteral("changed"));
    QCOMPARE(resultOf(f.send(checkOf(user, Value.toUpper()))), QStringLiteral("changed"));
    QCOMPARE(resultOf(f.send(checkOf(QStringLiteral("someone else"), Value))), QStringLiteral("new"));
    QCOMPARE(resultOf(f.send(checkOf({}, Value, QStringLiteral("https://example.org")))), QStringLiteral("new"));
    QCOMPARE(resultOf(f.send(checkOf(user, Value, QStringLiteral("https://example.org")))), QStringLiteral("new"));
    // Another host of the domain is the same login.
    QCOMPARE(resultOf(f.send(checkOf(user, QStringLiteral("dummy shop value"), QStringLiteral("https://shop.example.com")))),
             QStringLiteral("same"));
    // Its own password is not asked for.
    QCOMPARE(resultOf(f.send(checkOf(QStringLiteral("own"), Value))), QStringLiteral("changed"));
    QVERIFY(f.prompt.asked.isEmpty());

    f.lockWindow();
    QCOMPARE(resultOf(f.send(checkOf(user, Value))), QStringLiteral("same"));
    QVERIFY(f.session.held()->isSealed());
    QTimer::singleShot(0, &f.context, [&f] { f.session.lockAll(); });
    QCOMPARE(resultOf(f.send(checkOf(user, Value))), QStringLiteral("(locked)"));

    const auto bad = QStringLiteral("(badRequest)");
    for (const auto& type : {QStringLiteral("check"), QStringLiteral("save")}) {
        QCOMPARE(resultOf(f.send(login(type, user, {}))), bad);
        QCOMPARE(resultOf(f.send(login(type, user, QString(4097, QLatin1Char('x'))))), bad);
        QCOMPARE(resultOf(f.send(login(type, user, Value, QStringLiteral("http://login.example.com")))), bad);
        QCOMPARE(resultOf(f.send(login(type, QString(1025, QLatin1Char('x')), Value))), bad);
        auto request = login(type, user, Value);
        request.remove(QStringLiteral("username"));
        QCOMPARE(resultOf(f.send(request)), bad);
        // Within the limits: only the lock stands in the way.
        QCOMPARE(resultOf(f.send(login(type, {}, QString(4096, QLatin1Char('x'))))), QStringLiteral("(locked)"));
    }
}

void TestBrowserBroker::limitsGuessing()
{
    Fixture f;
    f.add(Example, Origin, QStringLiteral("user"), Value);
    f.add(QStringLiteral("Other"), Origin, QStringLiteral("other"), Value);
    const auto guess = [&f](int number, const QString& username = QStringLiteral("user")) {
        return resultOf(f.send(checkOf(username, QStringLiteral("dummy guess %1").arg(number)), number % 2 + 1));
    };
    for (int i = 0; i < 5; ++i) {
        QCOMPARE(guess(i), QStringLiteral("changed"));
        // The right one neither counts nor starts the count again.
        QCOMPARE(resultOf(f.send(checkOf(QStringLiteral("user"), Value))),
                 i < 4 ? QStringLiteral("same") : QStringLiteral("(limit)"));
    }
    QCOMPARE(guess(6), QStringLiteral("(limit)"));
    QCOMPARE(guess(7, QStringLiteral("other")), QStringLiteral("changed"));
    // Locking the window alone is no unlock.
    f.lockWindow();
    QCOMPARE(guess(8), QStringLiteral("(limit)"));
    f.session.lockAll();
    QString error;
    QVERIFY(f.store->open(Password, false, error));
    f.session.windowUnlocked(f.store.get());
    QCOMPARE(resultOf(f.send(checkOf(QStringLiteral("user"), Value))), QStringLiteral("same"));

    // Several logins with one user name have the same number of guesses together as one has.
    f.add(QStringLiteral("Twin A"), Origin, QStringLiteral("twin"), Value);
    f.add(QStringLiteral("Twin B"), Origin, QStringLiteral("twin"), QStringLiteral("dummy twin value"));
    for (int i = 0; i < 5; ++i) {
        QCOMPARE(guess(i, QStringLiteral("twin")), QStringLiteral("choose"));
    }
    for (const auto& value : {QStringLiteral("dummy guess"), Value, QStringLiteral("dummy twin value")}) {
        QCOMPARE(resultOf(f.send(checkOf(QStringLiteral("twin"), value))), QStringLiteral("(limit)"));
    }

    // Only those of the last hour count.
    f.broker.guessMs = 1;
    for (int i = 0; i < 7; ++i) {
        QCOMPARE(guess(i), QStringLiteral("changed"));
        QTest::qWait(5);
    }
}

void TestBrowserBroker::remembersNever()
{
    Fixture f;
    f.add(Example, Origin, QStringLiteral("user"), Value);
    const auto never = Fixture::request(QStringLiteral("never"), {{QStringLiteral("origin"), Origin}});
    f.session.windowBusy = [] { return true; };
    QCOMPARE(errorOf(f.send(never)), QStringLiteral("busy"));
    f.session.windowBusy = {};
    QCOMPARE(resultOf(f.send(checkOf(QStringLiteral("user"), Value))), QStringLiteral("same"));
    QCOMPARE(errorOf(f.send(never)), QStringLiteral("no error"));
    QCOMPARE(resultOf(f.send(checkOf(QStringLiteral("user"), Value))), QStringLiteral("never"));
    QCOMPARE(resultOf(f.send(checkOf(QStringLiteral("user"), Value, QStringLiteral("https://shop.example.com")))),
             QStringLiteral("same"));
    QVERIFY(isNever(f.store->browserAccess(), QStringLiteral("login.example.com")));
    // Filling goes on.
    QCOMPARE(f.find().size(), 1);
    QCOMPARE(errorOf(f.send(Fixture::request(QStringLiteral("never"), {{QStringLiteral("origin"), QStringLiteral("http://x.test")}}))),
             QStringLiteral("badRequest"));
}

void TestBrowserBroker::savesANewLogin()
{
    Fixture f;
    int changes = 0;
    connect(&f.session, &VaultSession::recordsChanged, this, [&changes] { ++changes; });
    const auto password = QStringLiteral(" dummy new \u00e9 value ");
    // The very first value, so there is no shared vault yet.
    QCOMPARE(resultOf(f.send(saveOf(QStringLiteral(" new user "), password))), QStringLiteral("saved"));
    QVERIFY(f.prompt.asked.isEmpty());
    QCOMPARE(changes, 1);
    QCOMPARE(f.store->records().size(), 1);
    const auto record = f.store->records().first();
    QCOMPARE(record.name, QStringLiteral("login.example.com"));
    QCOMPARE(record.consoleUrl, Origin);
    QCOMPARE(record.username, QStringLiteral("new user"));
    QCOMPARE(record.type, TypeName::Password);
    QCOMPARE(record.protection, QStringLiteral("Standard"));
    QVERIFY(record.isAccount && record.hasPayload && record.payloadShared && !record.payloadFile);
    QCOMPARE(record.updated, QDate::currentDate().toString(Qt::ISODate));
    QCOMPARE(readSharedPassword(f.store->payloadDirectory(), f.store->sharedVault(), payloadForRecord(record).entryId,
                                f.store->keyFor(Password)).value_or(QString()),
             password);

    // Behind a locked window, and it can be filled at once.
    f.lockWindow();
    QCOMPARE(resultOf(f.send(saveOf(QStringLiteral("second"), Value, QStringLiteral("https://example.org:8443")))),
             QStringLiteral("saved"));
    QVERIFY(f.session.held()->isSealed());
    const auto offered = f.find(QStringLiteral("https://example.org:8443"));
    QCOMPARE(offered.size(), 1);
    QCOMPARE(offered.first().toObject().value(QStringLiteral("name")).toString(), QStringLiteral("example.org"));
    f.prompt.answers = {Pin};
    QCOMPARE(f.fill(offered.first().toObject().value(QStringLiteral("handle")).toString())
                 .value(QStringLiteral("password")).toString(),
             Value);
    // It is really in the file.
    f.session.lockAll();
    QString error;
    QVERIFY(f.store->open(Password, false, error));
    QCOMPARE(f.store->records().size(), 2);
}

void TestBrowserBroker::updatesAKnownLogin()
{
    Fixture f;
    f.add(QStringLiteral("Other host"), QStringLiteral("https://shop.example.com"), QStringLiteral("user"),
          QStringLiteral("dummy shop value"));
    const auto id = f.add(Example, Origin, QStringLiteral("User"), Value);
    const auto now = [&f, &id] {
        for (const auto& record : f.store->records()) {
            if (record.id == id) {
                return record;
            }
        }
        return CatalogRecord();
    };
    const auto stored = [&f, &now] {
        return readSharedPassword(f.store->payloadDirectory(), f.store->sharedVault(), payloadForRecord(now()).entryId,
                                  f.store->keyFor(Password)).value_or(QString());
    };
    const auto next = QStringLiteral("dummy next value");
    QCOMPARE(resultOf(f.send(saveOf(QStringLiteral("user"), next))), QStringLiteral("(cancelled)"));
    QCOMPARE(stored(), Value);
    QVERIFY(now().rotated.isEmpty());

    f.prompt.asked.clear();
    f.prompt.answers = {WrongPin, Pin};
    QCOMPARE(resultOf(f.send(saveOf(QStringLiteral("user"), next))), QStringLiteral("updated"));
    QCOMPARE(f.prompt.asked, (QStringList{QStringLiteral("pin"), QStringLiteral("pin")}));
    QVERIFY(f.prompt.last.update);
    QCOMPARE(f.prompt.last.storedSite, QStringLiteral("login.example.com"));
    QCOMPARE(f.prompt.last.name, Example);
    QCOMPARE(f.prompt.last.account, QStringLiteral("User"));
    QVERIFY(f.prompt.last.replaces);
    QCOMPARE(f.store->records().size(), 2);
    QCOMPARE(stored(), next);
    const auto today = QDate::currentDate().toString(Qt::ISODate);
    QCOMPARE(now().updated, today);
    QCOMPARE(now().rotated, today);
    QCOMPARE(now().name, Example);
    QCOMPARE(now().username, QStringLiteral("User"));
    auto previous = readSharedPrevious(f.store->payloadDirectory(), f.store->sharedVault(),
                                       payloadForRecord(now()).entryId, f.store->keyFor(Password));
    QVERIFY(previous && previous->size() == 1);
    QCOMPARE(previous->first().value, Value);
    QCOMPARE(resultOf(f.send(checkOf(QStringLiteral("user"), next))), QStringLiteral("same"));

    // Wrong PINs count together with those of fills.
    f.prompt.answers = {WrongPin, WrongPin};
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("cancelled"));
    f.prompt.answers = {WrongPin};
    QCOMPARE(resultOf(f.send(saveOf(QStringLiteral("user"), Value))), QStringLiteral("(locked)"));
    QVERIFY(!f.store->isOpen());
}

void TestBrowserBroker::updatesAnItemWithItsOwnPassword()
{
    Fixture f;
    f.add(QStringLiteral("Own"), Origin, QStringLiteral("own"), Value, true);
    const auto next = QStringLiteral("dummy next own value");
    const auto files = [&f] {
        return f.store->payloadDirectory().entryList({QStringLiteral("*.kdbx")}, QDir::Files);
    };
    const auto before = files();
    f.prompt.answers = {Pin, Password};
    QCOMPARE(resultOf(f.send(saveOf(QStringLiteral("own"), next))), QStringLiteral("(cancelled)"));
    QCOMPARE(files(), before);
    f.prompt.asked.clear();
    f.prompt.answers = {Pin, OwnPassword};
    QCOMPARE(resultOf(f.send(saveOf(QStringLiteral("own"), next))), QStringLiteral("updated"));
    QCOMPARE(f.prompt.asked, (QStringList{QStringLiteral("pin"), QStringLiteral("own")}));
    QCOMPARE(files().size(), before.size());
    const auto record = f.store->records().first();
    QVERIFY(!record.payloadShared);
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(OwnPassword));
    QCOMPARE(readPayloadPassword(f.store->payloadDirectory(), payloadForRecord(record), key, record.payloadDigest)
                 .value_or(QString()),
             next);
    const auto previous =
        readPayloadPrevious(f.store->payloadDirectory(), payloadForRecord(record), key, record.payloadDigest);
    QVERIFY(previous && previous->size() == 1 && previous->first().value == Value);
}

void TestBrowserBroker::savesOnlyWhenItCan()
{
    Fixture f;
    const auto id = f.add(Example, Origin, QStringLiteral("user"), Value);
    const auto next = QStringLiteral("dummy next value");
    const auto stored = [&f, &id] {
        return readSharedPassword(f.store->payloadDirectory(), f.store->sharedVault(), payloadForRecord(id).entryId,
                                  f.store->keyFor(Password)).value_or(QString());
    };
    const auto generations = [&f] {
        return f.store->payloadDirectory().entryList({QStringLiteral("standard-*.kdbx")}, QDir::Files).size();
    };
    int changes = 0;
    connect(&f.session, &VaultSession::recordsChanged, this, [&changes] { ++changes; });
    const auto newOne = saveOf(QStringLiteral("new"), next);
    const auto known = saveOf(QStringLiteral("user"), next);

    f.session.windowBusy = [] { return true; };
    f.prompt.answers = {Pin};
    QCOMPARE(resultOf(f.send(newOne)), QStringLiteral("(busy)"));
    QCOMPARE(resultOf(f.send(known)), QStringLiteral("(busy)"));
    QVERIFY(f.prompt.asked.isEmpty());
    f.session.windowBusy = {};

    // The catalog can't be written.
    const auto path = f.store->path();
    QVERIFY(QFile::setPermissions(path, QFile::ReadOwner | QFile::ReadUser));
    QCOMPARE(resultOf(f.send(newOne)), QStringLiteral("(failed)"));
    QCOMPARE(resultOf(f.send(known)), QStringLiteral("(failed)"));
    QVERIFY(QFile::setPermissions(path, QFile::ReadOwner | QFile::WriteOwner | QFile::ReadUser | QFile::WriteUser));
    QCOMPARE(f.store->records().size(), 1);
    QCOMPARE(stored(), Value);
    QCOMPARE(generations(), 1);

    // The window saved a value while this one was being written: neither may be lost.
    QTimer::singleShot(0, &f.context, [&f] { f.add(QStringLiteral("Meanwhile"), Origin, QStringLiteral("other"), Value); });
    QCOMPARE(resultOf(f.send(newOne)), QStringLiteral("(busy)"));
    QCOMPARE(f.store->records().size(), 2);
    QCOMPARE(stored(), Value);
    QCOMPARE(generations(), 1);

    // It renamed the login meanwhile: both changes are kept.
    f.prompt.answers = {Pin};
    f.prompt.onAsk = [&f, &id] {
        for (auto record : f.store->records()) {
            if (record.id == id) {
                record.name = QStringLiteral("Renamed");
                QString error;
                QVERIFY(f.store->saveRecord(record, error));
            }
        }
    };
    QCOMPARE(resultOf(f.send(known)), QStringLiteral("updated"));
    QCOMPARE(f.store->records().first().name, QStringLiteral("Renamed"));
    QCOMPARE(stored(), next);
    QCOMPARE(changes, 1);

    // Locked during the write.
    for (const auto& request : {newOne, known}) {
        f.prompt.answers = {Pin};
        QTimer::singleShot(request == known ? 1 : 0, &f.context, [&f] { f.session.lockAll(); });
        QCOMPARE(resultOf(f.send(request)), QStringLiteral("(locked)"));
        QString error;
        QVERIFY(f.store->open(Password, false, error));
        f.session.windowUnlocked(f.store.get());
        QCOMPARE(f.store->records().size(), 2);
        QCOMPARE(stored(), next);
        QCOMPARE(generations(), 1);
    }
    QCOMPARE(changes, 1);
}

void TestBrowserBroker::leavesAWindowSaveAlone_data()
{
    QTest::addColumn<bool>("written");
    QTest::addColumn<bool>("locks");
    QTest::newRow("while the old file is read") << false << false;
    QTest::newRow("after the new file is written") << true << false;
    QTest::newRow("while the old file is read, then locked") << false << true;
    QTest::newRow("after the new file is written, then locked") << true << true;
}

// The window replaces an item with its own password while the browser is doing the same: its file has to stay.
void TestBrowserBroker::leavesAWindowSaveAlone()
{
    QFETCH(bool, written);
    QFETCH(bool, locks);
    Fixture f;
    const auto id = f.add(Example, Origin, QStringLiteral("own"), Value, true);
    const auto files = [&f] {
        return f.store->payloadDirectory().entryList({QStringLiteral("*.kdbx")}, QDir::Files);
    };
    const auto windowValue = QStringLiteral("dummy window value");
    bool replaced = false;
    QTimer timer;
    connect(&timer, &QTimer::timeout, &f.context, [&] {
        if (written && files().size() < 2) {
            return;
        }
        timer.stop();
        f.replaceOwnInWindow(id, windowValue);
        replaced = true;
        if (locks) {
            f.session.lockAll();
        }
    });
    f.prompt.answers = {Pin, OwnPassword};
    f.prompt.onAsk = [&] { timer.start(0); };
    QCOMPARE(resultOf(f.send(saveOf(QStringLiteral("own"), QStringLiteral("dummy next value")))),
             locks ? QStringLiteral("(locked)") : QStringLiteral("(busy)"));
    QVERIFY(replaced);
    if (locks) {
        QString error;
        QVERIFY(f.store->open(Password, false, error));
        f.session.windowUnlocked(f.store.get());
    }
    QCOMPARE(f.storedOwn(id), windowValue);
    // The browser's file is gone. The window can't always remove the old one, which was being read.
    const auto live = QFileInfo(payloadPath(f.store->payloadDirectory(), payloadForRecord(f.record(id)))).fileName();
    const auto first = QFileInfo(payloadPath(f.store->payloadDirectory(), payloadForRecord(id))).fileName();
    for (const auto& name : files()) {
        QVERIFY2(name == live || name == first, qPrintable(name));
    }

    // One after the other they work.
    f.prompt.answers = {Pin, OwnPassword};
    QCOMPARE(resultOf(f.send(saveOf(QStringLiteral("own"), QStringLiteral("dummy next value")))), QStringLiteral("updated"));
    QCOMPARE(f.storedOwn(id), QStringLiteral("dummy next value"));
    f.replaceOwnInWindow(id, QStringLiteral("dummy last value"));
    QCOMPARE(f.storedOwn(id), QStringLiteral("dummy last value"));
}

void TestBrowserBroker::choosesAmongSeveral()
{
    Fixture f;
    const auto user = QStringLiteral("user");
    const auto a = f.add(QStringLiteral("Work"), Origin, user, Value);
    const auto secondValue = QStringLiteral("dummy second value");
    const auto b = f.add(QStringLiteral("Personal"), Origin, user, secondValue);
    f.add(QStringLiteral("Shop"), QStringLiteral("https://shop.example.com"), user, QStringLiteral("dummy shop value"));
    const auto next = QStringLiteral("dummy next value");
    const auto choose = QStringLiteral("choose");

    // Any of them can hold it.
    QCOMPARE(resultOf(f.send(checkOf(user, Value))), QStringLiteral("same"));
    QCOMPARE(resultOf(f.send(checkOf(user, secondValue))), QStringLiteral("same"));
    auto reply = f.send(checkOf(user, next));
    QCOMPARE(resultOf(reply), choose);
    QCOMPARE(namesOf(reply), (QStringList{QStringLiteral("Personal"), QStringLiteral("Work")}));
    // They are of this very host, so there is no new login to add.
    QCOMPARE(reply.value(QStringLiteral("canAdd")), QJsonValue(false));
    const auto account = reply.value(QStringLiteral("accounts")).toArray().first().toObject();
    QCOMPARE(account.value(QStringLiteral("username")).toString(), user);
    QCOMPARE(account.value(QStringLiteral("host")).toString(), QStringLiteral("login.example.com"));
    QCOMPARE(account.value(QStringLiteral("sameHost")), QJsonValue(true));
    QVERIFY(!QJsonDocument(reply).toJson().contains(Value.toUtf8()));

    // Without a choice, or with one that is not on offer, nothing changes and nothing is asked.
    f.prompt.answers = {Pin};
    for (const auto& request : {saveOf(user, next), asNew(saveOf(user, next))}) {
        reply = f.send(request);
        QCOMPARE(resultOf(reply), choose);
        QCOMPARE(namesOf(reply).size(), 2);
    }
    QCOMPARE(f.store->records().size(), 3);
    QVERIFY(f.prompt.asked.isEmpty());
    QCOMPARE(f.stored(a), Value);
    QCOMPARE(f.stored(b), secondValue);

    const auto work = QStringLiteral("Work");
    QCOMPARE(resultOf(f.send(updating(saveOf(user, next), reply, work))), QStringLiteral("updated"));
    QCOMPARE(f.prompt.last.name, work);
    QCOMPARE(f.stored(a), next);
    QCOMPARE(f.stored(b), secondValue);

    // A choice works once, only for its browser, site and user name, and never for a fill; nor the other way round.
    const auto expired = QStringLiteral("(expired)");
    f.prompt.asked.clear();
    f.prompt.answers = {Pin};
    QCOMPARE(resultOf(f.send(updating(saveOf(user, next), reply, work))), expired);
    const auto other = QStringLiteral("dummy other value");
    reply = f.send(saveOf(user, other));
    QCOMPARE(resultOf(f.send(updating(saveOf(user, other), reply, work), 2)), expired);
    QCOMPARE(errorOf(f.fill(offered(reply, work))), QStringLiteral("expired"));
    QCOMPARE(resultOf(f.send(updating(saveOf(QStringLiteral("someone"), other), reply, work))), expired);
    reply = f.send(saveOf(user, other));
    QCOMPARE(resultOf(f.send(updating(saveOf(user, other, QStringLiteral("https://shop.example.com")), reply, work))), expired);
    QCOMPARE(resultOf(f.send(with(saveOf(user, other), QStringLiteral("handle"), f.handleFor(work)))), expired);
    f.broker.handleMs = 1;
    reply = f.send(saveOf(user, other));
    QTest::qWait(20);
    QCOMPARE(resultOf(f.send(updating(saveOf(user, other), reply, work))), expired);
    QVERIFY(f.prompt.asked.isEmpty());
    QCOMPARE(f.stored(a), next);
}

// The owner's decision: with a login for another host of the domain the user chooses between adding and updating.
void TestBrowserBroker::choosesForAnotherHost()
{
    Fixture f;
    const auto admin = QStringLiteral("admin");
    const auto other = QStringLiteral("https://b.example.com");
    const auto id = f.add(Example, QStringLiteral("https://a.example.com"), admin, Value);
    const auto next = QStringLiteral("dummy next value");
    QCOMPARE(resultOf(f.send(checkOf(admin, Value, other))), QStringLiteral("same"));
    auto reply = f.send(checkOf(admin, next, other));
    QCOMPARE(resultOf(reply), QStringLiteral("choose"));
    QCOMPARE(reply.value(QStringLiteral("canAdd")), QJsonValue(true));
    QCOMPARE(namesOf(reply), QStringList{Example});
    const auto account = reply.value(QStringLiteral("accounts")).toArray().first().toObject();
    QCOMPARE(account.value(QStringLiteral("host")).toString(), QStringLiteral("a.example.com"));
    QCOMPARE(account.value(QStringLiteral("sameHost")), QJsonValue(false));

    // No choice made: nothing is replaced or added.
    f.prompt.answers = {Pin};
    reply = f.send(saveOf(admin, next, other));
    QCOMPARE(resultOf(reply), QStringLiteral("choose"));
    QVERIFY(f.prompt.asked.isEmpty());
    QCOMPARE(f.store->records().size(), 1);
    QCOMPARE(f.stored(id), Value);

    // Update the saved one: PIN, and the old password is kept.
    QCOMPARE(resultOf(f.send(updating(saveOf(admin, next, other), reply, Example))), QStringLiteral("updated"));
    QCOMPARE(f.prompt.asked, QStringList{QStringLiteral("pin")});
    QCOMPARE(f.prompt.last.storedSite, QStringLiteral("a.example.com"));
    QCOMPARE(f.prompt.last.site, QStringLiteral("b.example.com"));
    QCOMPARE(f.store->records().size(), 1);
    QCOMPARE(f.stored(id), next);
    const auto previous = readSharedPrevious(f.store->payloadDirectory(), f.store->sharedVault(),
                                             payloadForRecord(id).entryId, f.store->keyFor(Password));
    QVERIFY(previous && previous->size() == 1 && previous->first().value == Value);

    // Save as a new login: nothing is asked, and the saved one stays.
    f.prompt.asked.clear();
    const auto added = QStringLiteral("dummy added value");
    QCOMPARE(resultOf(f.send(asNew(saveOf(admin, added, other)))), QStringLiteral("saved"));
    QVERIFY(f.prompt.asked.isEmpty());
    QCOMPARE(f.store->records().size(), 2);
    QCOMPARE(f.stored(id), next);
    QCOMPARE(resultOf(f.send(checkOf(admin, added, other))), QStringLiteral("same"));
    // From now on it is the login of this host.
    QCOMPARE(resultOf(f.send(checkOf(admin, next, other))), QStringLiteral("changed"));
    // "asNew" is also fine where nothing matches.
    QCOMPARE(resultOf(f.send(asNew(saveOf(QStringLiteral("someone"), added, other)))), QStringLiteral("saved"));
}

void TestBrowserBroker::leavesAnIndependentItemWithoutAValue()
{
    Fixture f;
    CatalogRecord empty;
    empty.name = Example;
    empty.type = TypeName::Password;
    empty.isAccount = true;
    empty.consoleUrl = Origin;
    empty.username = QStringLiteral("own");
    empty.protection = QStringLiteral("Independent vault");
    QString error;
    QVERIFY(f.store->saveRecord(empty, error));
    empty = f.store->records().first();
    f.prompt.answers = {Pin};
    QCOMPARE(resultOf(f.send(saveOf(empty.username, Value))), QStringLiteral("(ownVault)"));
    QVERIFY(f.prompt.asked.isEmpty());
    QVERIFY(!f.record(empty.id).hasPayload);
    QVERIFY(f.store->payloadDirectory().entryList({QStringLiteral("*.kdbx")}, QDir::Files).isEmpty());

    // One in the Standard tier gets its first value, and the prompt does not speak of an old one.
    empty.protection = QStringLiteral("Standard");
    QVERIFY(f.store->saveRecord(empty, error));
    QCOMPARE(resultOf(f.send(saveOf(empty.username, Value))), QStringLiteral("updated"));
    QVERIFY(!f.prompt.last.replaces);
    QCOMPARE(f.stored(empty.id), Value);
}

void TestBrowserBroker::endsWhenThePcSlept()
{
    Fixture f;
    f.add(Example, Origin, QStringLiteral("user"), Value);
    qint64 now = 1000;
    f.session.clock = [&now] { return now; };
    f.session.windowUnlocked(f.store.get());
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(f.fill(f.handleFor(Example))), QStringLiteral("no error"));
    // During the PIN, before the timer of the session noticed.
    auto handle = f.handleFor(Example);
    f.prompt.answers = {Pin};
    f.prompt.onAsk = [&now] { now += 10 * 60 * 1000; };
    QCOMPARE(errorOf(f.fill(handle)), QStringLiteral("locked"));
    QVERIFY(!f.store->isOpen());
    QString error;
    QVERIFY(f.store->open(Password, false, error));
    f.session.windowUnlocked(f.store.get());
    // Between two requests.
    now += 10 * 60 * 1000;
    QCOMPARE(f.send(Fixture::request(QStringLiteral("status"))).value(QStringLiteral("state")).toString(),
             QStringLiteral("locked"));
    QVERIFY(!f.store->isOpen());
}

void TestBrowserBroker::wipesItsReplies()
{
    Fixture f;
    f.add(Example, Origin, QStringLiteral("user"), Value);
    f.prompt.answers = {Pin};
    auto request = Fixture::request(QStringLiteral("fill"), {{QStringLiteral("handle"), f.handleFor(Example)}});
    request.insert(QStringLiteral("v"), BridgeVersion);
    request.insert(QStringLiteral("id"), 1);
    QJsonObject shared;
    bool sent = false;
    f.broker.handle(1, request, [&](const QJsonObject& reply) {
        shared = reply;
        sent = reply.value(QStringLiteral("password")).toString() == Value;
    });
    QVERIFY(sent);
    QCOMPARE(shared.value(QStringLiteral("username")).toString(), QStringLiteral("user"));
    QCOMPARE(shared.value(QStringLiteral("password")).toString(), QString(Value.size(), QChar()));
}

namespace
{
const auto Shop = QStringLiteral("https://shop.example");
const auto Company = QStringLiteral("https://js.stripe.com");
const auto CardName = QStringLiteral("Everyday card");
// The payment companies' published test numbers.
const auto CardNumber = QStringLiteral("4242424242424242");
const auto Holder = QStringLiteral("A Dummy Holder");
const auto Cvv = QStringLiteral("123");
const auto CardPin = QStringLiteral("9876");
const QMap<QString, QString> WholeCard{{QStringLiteral("number"), CardNumber},
                                       {QStringLiteral("cardholder"), Holder},
                                       {QStringLiteral("cvv"), Cvv},
                                       {QStringLiteral("pin"), CardPin}};
const auto NextYear = QDate::currentDate().addYears(1).toString(QStringLiteral("yyyy-MM"));

QUuid addCard(Fixture& f, const QString& name, const QMap<QString, QString>& values, const QString& expires = NextYear,
              bool own = false)
{
    CatalogRecord record;
    record.id = QUuid::createUuid();
    record.name = name;
    record.type = TypeName::PaymentCard;
    record.service = QStringLiteral("Example Bank");
    record.expires = expires;
    PaymentChange change;
    change.values = values;
    QString value;
    QString error;
    if (!mergePayment(record, {}, change, value, error)) {
        qFatal("Card fixture: %s", qPrintable(error));
    }
    return f.addValue(record, value, own);
}
QJsonObject findCardsRequest(const QString& shop = Shop, const QString& payee = Shop, int tab = 7)
{
    return Fixture::request(QStringLiteral("findCards"), {{QStringLiteral("origin"), shop},
                                                          {QStringLiteral("payee"), payee},
                                                          {QStringLiteral("tab"), tab}});
}
QJsonArray findCards(Fixture& f, const QString& shop = Shop, const QString& payee = Shop, quint64 client = 1, int tab = 7)
{
    const auto reply = f.send(findCardsRequest(shop, payee, tab), client);
    if (!reply.value(QStringLiteral("ok")).toBool()) {
        qFatal("findCards failed: %s", qPrintable(reply.value(QStringLiteral("error")).toString()));
    }
    return reply.value(QStringLiteral("cards")).toArray();
}
QString cardHandle(Fixture& f, const QString& name = CardName, const QString& payee = Shop)
{
    for (const auto& card : findCards(f, Shop, payee)) {
        if (card.toObject().value(QStringLiteral("name")).toString() == name) {
            return card.toObject().value(QStringLiteral("handle")).toString();
        }
    }
    qFatal("Card not offered: %s", qPrintable(name));
    return {};
}
QJsonObject fillCard(Fixture& f, const QString& handle,
                     const QJsonArray& parts = {QStringLiteral("number"), QStringLiteral("cvv")},
                     const QJsonArray& frames = {Shop}, quint64 client = 1)
{
    return f.send(Fixture::request(QStringLiteral("fillCard"), {{QStringLiteral("handle"), handle},
                                                                {QStringLiteral("parts"), parts},
                                                                {QStringLiteral("frames"), frames}}),
                  client);
}
bool hasCardValue(const QJsonObject& reply)
{
    const auto sent = QJsonDocument(reply).toJson();
    return sent.contains(CardNumber.toUtf8()) || sent.contains(Holder.toUtf8()) || reply.contains(QStringLiteral("cvv"));
}
} // namespace

void TestBrowserBroker::refusesMalformedCardRequests()
{
    Fixture f;
    addCard(f, CardName, WholeCard);
    const auto bad = QStringLiteral("badRequest");
    const auto find = findCardsRequest();
    for (const auto* field : {"origin", "payee", "tab"}) {
        auto request = find;
        request.remove(QLatin1String(field));
        QCOMPARE(errorOf(f.send(request)), bad);
    }
    QCOMPARE(errorOf(f.send(findCardsRequest(QStringLiteral("http://shop.example")))), bad);
    QCOMPARE(errorOf(f.send(findCardsRequest(Shop, QStringLiteral("http://js.stripe.com")))), bad);
    QCOMPARE(errorOf(f.send(findCardsRequest(Shop, QStringLiteral("null")))), bad);

    const auto handle = cardHandle(f);
    const auto number = QStringLiteral("number");
    QCOMPARE(errorOf(fillCard(f, {})), bad);
    QCOMPARE(errorOf(fillCard(f, handle, {})), bad);
    QCOMPARE(errorOf(fillCard(f, handle, {number, QStringLiteral("pin")})), bad);
    QCOMPARE(errorOf(fillCard(f, handle, {number, 1})), bad);
    QCOMPARE(errorOf(fillCard(f, handle, {number}, {QStringLiteral("http://shop.example")})), bad);
    QCOMPARE(errorOf(fillCard(f, handle, {number}, {1})), bad);
    QJsonArray many;
    for (int i = 0; i < 51; ++i) {
        many.append(Shop);
    }
    QCOMPARE(errorOf(fillCard(f, handle, {number}, many)), bad);
    auto request = Fixture::request(QStringLiteral("fillCard"), {{QStringLiteral("handle"), handle}});
    QCOMPARE(errorOf(f.send(request)), bad);
    request.insert(QStringLiteral("parts"), QJsonArray{number});
    QCOMPARE(errorOf(f.send(request)), bad);
    QVERIFY(f.prompt.asked.isEmpty());
    // None of that used the handle up.
    f.prompt.answers = {Pin};
    many.removeLast();
    QCOMPARE(errorOf(fillCard(f, handle, {number}, many)), QStringLiteral("no error"));
}

void TestBrowserBroker::listsCards()
{
    Fixture f;
    const auto month = QStringLiteral("yyyy-MM");
    addCard(f, QStringLiteral("travel"), {{QStringLiteral("number"), QStringLiteral("4012888888881881")}},
            QDate::currentDate().addMonths(-1).toString(month));
    addCard(f, CardName, WholeCard, QDate::currentDate().toString(month));
    addCard(f, QStringLiteral("Undated"), WholeCard, {});
    f.add(QStringLiteral("Login"), Shop, QStringLiteral("user"), Value);
    CatalogRecord record;
    record.name = QStringLiteral("No details");
    record.type = TypeName::PaymentCard;
    record.protection = QStringLiteral("Standard");
    QString error;
    QVERIFY(f.store->saveRecord(record, error));
    record.id = QUuid::createUuid();
    record.name = QStringLiteral("Bank account");
    record.type = TypeName::BankAccount;
    f.addValue(record, QStringLiteral("{\"version\":1,\"fields\":{\"iban\":\"dummy\"}}"));

    const auto cards = findCards(f, Shop, Company);
    QCOMPARE(cards.size(), 3);
    const QStringList names{CardName, QStringLiteral("travel"), QStringLiteral("Undated")};
    const QList<bool> expired{false, true, false};
    for (int i = 0; i < cards.size(); ++i) {
        const auto card = cards.at(i).toObject();
        QCOMPARE(card.value(QStringLiteral("name")).toString(), names.at(i));
        QCOMPARE(card.value(QStringLiteral("expired")), QJsonValue(expired.at(i)));
        QCOMPARE(card.value(QStringLiteral("bank")).toString(), QStringLiteral("Example Bank"));
        QVERIFY(!card.value(QStringLiteral("handle")).toString().isEmpty());
        // Nothing else.
        QCOMPARE(card.size(), 5);
    }
    QCOMPARE(cards.at(0).toObject().value(QStringLiteral("lastFour")).toString(), QStringLiteral("4242"));
    QVERIFY(!hasCardValue({{QStringLiteral("cards"), cards}}));
    QVERIFY(f.prompt.asked.isEmpty());

    f.lockWindow();
    QCOMPARE(findCards(f).size(), 3);
    f.session.lockAll();
    QCOMPARE(errorOf(f.send(findCardsRequest())), QStringLiteral("locked"));
}

void TestBrowserBroker::fillsACardAfterPinAndHello()
{
    Fixture f;
    addCard(f, CardName, WholeCard);
    addCard(f, QStringLiteral("Bare"), {{QStringLiteral("number"), CardNumber}, {QStringLiteral("pin"), CardPin}}, {});
    const QJsonArray all{QStringLiteral("number"), QStringLiteral("cvv"), QStringLiteral("cardholder"),
                         QStringLiteral("expires")};
    f.prompt.answers = {Pin};
    auto reply = fillCard(f, cardHandle(f), all);
    QCOMPARE(errorOf(reply), QStringLiteral("no error"));
    QCOMPARE(f.prompt.asked, (QStringList{QStringLiteral("pin"), QStringLiteral("hello")}));
    QCOMPARE(reply.value(QStringLiteral("number")).toString(), CardNumber);
    QCOMPARE(reply.value(QStringLiteral("cvv")).toString(), Cvv);
    QCOMPARE(reply.value(QStringLiteral("cardholder")).toString(), Holder);
    QCOMPARE(reply.value(QStringLiteral("expires")).toString(), NextYear);
    // With v, id, ok and secretFrames.
    QCOMPARE(reply.size(), 8);
    QVERIFY(!QJsonDocument(reply).toJson().contains(CardPin.toUtf8()));

    // Only what was asked for.
    f.prompt.answers = {Pin};
    reply = fillCard(f, cardHandle(f), {QStringLiteral("cvv")});
    QCOMPARE(reply.value(QStringLiteral("cvv")).toString(), Cvv);
    QCOMPARE(reply.size(), 5);
    // What is not stored is missing.
    f.prompt.answers = {Pin};
    reply = fillCard(f, cardHandle(f, QStringLiteral("Bare")), all);
    QCOMPARE(reply.value(QStringLiteral("number")).toString(), CardNumber);
    QCOMPARE(reply.size(), 5);
    QVERIFY(!QJsonDocument(reply).toJson().contains(CardPin.toUtf8()));

    QCOMPARE(errorOf(fillCard(f, cardHandle(f), all)), QStringLiteral("cancelled"));
}

void TestBrowserBroker::namesShopAndPayee()
{
    Fixture f;
    addCard(f, CardName, WholeCard);
    struct Case
    {
        QString frame;
        QString payee;
        bool known;
    };
    for (const auto& [frame, payee, known] : {
             Case{Shop, {}, false},
             Case{QStringLiteral("https://pay.shop.example"), {}, false},
             Case{Company, QStringLiteral("js.stripe.com"), true},
             Case{QStringLiteral("https://pay.example:8443"), QStringLiteral("pay.example:8443"), false}}) {
        f.prompt.answers = {Pin};
        QCOMPARE(errorOf(fillCard(f, cardHandle(f, CardName, frame))), QStringLiteral("no error"));
        QVERIFY(f.prompt.last.card);
        QCOMPARE(f.prompt.last.site, QStringLiteral("shop.example"));
        QCOMPARE(f.prompt.last.name, CardName);
        QCOMPARE(f.prompt.last.lastFour, QStringLiteral("4242"));
        QCOMPARE(f.prompt.last.payee, payee);
        QCOMPARE(f.prompt.last.knownPayee, known);
    }
}

void TestBrowserBroker::givesSecretsOnlyToThePayee()
{
    Fixture f;
    addCard(f, CardName, WholeCard);
    const auto sibling = QStringLiteral("https://m.stripe.com");
    const auto ads = QStringLiteral("https://ads.example");
    const QJsonArray parts{QStringLiteral("number"), QStringLiteral("cvv"), QStringLiteral("cardholder")};
    f.prompt.answers = {Pin};
    auto reply = fillCard(f, cardHandle(f, CardName, Company), parts, {Shop, Company, sibling, ads});
    QCOMPARE(reply.value(QStringLiteral("secretFrames")).toArray(), (QJsonArray{Company, sibling}));
    QCOMPARE(reply.value(QStringLiteral("number")).toString(), CardNumber);
    // Clicked in the shop's own form: the company gets nothing.
    f.prompt.answers = {Pin};
    reply = fillCard(f, cardHandle(f), parts, {Company, Shop});
    QCOMPARE(reply.value(QStringLiteral("secretFrames")).toArray(), QJsonArray{Shop});
    // Nobody may have them, so they are not sent.
    f.prompt.answers = {Pin};
    reply = fillCard(f, cardHandle(f, CardName, Company), parts, {Shop, ads});
    QCOMPARE(reply.value(QStringLiteral("secretFrames")), QJsonValue(QJsonArray()));
    QVERIFY(!reply.contains(QStringLiteral("number")) && !reply.contains(QStringLiteral("cvv")));
    QCOMPARE(reply.value(QStringLiteral("cardholder")).toString(), Holder);
}

void TestBrowserBroker::saysWhatEachPartyCanGet()
{
    Fixture f;
    addCard(f, CardName, WholeCard);
    addCard(f, QStringLiteral("Undated"), WholeCard, {});
    const auto number = QStringLiteral("number");
    const auto cvv = QStringLiteral("cvv");
    const auto holder = QStringLiteral("cardholder");
    const auto expires = QStringLiteral("expires");
    const auto ads = QStringLiteral("https://ads.example");
    const auto shopSubdomain = QStringLiteral("https://pay.shop.example");
    struct Case
    {
        QString card;
        QString payee;
        QJsonArray parts;
        QJsonArray frames;
        QString shopLine;
        QString payeeLine;
    };
    const QVector<Case> cases{
        {CardName, Shop, {expires, cvv, number, holder}, {Shop},
         QStringLiteral("The shop can get: card number, security code, name, expiry."), {}},
        {CardName, shopSubdomain, {number, holder}, {shopSubdomain},
         QStringLiteral("The shop can get: card number, name."), {}},
        // The user sees one field, and learns that there is another.
        {CardName, Company, {number, cvv}, {Company}, {},
         QStringLiteral("These card fields can get: card number, security code.")},
        {CardName, Company, {number, holder, expires}, {Company, Shop, ads},
         QStringLiteral("The shop can get: name, expiry."),
         QStringLiteral("These card fields can get: card number, name, expiry.")},
        // The shop has no field for them, or there is nothing it may have.
        {CardName, Company, {number, holder}, {Company, ads}, {},
         QStringLiteral("These card fields can get: card number, name.")},
        {CardName, Company, {number}, {Company, Shop}, {}, QStringLiteral("These card fields can get: card number.")},
        {CardName, Company, {number, holder}, {Shop}, QStringLiteral("The shop can get: name."), {}},
        {QStringLiteral("Undated"), Shop, {number, expires}, {Shop}, QStringLiteral("The shop can get: card number."), {}},
    };
    BrowserPromptWindow window;
    for (const auto& [card, payee, parts, frames, shopLine, payeeLine] : cases) {
        for (const bool master : {false, true}) {
            f.hello.reason = master ? QStringLiteral("not set up") : QString();
            f.prompt.answers = {master ? Password : Pin};
            const auto reply = fillCard(f, cardHandle(f, card, payee), parts, frames);
            QCOMPARE(errorOf(reply), QStringLiteral("no error"));
            QStringList shown;
            QTimer::singleShot(0, qApp, [&shown] {
                auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
                for (const auto* label : dialog->findChildren<QLabel*>()) {
                    shown.append(label->text().split(QLatin1Char('\n')));
                }
                dialog->reject();
            });
            if (master) {
                QVERIFY(!window.masterPassword(f.prompt.lastReason, {}));
            } else {
                QVERIFY(!window.pin(f.prompt.last, {}));
            }
            const auto gets = shown.filter(QStringLiteral("can get:"));
            auto expected = QStringList{shopLine, payeeLine};
            expected.removeAll(QString());
            QCOMPARE(gets, expected);
            // It hands out what it said, and nothing else.
            const auto all = gets.join(QLatin1Char(' '));
            QCOMPARE(reply.contains(number), all.contains(QStringLiteral("card number")));
            QCOMPARE(reply.contains(cvv), all.contains(QStringLiteral("security code")));
            QCOMPARE(reply.contains(holder), all.contains(QStringLiteral("name")));
            QCOMPARE(reply.contains(expires), all.contains(QStringLiteral("expiry")));
        }
    }
    // Nobody who asks may have the name, so it is not sent.
    f.hello.reason.clear();
    f.prompt.answers = {Pin};
    const auto reply = fillCard(f, cardHandle(f, CardName, Company), {number, holder, expires}, {ads});
    QVERIFY(!reply.contains(number) && !reply.contains(holder) && !reply.contains(expires));
}

void TestBrowserBroker::usesACardHandleOnce()
{
    Fixture f;
    const auto id = addCard(f, CardName, WholeCard);
    f.add(Example, Shop, QStringLiteral("user"), Value);
    const auto expired = QStringLiteral("expired");
    const auto loginHandle = [&f] {
        return f.find(Shop, 1, 8).first().toObject().value(QStringLiteral("handle")).toString();
    };
    // Neither kind does the work of the other.
    QCOMPARE(errorOf(f.fill(cardHandle(f))), expired);
    QCOMPARE(errorOf(f.code(cardHandle(f), Shop)), expired);
    QCOMPARE(errorOf(f.send(with(saveOf(QStringLiteral("user"), Value, Shop), QStringLiteral("handle"), cardHandle(f)))),
             expired);
    QCOMPARE(errorOf(fillCard(f, loginHandle())), expired);
    QVERIFY(f.prompt.asked.isEmpty());

    auto handle = cardHandle(f);
    QCOMPARE(errorOf(fillCard(f, handle, {QStringLiteral("number")}, {Shop}, 2)), expired);
    f.prompt.answers = {Pin, Pin};
    QCOMPARE(errorOf(fillCard(f, handle)), QStringLiteral("no error"));
    QCOMPARE(errorOf(fillCard(f, handle)), expired);
    f.prompt.answers.clear();
    // Also after a cancelled approval.
    handle = cardHandle(f);
    QCOMPARE(errorOf(fillCard(f, handle)), QStringLiteral("cancelled"));
    f.prompt.answers = {Pin};
    QCOMPARE(errorOf(fillCard(f, handle)), expired);
    // A newer list for the tab, and time.
    handle = cardHandle(f);
    findCards(f);
    QCOMPARE(errorOf(fillCard(f, handle)), expired);
    f.broker.handleMs = 1;
    handle = cardHandle(f);
    QTest::qWait(20);
    QCOMPARE(errorOf(fillCard(f, handle)), expired);
    f.broker.handleMs = 60000;
    // The item is no longer a card.
    handle = cardHandle(f);
    auto record = f.record(id);
    record.type = TypeName::BankAccount;
    QString error;
    QVERIFY(f.store->saveRecord(record, error));
    QCOMPARE(errorOf(fillCard(f, handle)), expired);
}

void TestBrowserBroker::asksForTheOwnPasswordOfACard()
{
    Fixture f;
    addCard(f, CardName, WholeCard, NextYear, true);
    f.prompt.answers = {Pin, Password, OwnPassword};
    const auto reply = fillCard(f, cardHandle(f));
    QCOMPARE(reply.value(QStringLiteral("number")).toString(), CardNumber);
    QCOMPARE(f.prompt.asked, (QStringList{QStringLiteral("pin"), QStringLiteral("hello"), QStringLiteral("own"),
                                          QStringLiteral("own")}));
    QVERIFY(f.prompt.last.needsOwnPassword && f.prompt.last.card);
}

void TestBrowserBroker::stopsACardWhenLocked()
{
    // During the PIN, Windows Hello, and the card's own password.
    for (int step = 0; step < 3; ++step) {
        for (int what = 0; what < 3; ++what) {
            Fixture f;
            addCard(f, CardName, WholeCard, NextYear, true);
            const auto interrupt = [&f, what] {
                if (what == 0) {
                    f.session.lockAll();
                } else if (what == 1) {
                    f.broker.clientLeft(1);
                } else {
                    const auto access = f.store->browserAccess();
                    QString error;
                    QVERIFY(f.store->saveBrowserAccess(withoutBrowser(access, pairedBrowsers(access).first().id), error));
                    f.session.notifyAccessChanged();
                }
            };
            const auto handle = cardHandle(f);
            f.prompt.answers = {Pin, OwnPassword};
            if (step == 0) {
                f.prompt.onAsk = interrupt;
            } else if (step == 1) {
                f.onHello = interrupt;
            } else {
                f.onHello = [&f, interrupt] { f.prompt.onAsk = interrupt; };
            }
            const auto reply = fillCard(f, handle);
            QCOMPARE(errorOf(reply), what == 0   ? QStringLiteral("locked")
                                     : what == 1 ? QStringLiteral("cancelled")
                                                 : QStringLiteral("notPaired"));
            QVERIFY(!hasCardValue(reply));
        }
    }
    // While the shared vault is read.
    Fixture f;
    addCard(f, CardName, WholeCard);
    const auto handle = cardHandle(f);
    f.prompt.answers = {Pin};
    f.onHello = [&f] { QTimer::singleShot(0, &f.context, [&f] { f.session.lockAll(); }); };
    QCOMPARE(errorOf(fillCard(f, handle)), QStringLiteral("locked"));
}

void TestBrowserBroker::approvesACardWithTheMasterPassword()
{
    Fixture f;
    addCard(f, CardName, WholeCard);
    f.hello.reason = QStringLiteral("not set up");
    const auto warning = QStringLiteral("Vaultwerk doesn't know this payment company. Go on only if you trust it.");
    f.prompt.answers = {Password};
    QCOMPARE(errorOf(fillCard(f, cardHandle(f, CardName, Company))), QStringLiteral("no error"));
    QCOMPARE(f.prompt.asked, QStringList{QStringLiteral("master")});
    QVERIFY(f.prompt.lastReason.startsWith(QStringLiteral("Fill the card Everyday card at shop.example.")));
    // It says as much as the PIN prompt does.
    QVERIFY(f.prompt.lastReason.contains(QStringLiteral("Card fields from: js.stripe.com")));
    QVERIFY(f.prompt.lastReason.contains(QStringLiteral("4242")));
    QVERIFY(!f.prompt.lastReason.contains(warning));
    f.prompt.answers = {Password};
    QCOMPARE(errorOf(fillCard(f, cardHandle(f, CardName, QStringLiteral("https://pay.example")))),
             QStringLiteral("no error"));
    QVERIFY(f.prompt.lastReason.contains(warning));
}

void TestBrowserBroker::refusesACardItCantRead()
{
    Fixture f;
    CatalogRecord record;
    record.type = TypeName::PaymentCard;
    const auto newer = QStringLiteral("{\"version\":2,\"fields\":{\"number\":\"4242424242424242\"}}");
    for (const auto& value : {QStringLiteral("dummy text"), newer}) {
        record.id = QUuid::createUuid();
        record.name = value.left(5);
        f.addValue(record, value);
        f.prompt.answers = {Pin};
        QCOMPARE(errorOf(fillCard(f, cardHandle(f, record.name))), QStringLiteral("failed"));
    }
}

// The user has approved the card with the last four digits in the prompt, and no other.
void TestBrowserBroker::leavesACardThatWasReplaced()
{
    Fixture f;
    const auto id = addCard(f, CardName, WholeCard);
    f.prompt.answers = {Pin};
    f.prompt.onAsk = [&f, &id] {
        auto record = f.record(id);
        PaymentChange change;
        change.values.insert(QStringLiteral("number"), QStringLiteral("4012888888881881"));
        QString value;
        QString error;
        QVERIFY(mergePayment(record, {}, change, value, error));
        const auto staged = stageSharedPassword(f.store->payloadDirectory(), f.store->sharedVault(),
                                                payloadForRecord(record).entryId, f.store->keyFor(Password), value, true);
        QVERIFY(staged && f.store->saveRecord(record, error, &*staged));
    };
    QCOMPARE(errorOf(fillCard(f, cardHandle(f))), QStringLiteral("expired"));
}

namespace
{
// Two published test numbers with the same last four digits.
const auto OtherNumber = QStringLiteral("4111111111111111");
const auto SameTail = QStringLiteral("5555444433331111");
const auto Later = QDate::currentDate().addYears(4).toString(QStringLiteral("yyyy-MM"));

QJsonObject checkCardOf(const QString& number, const QString& expires)
{
    return Fixture::request(QStringLiteral("checkCard"), {{QStringLiteral("origin"), Shop},
                                                          {QStringLiteral("number"), number},
                                                          {QStringLiteral("expires"), expires}});
}
QJsonObject saveCardOf(const QString& number, const QString& expires, const QString& cardholder = Holder)
{
    auto request = checkCardOf(number, expires);
    request.insert(QStringLiteral("type"), QStringLiteral("saveCard"));
    request.insert(QStringLiteral("cardholder"), cardholder);
    request.insert(QStringLiteral("name"), QStringLiteral("Visa 4242"));
    return request;
}
QMap<QString, QString> storedCard(Fixture& f, const QUuid& id)
{
    PaymentData data;
    if (readPayment(TypeName::PaymentCard, f.stored(id), data) != PaymentRead::Ok) {
        qFatal("The stored card can't be read");
    }
    return data.values;
}
} // namespace

void TestBrowserBroker::refusesABadCard()
{
    Fixture f;
    const auto bad = QStringLiteral("(badRequest)");
    const auto number = QStringLiteral("number");
    const auto expires = QStringLiteral("expires");
    const auto check = checkCardOf(CardNumber, NextYear);
    const auto save = saveCardOf(CardNumber, NextYear);
    for (const auto& request : {check, save}) {
        for (const auto& wrong : {QStringLiteral("4242424242424241"), QStringLiteral("42424242424"),
                                  QStringLiteral("42424242424242424242"), QStringLiteral("4242 4242 4242 4242"), QString()}) {
            QCOMPARE(resultOf(f.send(with(request, number, wrong))), bad);
        }
        for (const auto& wrong : {QStringLiteral("08/29"), QStringLiteral("2029-13"), QStringLiteral("2029-8"),
                                  QStringLiteral("2029-08\n")}) {
            QCOMPARE(resultOf(f.send(with(request, expires, wrong))), bad);
        }
        QCOMPARE(resultOf(f.send(with(request, expires, 202908))), bad);
        QCOMPARE(resultOf(f.send(with(request, expires, QJsonValue::Undefined))), bad);
        QCOMPARE(resultOf(f.send(with(request, QStringLiteral("origin"), QStringLiteral("http://shop.example")))), bad);
    }
    const auto cvv = QStringLiteral("cvv");
    for (const auto& wrong : {QJsonValue(QStringLiteral("12")), QJsonValue(QStringLiteral("12345")),
                              QJsonValue(QStringLiteral("12a")), QJsonValue(QString()), QJsonValue(123)}) {
        QCOMPARE(resultOf(f.send(with(save, cvv, wrong))), bad);
    }
    // Nobody is asked about a check, so it must not tell anything about a code.
    QCOMPARE(resultOf(f.send(with(check, cvv, Cvv))), bad);
    const auto name = QStringLiteral("name");
    for (const auto& wrong : {QJsonValue(QStringLiteral("  ")), QJsonValue(QString(101, QLatin1Char('x'))),
                              QJsonValue(QJsonValue::Undefined)}) {
        QCOMPARE(resultOf(f.send(with(save, name, wrong))), bad);
    }
    const auto cardholder = QStringLiteral("cardholder");
    QCOMPARE(resultOf(f.send(with(save, cardholder, QString(256, QLatin1Char('x'))))), bad);
    QCOMPARE(resultOf(f.send(with(save, cardholder, QJsonValue::Undefined))), bad);
    QVERIFY(f.store->records().isEmpty());
    QVERIFY(f.prompt.asked.isEmpty());
}

void TestBrowserBroker::checksACard()
{
    Fixture f;
    const auto check = [&f](const QString& number, const QString& expires) {
        return resultOf(f.send(checkCardOf(number, expires)));
    };
    QCOMPARE(check(CardNumber, NextYear), QStringLiteral("new"));
    addCard(f, CardName, WholeCard);
    QCOMPARE(check(CardNumber, NextYear), QStringLiteral("same"));
    QCOMPARE(check(CardNumber, {}), QStringLiteral("same"));
    QCOMPARE(check(CardNumber, Later), QStringLiteral("changed"));
    addCard(f, QStringLiteral("Other"), {{QStringLiteral("number"), OtherNumber}});
    QCOMPARE(check(SameTail, NextYear), QStringLiteral("new"));
    // Two items with the number: either will do.
    addCard(f, QStringLiteral("Second"), WholeCard, Later);
    QCOMPARE(check(CardNumber, NextYear), QStringLiteral("same"));
    QCOMPARE(check(CardNumber, Later), QStringLiteral("same"));
    // Nothing is told about a card but this, and nobody is asked.
    const auto reply = f.send(checkCardOf(CardNumber, NextYear));
    QCOMPARE(reply.size(), 4);
    QVERIFY(f.prompt.asked.isEmpty());

    // One with its own password is not opened.
    Fixture g;
    addCard(g, CardName, {{QStringLiteral("number"), OtherNumber}}, NextYear, true);
    const auto checkOwn = [&g](const QString& number, const QString& expires) {
        return resultOf(g.send(checkCardOf(number, expires)));
    };
    QCOMPARE(checkOwn(OtherNumber, NextYear), QStringLiteral("same"));
    QCOMPARE(checkOwn(SameTail, NextYear), QStringLiteral("same"));
    QCOMPARE(checkOwn(OtherNumber, Later), QStringLiteral("new"));
    QCOMPARE(checkOwn(QStringLiteral("4012888888881881"), NextYear), QStringLiteral("new"));
    // Unreadable details stop nothing, and are not taken for this card.
    CatalogRecord damaged;
    damaged.id = QUuid::createUuid();
    damaged.name = QStringLiteral("Damaged");
    damaged.type = TypeName::PaymentCard;
    damaged.lastFour = QStringLiteral("1881");
    g.addValue(damaged, QStringLiteral("dummy text"));
    QCOMPARE(checkOwn(QStringLiteral("4012888888881881"), NextYear), QStringLiteral("new"));
    QVERIFY(g.prompt.asked.isEmpty());
}

void TestBrowserBroker::limitsGuessingCards()
{
    Fixture f;
    addCard(f, CardName, {{QStringLiteral("number"), OtherNumber}});
    const auto limit = QStringLiteral("(limit)");
    for (int i = 0; i < 5; ++i) {
        // Other last digits open nothing, so they are no guess; the right number is none either.
        QCOMPARE(resultOf(f.send(checkCardOf(QStringLiteral("4012888888881881"), NextYear))), QStringLiteral("new"));
        QCOMPARE(resultOf(f.send(checkCardOf(OtherNumber, NextYear))), QStringLiteral("same"));
        QCOMPARE(resultOf(f.send(checkCardOf(SameTail, NextYear), i % 2 + 1)), QStringLiteral("new"));
    }
    // The right one is not told apart any more, and a save is no way around it.
    QCOMPARE(resultOf(f.send(checkCardOf(SameTail, NextYear))), limit);
    QCOMPARE(resultOf(f.send(checkCardOf(OtherNumber, NextYear))), limit);
    QCOMPARE(resultOf(f.send(saveCardOf(OtherNumber, NextYear))), limit);
    f.lockWindow();
    QCOMPARE(resultOf(f.send(checkCardOf(OtherNumber, NextYear))), limit);
    f.session.lockAll();
    QString error;
    QVERIFY(f.store->open(Password, false, error));
    f.session.windowUnlocked(f.store.get());
    QCOMPARE(resultOf(f.send(checkCardOf(OtherNumber, NextYear))), QStringLiteral("same"));

    // The expiry of a card with its own password can't be found by trying either.
    addCard(f, QStringLiteral("Own"), WholeCard, NextYear, true);
    for (int i = 0; i < 5; ++i) {
        QCOMPARE(resultOf(f.send(checkCardOf(CardNumber, QStringLiteral("2030-0%1").arg(i + 1)))), QStringLiteral("new"));
    }
    QCOMPARE(resultOf(f.send(checkCardOf(CardNumber, NextYear))), limit);
}

void TestBrowserBroker::limitsGuessingACode()
{
    Fixture f;
    const auto id = addCard(f, CardName, WholeCard);
    const auto cancelled = QStringLiteral("(cancelled)");
    const auto limit = QStringLiteral("(limit)");
    const auto saveWith = [](const QString& code, const QString& expires = NextYear) {
        return with(saveCardOf(CardNumber, expires), QStringLiteral("cvv"), code);
    };
    // The right one, and a renewed card without a code, are no guess.
    for (int i = 0; i < 6; ++i) {
        QCOMPARE(resultOf(f.send(saveWith(Cvv))), QStringLiteral("same"));
        QCOMPARE(resultOf(f.send(saveWith(Cvv, Later))), cancelled);
        QCOMPARE(resultOf(f.send(saveCardOf(CardNumber, Later))), cancelled);
    }
    // An ordinary change is served.
    f.prompt.answers = {Pin};
    QCOMPARE(resultOf(f.send(saveWith(QStringLiteral("456")))), QStringLiteral("updated"));
    QCOMPARE(storedCard(f, id).value(QStringLiteral("cvv")), QStringLiteral("456"));
    // A cancelled prompt gives no new tries.
    f.prompt.asked.clear();
    for (int i = 0; i < 4; ++i) {
        QCOMPARE(resultOf(f.send(saveWith(QStringLiteral("70%1").arg(i)), i % 2 + 1)), cancelled);
    }
    QCOMPARE(f.prompt.asked.size(), 4);
    QCOMPARE(resultOf(f.send(saveWith(QStringLiteral("704")))), limit);
    QCOMPARE(resultOf(f.send(saveWith(QStringLiteral("456")))), limit);
    QCOMPARE(resultOf(f.send(checkCardOf(CardNumber, NextYear))), limit);
    QCOMPARE(f.prompt.asked.size(), 4);

    // The first code of a card that has none tells nothing.
    Fixture g;
    addCard(g, CardName, {{QStringLiteral("number"), CardNumber}});
    for (int i = 0; i < 7; ++i) {
        QCOMPARE(resultOf(g.send(saveWith(QStringLiteral("70%1").arg(i)))), cancelled);
    }
}

void TestBrowserBroker::savesANewCard()
{
    Fixture f;
    QSignalSpy changed(&f.session, &VaultSession::recordsChanged);
    auto request = with(saveCardOf(CardNumber, NextYear), QStringLiteral("name"), QStringLiteral("  Visa 4242 "));
    QCOMPARE(resultOf(f.send(request)), QStringLiteral("saved"));
    QCOMPARE(changed.count(), 1);
    QCOMPARE(f.store->records().size(), 1);
    auto record = f.store->records().first();
    QCOMPARE(record.name, QStringLiteral("Visa 4242"));
    QCOMPARE(record.type, TypeName::PaymentCard);
    QCOMPARE(record.protection, QStringLiteral("Standard"));
    QCOMPARE(record.lastFour, QStringLiteral("4242"));
    QCOMPARE(record.expires, NextYear);
    QVERIFY(record.hasPayload && record.payloadShared && !record.isAccount && record.projects.isEmpty());
    QCOMPARE(storedCard(f, record.id), (QMap<QString, QString>{{QStringLiteral("number"), CardNumber},
                                                               {QStringLiteral("cardholder"), Holder}}));
    // With the code, and without a holder or an expiry.
    request = with(saveCardOf(QStringLiteral("378282246310005"), {}, {}), QStringLiteral("cvv"), QStringLiteral("1234"));
    QCOMPARE(resultOf(f.send(request)), QStringLiteral("saved"));
    record = f.store->records().last();
    QCOMPARE(record.lastFour, QStringLiteral("0005"));
    QVERIFY(record.expires.isEmpty());
    QCOMPARE(storedCard(f, record.id), (QMap<QString, QString>{{QStringLiteral("number"), QStringLiteral("378282246310005")},
                                                               {QStringLiteral("cvv"), QStringLiteral("1234")}}));
    QVERIFY(f.prompt.asked.isEmpty());
    // The catalog itself holds none of it.
    QCOMPARE(resultOf(f.send(checkCardOf(CardNumber, NextYear))), QStringLiteral("same"));
}

void TestBrowserBroker::updatesACard()
{
    Fixture f;
    const auto id = addCard(f, CardName, WholeCard);
    const auto updated = QStringLiteral("updated");
    // A renewed card: the old code must not stay beside the new expiry.
    f.prompt.answers = {Pin};
    QCOMPARE(resultOf(f.send(saveCardOf(CardNumber, Later, QStringLiteral("Other Holder")))), updated);
    QCOMPARE(f.prompt.asked, QStringList{QStringLiteral("pin")});
    QVERIFY(f.prompt.last.card && f.prompt.last.update && f.prompt.last.dropsCode);
    QCOMPARE(f.prompt.last.expires, Later);
    QCOMPARE(f.prompt.last.lastFour, QStringLiteral("4242"));
    QCOMPARE(f.store->records().size(), 1);
    auto record = f.record(id);
    QCOMPARE(record.expires, Later);
    QCOMPARE(record.lastFour, QStringLiteral("4242"));
    // What the user keeps in Vaultwerk stays as it was.
    QCOMPARE(record.name, CardName);
    QCOMPARE(record.service, QStringLiteral("Example Bank"));
    QCOMPARE(storedCard(f, id), (QMap<QString, QString>{{QStringLiteral("number"), CardNumber},
                                                        {QStringLiteral("cardholder"), Holder},
                                                        {QStringLiteral("pin"), CardPin}}));
    const auto noPrevious = [&f, &id] {
        const auto previous = readSharedPrevious(f.store->payloadDirectory(), f.store->sharedVault(),
                                                 payloadForRecord(f.record(id)).entryId, f.store->keyFor(Password));
        return !previous || previous->isEmpty();
    };
    QVERIFY(noPrevious());

    // The same card with a code that is not stored yet.
    const auto withCode = with(saveCardOf(CardNumber, Later), QStringLiteral("cvv"), QStringLiteral("456"));
    f.prompt.answers = {Pin};
    QCOMPARE(resultOf(f.send(withCode)), updated);
    QVERIFY(!f.prompt.last.dropsCode);
    QCOMPARE(storedCard(f, id).value(QStringLiteral("cvv")), QStringLiteral("456"));
    QCOMPARE(storedCard(f, id).value(QStringLiteral("pin")), CardPin);
    QVERIFY(noPrevious());

    // Nothing to do.
    f.prompt.asked.clear();
    const auto generation = f.store->sharedVault().generation;
    QCOMPARE(resultOf(f.send(withCode)), QStringLiteral("same"));
    QCOMPARE(resultOf(f.send(saveCardOf(CardNumber, Later))), QStringLiteral("same"));
    QCOMPARE(resultOf(f.send(saveCardOf(CardNumber, {}))), QStringLiteral("same"));
    QCOMPARE(f.store->sharedVault().generation, generation);
    QVERIFY(f.prompt.asked.isEmpty());
}

void TestBrowserBroker::savesACardOnlyWhenItCan()
{
    Fixture f;
    const auto id = addCard(f, CardName, WholeCard);
    const auto renewed = saveCardOf(CardNumber, Later);
    QCOMPARE(resultOf(f.send(renewed)), QStringLiteral("(cancelled)"));
    f.prompt.onAsk = [&f] { f.broker.clientLeft(1); };
    f.prompt.answers = {Pin};
    QCOMPARE(resultOf(f.send(renewed)), QStringLiteral("(cancelled)"));
    bool busy = true;
    f.session.windowBusy = [&busy] { return busy; };
    QCOMPARE(resultOf(f.send(renewed)), QStringLiteral("(busy)"));
    busy = false;
    QCOMPARE(f.record(id).expires, NextYear);
    QCOMPARE(storedCard(f, id).value(QStringLiteral("cvv")), Cvv);
    f.prompt.onAsk = [&f] { f.session.lockAll(); };
    f.prompt.answers = {Pin};
    QCOMPARE(resultOf(f.send(renewed)), QStringLiteral("(locked)"));
    QCOMPARE(resultOf(f.send(saveCardOf(SameTail, NextYear))), QStringLiteral("(locked)"));
    QCOMPARE(resultOf(f.send(checkCardOf(CardNumber, NextYear))), QStringLiteral("(locked)"));

    // One with its own password can't be told apart, so it is left alone.
    Fixture g;
    addCard(g, CardName, WholeCard, NextYear, true);
    QCOMPARE(resultOf(g.send(with(saveCardOf(CardNumber, NextYear), QStringLiteral("cvv"), Cvv))), QStringLiteral("same"));
    QCOMPARE(g.store->records().size(), 1);
    QCOMPARE(resultOf(g.send(saveCardOf(CardNumber, Later))), QStringLiteral("saved"));
    QCOMPARE(g.store->records().size(), 2);
    QVERIFY(g.prompt.asked.isEmpty());
}

void TestBrowserBroker::leavesACardTheWindowSaved()
{
    // With its details, or only the month, which is in the catalog alone.
    for (const bool details : {true, false}) {
        Fixture f;
        const auto id = addCard(f, CardName, WholeCard);
        const auto window = QDate::currentDate().addYears(3).toString(QStringLiteral("yyyy-MM"));
        f.prompt.answers = {Pin};
        f.prompt.onAsk = [&] {
            auto record = f.record(id);
            record.expires = window;
            QString error;
            if (!details) {
                QVERIFY(f.store->saveRecord(record, error));
                return;
            }
            PaymentChange change;
            change.values.insert(QStringLiteral("cvv"), QStringLiteral("789"));
            QString value;
            QVERIFY(mergePayment(record, f.stored(id), change, value, error));
            const auto staged = stageSharedPassword(f.store->payloadDirectory(), f.store->sharedVault(),
                                                    payloadForRecord(record).entryId, f.store->keyFor(Password), value, true);
            QVERIFY(staged && f.store->saveRecord(record, error, &*staged));
        };
        QCOMPARE(resultOf(f.send(saveCardOf(CardNumber, Later))), QStringLiteral("(busy)"));
        QCOMPARE(f.record(id).expires, window);
        QCOMPARE(storedCard(f, id).value(QStringLiteral("cvv")), details ? QStringLiteral("789") : Cvv);
    }
}

void TestBrowserBroker::showsThePrompt()
{
    BrowserPromptWindow prompt;
    const auto during = [](const std::function<void(QDialog*)>& action) {
        QTimer::singleShot(0, qApp, [action] {
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) {
                qFatal("The prompt did not open");
            }
            action(dialog);
        });
    };
    const auto shows = [](QDialog* dialog, const QString& text) {
        const auto labels = dialog->findChildren<QLabel*>();
        return std::any_of(labels.cbegin(), labels.cend(),
                           [&text](const QLabel* label) { return label->text().contains(text); });
    };
    ApprovalRequest request{.site = QStringLiteral("login.example.com"),
                            .storedSite = QStringLiteral("shop.example.com"),
                            .name = QStringLiteral("<i>Work"),
                            .account = QStringLiteral("<b>user")};
    const auto other = QStringLiteral("Saved for shop.example.com, this page is login.example.com.");
    bool named = false;
    during([&](QDialog* dialog) {
        auto* input = dialog->findChild<QLineEdit*>();
        QCOMPARE(dialog->windowTitle(), QStringLiteral("Fill a login"));
        QVERIFY(dialog->windowFlags() & Qt::WindowStaysOnTopHint);
        QVERIFY(shows(dialog, other) && shows(dialog, QStringLiteral("login.example.com")) && shows(dialog, request.account));
        named = shows(dialog, request.name);
        QVERIFY(!dialog->findChild<QLabel*>(QStringLiteral("promptProblem")));
        QCOMPARE(input->echoMode(), QLineEdit::Password);
        QTest::keyClicks(input, Pin);
        QTest::keyClick(input, Qt::Key_Return);
    });
    QCOMPARE(prompt.pin(request, {}).value_or(QString()), Pin);
    QVERIFY(named);

    request.storedSite = request.site;
    during([&](QDialog* dialog) {
        QVERIFY(!shows(dialog, QStringLiteral("Saved for")));
        QVERIFY(shows(dialog, QStringLiteral("wrong once")));
        QTest::keyClicks(dialog->findChild<QLineEdit*>(), Pin);
        QTest::keyClick(dialog, Qt::Key_Escape);
    });
    QVERIFY(!prompt.pin(request, QStringLiteral("wrong once")));

    request.update = true;
    during([&](QDialog* dialog) {
        // First, because a failed check leaves here with the dialog open.
        dialog->reject();
        QCOMPARE(dialog->windowTitle(), QStringLiteral("Update a password"));
        QVERIFY(!shows(dialog, QStringLiteral("Windows Hello")));
        QVERIFY(shows(dialog, QStringLiteral("replaces the saved one")));
    });
    QVERIFY(!prompt.pin(request, {}));
    request.replaces = false;
    during([&](QDialog* dialog) {
        dialog->reject();
        QVERIFY(!shows(dialog, QStringLiteral("replaces")));
        QVERIFY(shows(dialog, QStringLiteral("no password yet")));
    });
    QVERIFY(!prompt.pin(request, {}));

    request.update = false;
    request.seed = QStringLiteral("<i>Seed");
    during([&](QDialog* dialog) {
        dialog->reject();
        QCOMPARE(dialog->windowTitle(), QStringLiteral("Fill a 2FA code"));
        QVERIFY(shows(dialog, request.seed) && shows(dialog, request.name));
    });
    QVERIFY(!prompt.pin(request, {}));
    during([&](QDialog* dialog) {
        dialog->reject();
        QVERIFY(shows(dialog, QStringLiteral("Password of the 2FA item")));
    });
    QVERIFY(!prompt.ownPassword(request, {}));

    // A card: the shop, and the company its fields come from.
    const auto warning = QStringLiteral("Vaultwerk doesn't know this payment company. Go on only if you trust it.");
    ApprovalRequest card{.site = QStringLiteral("shop.example"), .name = QStringLiteral("<i>Card")};
    card.card = true;
    card.lastFour = QStringLiteral("4242");
    during([&](QDialog* dialog) {
        dialog->reject();
        QCOMPARE(dialog->windowTitle(), QStringLiteral("Fill this card?"));
        QVERIFY(shows(dialog, card.name) && shows(dialog, QStringLiteral("... 4242")));
        QVERIFY(shows(dialog, QStringLiteral("Shop: shop.example")));
        QVERIFY(shows(dialog, QStringLiteral("Windows Hello comes next.")));
        QVERIFY(!shows(dialog, QStringLiteral("Card fields from")) && !shows(dialog, warning));
        QVERIFY(!shows(dialog, QStringLiteral("Saved for")));
    });
    QVERIFY(!prompt.pin(card, {}));
    card.payee = QStringLiteral("js.stripe.com");
    for (const bool known : {true, false}) {
        card.knownPayee = known;
        during([&](QDialog* dialog) {
            dialog->reject();
            QVERIFY(shows(dialog, QStringLiteral("Card fields from: js.stripe.com")));
            QCOMPARE(shows(dialog, warning), !known);
        });
        QVERIFY(!prompt.pin(card, {}));
    }
    card.payee.clear();
    card.update = true;
    card.expires = QStringLiteral("2029-08");
    for (const bool drops : {true, false}) {
        card.dropsCode = drops;
        during([&](QDialog* dialog) {
            dialog->reject();
            QCOMPARE(dialog->windowTitle(), QStringLiteral("Update this card?"));
            QVERIFY(shows(dialog, QStringLiteral("... 4242")) && shows(dialog, QStringLiteral("Shop: shop.example")));
            QVERIFY(shows(dialog, QStringLiteral("Expires: 08/2029")));
            QCOMPARE(shows(dialog, QStringLiteral("The stored security code is removed")), drops);
            QVERIFY(!shows(dialog, QStringLiteral("Windows Hello")));
        });
        QVERIFY(!prompt.pin(card, {}));
    }

    // Nothing of a long text is cut off, as when a browser connects.
    QString cut = QStringLiteral("not shown");
    during([&](QDialog* dialog) {
        cut.clear();
        for (const auto* label : dialog->findChildren<QLabel*>()) {
            if (label->height() < label->heightForWidth(label->width())) {
                cut = label->text();
            }
        }
        dialog->reject();
    });
    QVERIFY(!prompt.masterPassword(QStringLiteral("Only continue if you just clicked Connect in the browser.\n%1")
                                       .arg(QStringLiteral("This browser can then see your user names. ").repeated(6)),
                                   {}));
    QCOMPARE(cut, QString());

    for (int kind = 0; kind < 3; ++kind) {
        QPointer<QDialog> open;
        during([&](QDialog* dialog) {
            open = dialog;
            dialog->findChild<QLineEdit*>()->setText(Pin);
            prompt.dismiss();
        });
        QVERIFY(!(kind == 0   ? prompt.pin(request, {})
                  : kind == 1 ? prompt.masterPassword(QStringLiteral("reason"), {})
                              : prompt.ownPassword(request, {})));
        QVERIFY(!open);
    }
    prompt.dismiss();
}

// An address can begin like that of a known company. The end says whose it is.
void TestBrowserBroker::showsTheEndOfALongAddress()
{
    const auto part = QString(60, QLatin1Char('a'));
    const auto host = QStringLiteral("js.stripe.com.%1.%1.%1.evil.example").arg(part);
    QVERIFY(host.size() > 200);
    const auto belongs = QStringLiteral("Belongs to: evil.example");

    BrowserPromptWindow prompt;
    // What the open window shows, without the places to break a line, or nothing when any of it is cut off.
    QString shown;
    const auto look = [&shown] {
        QTimer::singleShot(0, qApp, [&shown] {
            shown.clear();
            auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
            if (!dialog) {
                qFatal("The prompt did not open");
            }
            QStringList lines;
            bool cut = !dialog->screen()->availableGeometry().contains(QRect(dialog->pos(), dialog->size()));
            for (const auto* label : dialog->findChildren<QLabel*>()) {
                const auto needed = label->fontMetrics().boundingRect(QRect(0, 0, label->width(), 10000),
                                                                      Qt::TextWordWrap, label->text());
                cut = cut || needed.width() > label->width() || needed.height() > label->height()
                      || !dialog->rect().contains(QRect(label->mapTo(dialog, QPoint()), label->size()));
                lines.append(label->text().remove(QChar(0x200B)));
            }
            dialog->reject();
            shown = cut ? QStringLiteral("cut off") : lines.join(QLatin1Char('\n'));
        });
    };

    ApprovalRequest card{.site = QStringLiteral("shop.example"), .name = CardName};
    card.card = true;
    card.lastFour = QStringLiteral("4242");
    card.payee = host;
    look();
    QVERIFY(!prompt.pin(card, {}));
    QVERIFY2(shown.contains(QStringLiteral("Card fields from: %1\n%2").arg(host, belongs)), qPrintable(shown));
    card.payee.clear();
    card.site = host + QStringLiteral(":8443");
    look();
    QVERIFY(!prompt.ownPassword(card, {}));
    QVERIFY2(shown.contains(QStringLiteral("Shop: %1:8443\n%2").arg(host, belongs)), qPrintable(shown));

    // A login, with everything that can be long.
    ApprovalRequest login{.site = host,
                          .storedSite = QStringLiteral("other.") + host.mid(14),
                          .name = QString(100, QLatin1Char('W')),
                          .account = QString(200, QLatin1Char('W'))};
    look();
    QVERIFY(!prompt.pin(login, {}));
    QVERIFY2(shown.contains(QStringLiteral("Site: %1\n%2").arg(host, belongs)), qPrintable(shown));
    QVERIFY(shown.contains(QStringLiteral("Saved for %1, this page is %2.").arg(login.storedSite, host)));

    // The master password text, as the broker puts it together.
    Fixture f;
    f.hello.reason = QStringLiteral("not set up");
    addCard(f, CardName, WholeCard);
    f.add(QStringLiteral("Work"), QStringLiteral("https://") + host, QStringLiteral("user"), Value);
    fillCard(f, cardHandle(f, CardName, QStringLiteral("https://") + host));
    // What is compared and passed on is the address itself.
    QVERIFY(!f.prompt.lastReason.contains(QChar(0x200B)));
    look();
    QVERIFY(!prompt.masterPassword(f.prompt.lastReason, {}));
    QVERIFY2(shown.contains(QStringLiteral("Card fields from: %1\n%2").arg(host, belongs)), qPrintable(shown));
    const auto accounts = f.find(QStringLiteral("https://") + host);
    f.fill(accounts.first().toObject().value(QStringLiteral("handle")).toString());
    look();
    QVERIFY(!prompt.masterPassword(f.prompt.lastReason, {}));
    QVERIFY2(shown.contains(QStringLiteral("Fill the login Work at %1.\n%2").arg(host, belongs)), qPrintable(shown));

    // Only when it says something new, and not for an address that has none.
    for (const auto& plain : {QStringLiteral("shop.example"), QStringLiteral("192.0.2.7:8443")}) {
        card.site = plain;
        look();
        QVERIFY(!prompt.pin(card, {}));
        QVERIFY(shown.contains(QStringLiteral("Shop: ") + plain) && !shown.contains(QStringLiteral("Belongs to")));
    }
}

int main(int argc, char* argv[])
{
    QApplication app(argc, argv);
    if (!Crypto::init()) {
        return 1;
    }
    TestBrowserBroker test;
    return QTest::qExec(&test, argc, argv);
}
#include "TestBrowserBroker.moc"
