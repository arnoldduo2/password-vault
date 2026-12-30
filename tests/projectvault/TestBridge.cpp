/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/BridgeProtocol.h"
#include "projectvault/BridgeServer.h"
#include "projectvault/BrowserRegistration.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLocalSocket>
#include <QProcess>
#include <QSettings>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <QUuid>
#include <QtEndian>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
// After windows.h, which it needs.
#include <sddl.h>

using namespace ProjectVault;

namespace
{
QByteArray withLength(const QByteArray& body, quint32 length)
{
    QByteArray bytes(4, 0);
    qToLittleEndian(length, bytes.data());
    return bytes + body;
}

QByteArray raw(const QByteArray& body)
{
    return withLength(body, static_cast<quint32>(body.size()));
}

QJsonObject request(int id, const QString& type)
{
    return {{QStringLiteral("v"), BridgeVersion}, {QStringLiteral("id"), id}, {QStringLiteral("type"), type}};
}

QString testPipe()
{
    return QStringLiteral("vaultwerk-test-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
}

// A helper started as a browser does it: requests on its standard input, answers on its standard output.
class Helper
{
public:
    explicit Helper(const QString& program = QStringLiteral(VAULTWERK_BRIDGE))
    {
        m_process.start(program, {});
    }
    ~Helper()
    {
        m_process.kill();
        m_process.waitForFinished();
    }
    QProcess& process()
    {
        return m_process;
    }
    void send(const QByteArray& bytes)
    {
        m_process.write(bytes);
    }
    std::optional<QJsonObject> next()
    {
        std::optional<QJsonObject> message;
        QElapsedTimer timer;
        timer.start();
        while (!(message = m_reader.next()) && timer.elapsed() < 8000) {
            QTest::qWait(10);
            m_reader.feed(m_process.readAllStandardOutput());
        }
        return message;
    }
    QString error(int id, const QString& type)
    {
        send(frame(request(id, type)));
        const auto reply = next();
        return reply && reply->value(QStringLiteral("id")) == id && !reply->value(QStringLiteral("ok")).toBool()
                   ? reply->value(QStringLiteral("error")).toString()
                   : QStringLiteral("no error reply");
    }

private:
    QProcess m_process;
    FrameReader m_reader;
};

// A copy of this program named vaultwerk.exe stands in for the application beside a copy of the helper.
int standInForVaultwerk()
{
    BridgeServer server([](quint32 pid) { return isNeighbour(pid, QStringLiteral("vaultwerk-bridge.exe")); });
    QObject::connect(&server, &BridgeServer::received, &server, [&server](quint64 client, QJsonObject message) {
        const auto type = message.value(QStringLiteral("type")).toString();
        if (type == QStringLiteral("quit")) {
            QCoreApplication::quit();
            return;
        }
        message.insert(QStringLiteral("ok"), true);
        server.reply(client, message);
        if (type == QStringLiteral("event")) {
            server.broadcast({{QStringLiteral("v"), BridgeVersion}, {QStringLiteral("event"), QStringLiteral("state")}});
        }
    });
    QTimer::singleShot(30000, QCoreApplication::instance(), &QCoreApplication::quit);
    return server.listen(bridgePipeName()) ? QCoreApplication::exec() : 1;
}
} // namespace

class TestBridge : public QObject
{
    Q_OBJECT

private slots:
    void readsFrames();
    void refusesBadFrames_data();
    void refusesBadFrames();
    void limitsWhatItWrites();
    void wipesSecrets();
    void readsFramesOfOneWriteAtOnce();
    void stopsReadingAClientThatLeft();
    void disconnectsAnUntrustedProgram();
    void repliesOnlyToTheClient();
    void readsOnWhileARequestIsAnswered();
    void leavesATakenPipeAlone();
    void disconnectsAClientThatSendsGarbage();
    void helperAnswersWithoutVaultwerk();
    void helperRefusesAnotherServer();
    void helperRelaysToItsOwnVaultwerk();
    void registersABrowser();
    void repairsTheRegistration();
    void allowsOnlyOurExtension();
};

void TestBridge::readsFrames()
{
    const auto first = request(1, QStringLiteral("status"));
    const QJsonObject second{{QStringLiteral("name"), QString::fromUtf8("M\xc3\xbcller \xe2\x82\xac")}};

    FrameReader single;
    const auto bytes = frame(first);
    for (qsizetype i = 0; i < bytes.size(); ++i) {
        QVERIFY(!single.next());
        single.feed(bytes.mid(i, 1));
    }
    QCOMPARE(single.next().value(), first);
    QVERIFY(!single.next());
    QVERIFY(!single.failed());

    FrameReader both;
    both.feed(frame(first) + frame(second));
    QCOMPARE(both.next().value(), first);
    QCOMPARE(both.next().value(), second);
    QVERIFY(!both.next());

    FrameReader cut;
    cut.feed(bytes.chopped(1));
    QVERIFY(!cut.next());
    QVERIFY(!cut.failed());
}

void TestBridge::refusesBadFrames_data()
{
    QTest::addColumn<QByteArray>("bytes");
    QTest::newRow("too long") << withLength("{}", MaxFrame + 1);
    QTest::newRow("longest length") << withLength("{}", 0xffffffff);
    QTest::newRow("empty") << withLength({}, 0);
    QTest::newRow("invalid UTF-8") << raw("{\"type\":\"\xff\xfe\"}");
    QTest::newRow("array") << raw("[1]");
    QTest::newRow("not JSON") << raw("hello");
    QTest::newRow("two objects") << raw("{}{}");
}

void TestBridge::refusesBadFrames()
{
    QFETCH(QByteArray, bytes);
    FrameReader reader;
    reader.feed(bytes);
    QVERIFY(!reader.next());
    QVERIFY(reader.failed());
    // Nothing after it is trusted, because the start of the next frame is not known.
    reader.feed(frame(request(1, QStringLiteral("status"))));
    QVERIFY(!reader.next());
}

void TestBridge::limitsWhatItWrites()
{
    const auto key = QStringLiteral("a");
    const auto overhead = frame({{key, QString()}}).size() - 4;
    const auto fits = frame({{key, QString(MaxFrame - overhead, QLatin1Char('x'))}});
    QCOMPARE(fits.size(), static_cast<qsizetype>(MaxFrame) + 4);
    FrameReader reader;
    reader.feed(fits);
    QVERIFY(reader.next());
    QVERIFY(frame({{key, QString(MaxFrame - overhead + 1, QLatin1Char('x'))}}).isEmpty());
}

void TestBridge::wipesSecrets()
{
    const auto password = QStringLiteral("password");
    const auto token = QStringLiteral("token");
    const auto code = QStringLiteral("code");
    const auto number = QStringLiteral("number");
    const auto cvv = QStringLiteral("cvv");
    for (const auto& value : {QStringLiteral("dummy value"), QString::fromUtf8("dummy \xc3\xa9 \xe2\x82\xac value")}) {
        const QJsonObject written{{password, value}, {token, QStringLiteral("dummy token")}, {code, QStringLiteral("012345")},
                                  {number, QStringLiteral("4242424242424242")}, {cvv, QStringLiteral("123")},
                                  {QStringLiteral("type"), QStringLiteral("save")}};
        // Built here, and as it is read from a frame.
        FrameReader reader;
        reader.feed(frame(written));
        const auto read = reader.next();
        QVERIFY(read);
        for (const auto& message : {written, *read}) {
            const auto shared = message;
            QCOMPARE(shared.value(password).toString(), value);
            wipeSecrets(message);
            for (const auto& field : {password, token, code, number, cvv}) {
                const auto left = shared.value(field).toString();
                QVERIFY(!left.isEmpty() && left.count(QChar()) == left.size());
            }
            QCOMPARE(shared.value(QStringLiteral("type")).toString(), QStringLiteral("save"));
        }
    }
    wipeSecrets({});
    wipeSecrets({{password, 5}, {token, QString()}});
}

// The second one must not wait until the first one's dialog is closed.
void TestBridge::readsFramesOfOneWriteAtOnce()
{
    BridgeServer server([](quint32) { return true; });
    const auto name = testPipe();
    QVERIFY(server.listen(name));
    QList<int> received;
    qsizetype during = 0;
    connect(&server, &BridgeServer::received, this, [&](quint64, const QJsonObject& message) {
        received.append(message.value(QStringLiteral("id")).toInt());
        if (received.size() == 1) {
            during = QTest::qWaitFor([&received] { return received.size() == 3; }, 2000) ? received.size() : 0;
        }
    });
    QLocalSocket client;
    client.connectToServer(name);
    // A new connection is read twice, which would hide the wait.
    client.write(frame(request(0, QStringLiteral("status"))));
    QTRY_COMPARE(received.size(), 1);
    QTRY_COMPARE(during, 0);
    QTest::qWait(50);
    received.clear();
    client.write(frame(request(1, QStringLiteral("fill"))) + frame(request(2, QStringLiteral("find")))
                 + frame(request(3, QStringLiteral("status"))));
    QTRY_COMPARE(received.size(), 3);
    QTRY_COMPARE(during, 3);
    QCOMPARE(received, (QList<int>{1, 2, 3}));
}

void TestBridge::stopsReadingAClientThatLeft()
{
    const auto three = frame(request(1, QStringLiteral("fill"))) + frame(request(2, QStringLiteral("find")))
                       + frame(request(3, QStringLiteral("status")));
    // The connection ends between the first and the second one.
    {
        BridgeServer server([](quint32) { return true; });
        QSignalSpy left(&server, &BridgeServer::left);
        const auto name = testPipe();
        QVERIFY(server.listen(name));
        int received = 0;
        connect(&server, &BridgeServer::received, this, [&] {
            ++received;
            server.close();
            QTest::qWait(50);
        });
        QLocalSocket client;
        client.connectToServer(name);
        client.write(three);
        QTRY_COMPARE(received, 1);
        QTest::qWait(100);
        QCOMPARE(received, 1);
        QCOMPARE(left.count(), 1);
    }
    // The browser leaves while the first and the second one are being answered.
    BridgeServer server([](quint32) { return true; });
    QSignalSpy left(&server, &BridgeServer::left);
    const auto name = testPipe();
    QVERIFY(server.listen(name));
    QLocalSocket client;
    int received = 0;
    int finished = 0;
    connect(&server, &BridgeServer::received, this, [&](quint64 id) {
        if (++received == 2) {
            client.abort();
        }
        if (received <= 2) {
            QTest::qWaitFor([&left] { return left.count() == 1; }, 2000);
        }
        server.reply(id, {{QStringLiteral("id"), 1}});
        ++finished;
    });
    client.connectToServer(name);
    client.write(three);
    QTRY_COMPARE(left.count(), 1);
    QTRY_VERIFY(finished >= 2);
    const auto before = received;
    QTest::qWait(100);
    QCOMPARE(received, before);
    QCOMPARE(finished, received);
}

void TestBridge::disconnectsAnUntrustedProgram()
{
    quint32 asked = 0;
    BridgeServer server([&asked](quint32 pid) {
        asked = pid;
        return false;
    });
    QSignalSpy received(&server, &BridgeServer::received);
    const auto name = testPipe();
    QVERIFY(server.listen(name));
    QLocalSocket client;
    client.connectToServer(name);
    client.write(frame(request(1, QStringLiteral("status"))));
    QTRY_COMPARE(client.state(), QLocalSocket::UnconnectedState);
    QCOMPARE(asked, static_cast<quint32>(QCoreApplication::applicationPid()));
    QCOMPARE(received.count(), 0);
    QCOMPARE(QFileInfo(programPath(asked)), QFileInfo(QCoreApplication::applicationFilePath()));
}

void TestBridge::repliesOnlyToTheClient()
{
    BridgeServer server([](quint32) { return true; });
    QSignalSpy received(&server, &BridgeServer::received);
    QSignalSpy left(&server, &BridgeServer::left);
    const auto name = testPipe();
    QVERIFY(server.listen(name));
    QLocalSocket one;
    QLocalSocket two;
    one.connectToServer(name);
    one.write(frame(request(1, QStringLiteral("status"))));
    QTRY_COMPARE(received.count(), 1);
    two.connectToServer(name);
    two.write(frame(request(2, QStringLiteral("status"))));
    QTRY_COMPARE(received.count(), 2);
    const auto first = received.at(0).at(0).toULongLong();
    const auto second = received.at(1).at(0).toULongLong();
    QVERIFY(first != second);

    const QJsonObject answer{{QStringLiteral("id"), 2}};
    server.reply(second, answer);
    QTRY_VERIFY(two.bytesAvailable() > 0);
    QTest::qWait(50);
    QCOMPARE(one.bytesAvailable(), 0);
    FrameReader reader;
    reader.feed(two.readAll());
    QCOMPARE(reader.next().value(), answer);

    server.broadcast({{QStringLiteral("event"), QStringLiteral("state")}});
    QTRY_VERIFY(one.bytesAvailable() > 0);
    QTRY_VERIFY(two.bytesAvailable() > 0);

    one.disconnectFromServer();
    QTRY_COMPARE(left.count(), 1);
    QCOMPARE(left.at(0).at(0).toULongLong(), first);
    server.reply(first, answer);
    server.close();
    QTRY_COMPARE(two.state(), QLocalSocket::UnconnectedState);
}

// A request can show a dialog, and what the same browser sends meanwhile must still arrive.
void TestBridge::readsOnWhileARequestIsAnswered()
{
    BridgeServer server([](quint32) { return true; });
    const auto name = testPipe();
    QVERIFY(server.listen(name));
    QLocalSocket client;
    QSignalSpy left(&server, &BridgeServer::left);
    int during = 0;
    int received = 0;
    bool leftDuring = false;
    connect(&server, &BridgeServer::received, this, [&](quint64, const QJsonObject&) {
        if (++received == 2) {
            client.write(frame(request(3, QStringLiteral("find"))));
            during = QTest::qWaitFor([&received] { return received == 3; }, 2000) ? received : 0;
            client.disconnectFromServer();
            leftDuring = QTest::qWaitFor([&left] { return left.count() == 1; }, 2000);
        }
    });
    client.connectToServer(name);
    client.write(frame(request(1, QStringLiteral("status"))));
    QTRY_COMPARE(received, 1);
    client.write(frame(request(2, QStringLiteral("fill"))));
    QTRY_VERIFY(received >= 2);
    QTRY_COMPARE(during, 3);
    QVERIFY(leftDuring);
}

// Two Vaultwerk processes with different data directories use the same name: the first one keeps it.
void TestBridge::leavesATakenPipeAlone()
{
    const auto name = testPipe();
    BridgeServer first([](quint32) { return true; });
    BridgeServer second([](quint32) { return true; });
    QSignalSpy received(&first, &BridgeServer::received);
    QSignalSpy misled(&second, &BridgeServer::received);
    QVERIFY(first.listen(name));
    QVERIFY(!second.listen(name));
    for (int i = 0; i < 3; ++i) {
        QLocalSocket client;
        client.connectToServer(name);
        client.write(frame(request(i, QStringLiteral("status"))));
        QTRY_COMPARE(received.count(), i + 1);
    }
    second.close();
    QVERIFY(!second.listen(name));
    QCOMPARE(misled.count(), 0);
    // Once it is free, the other one can have it.
    first.close();
    QVERIFY(second.listen(name));
}

void TestBridge::disconnectsAClientThatSendsGarbage()
{
    BridgeServer server([](quint32) { return true; });
    QSignalSpy received(&server, &BridgeServer::received);
    QSignalSpy left(&server, &BridgeServer::left);
    const auto name = testPipe();
    QVERIFY(server.listen(name));
    QLocalSocket client;
    client.connectToServer(name);
    client.write(raw("[1]") + frame(request(1, QStringLiteral("status"))));
    QTRY_COMPARE(client.state(), QLocalSocket::UnconnectedState);
    QCOMPARE(received.count(), 0);
    QTRY_COMPARE(left.count(), 1);
}

void TestBridge::helperAnswersWithoutVaultwerk()
{
    Helper helper;
    QVERIFY(helper.process().waitForStarted());
    QCOMPARE(helper.error(7, QStringLiteral("status")), QStringLiteral("notRunning"));
    QCOMPARE(helper.error(8, QStringLiteral("fill")), QStringLiteral("notRunning"));
#ifdef QT_NO_DEBUG
    // Passwords pass through it, so other programs of this user can't read its memory. Vaultwerk still sees what it is.
    const auto pid = static_cast<DWORD>(helper.process().processId());
    const auto opens = [pid](DWORD access) {
        const HANDLE process = OpenProcess(access, FALSE, pid);
        if (process) {
            CloseHandle(process);
        }
        return process != nullptr;
    };
    QVERIFY(opens(PROCESS_QUERY_LIMITED_INFORMATION));
    QVERIFY(!opens(PROCESS_VM_READ));
    QVERIFY(!opens(PROCESS_DUP_HANDLE));
    QVERIFY(!opens(WRITE_DAC));
#endif
    helper.process().closeWriteChannel();
    QTRY_COMPARE_WITH_TIMEOUT(helper.process().state(), QProcess::NotRunning, 1000);

    Helper broken;
    broken.send(raw("[1]"));
    QTRY_COMPARE_WITH_TIMEOUT(broken.process().state(), QProcess::NotRunning, 3000);
    QVERIFY(broken.process().readAllStandardOutput().isEmpty());
}

void TestBridge::helperRefusesAnotherServer()
{
    // This test is not the vaultwerk.exe beside the helper.
    BridgeServer server([](quint32) { return true; });
    QSignalSpy received(&server, &BridgeServer::received);
    QVERIFY(server.listen(bridgePipeName()));
    Helper helper;
    QCOMPARE(helper.error(1, QStringLiteral("status")), QStringLiteral("notRunning"));
    QCOMPARE(received.count(), 0);
}

void TestBridge::helperRelaysToItsOwnVaultwerk()
{
    QTemporaryDir folder;
    const QDir directory(folder.path());
    const auto bridge = directory.filePath(QStringLiteral("vaultwerk-bridge.exe"));
    QVERIFY(QFile::copy(QStringLiteral(VAULTWERK_BRIDGE), bridge));
    QVERIFY(QFile::copy(QCoreApplication::applicationFilePath(), directory.filePath(QStringLiteral("vaultwerk.exe"))));

    Helper helper(bridge);
    QCOMPARE(helper.error(1, QStringLiteral("status")), QStringLiteral("notRunning"));
    helper.send(frame(request(2, QStringLiteral("launch"))));
    auto reply = helper.next();
    QVERIFY(reply);
    QCOMPARE(reply->value(QStringLiteral("id")).toInt(), 2);
    QVERIFY(reply->value(QStringLiteral("ok")).toBool());

    // The helper connects by itself at the next request once the program listens.
    auto status = request(3, QStringLiteral("status"));
    status.insert(QStringLiteral("name"), QString::fromUtf8("\xe2\x82\xac"));
    QElapsedTimer timer;
    timer.start();
    do {
        QTest::qWait(50);
        helper.send(frame(status));
        reply = helper.next();
    } while (reply && !reply->value(QStringLiteral("ok")).toBool() && timer.elapsed() < 10000);
    status.insert(QStringLiteral("ok"), true);
    QCOMPARE(reply.value_or(QJsonObject()), status);

    helper.send(frame(request(4, QStringLiteral("event"))));
    QCOMPARE(helper.next().value_or(QJsonObject()).value(QStringLiteral("id")).toInt(), 4);
    QCOMPARE(helper.next().value_or(QJsonObject()).value(QStringLiteral("event")).toString(), QStringLiteral("state"));

    // An update can replace the helper soon after Vaultwerk closes, although the browser still holds it open.
    helper.send(frame(request(5, QStringLiteral("quit"))));
    QTRY_COMPARE_WITH_TIMEOUT(helper.process().state(), QProcess::NotRunning, 1500);
    // QTRY_VERIFY asks once more after success, so it can't hold remove() alone.
    QTRY_VERIFY(!QFile::exists(bridge) || QFile::remove(bridge));
}

void TestBridge::registersABrowser()
{
    // A private registry path: the browsers never look there.
    const auto root = QStringLiteral("Software\\VaultwerkTest-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
    const auto key = [&root](const QString& vendor) {
        return QStringLiteral("HKEY_CURRENT_USER\\") + root + vendor
               + QStringLiteral("\\NativeMessagingHosts\\com.vaultwerk.bridge");
    };
    const auto value = [&key](const QString& vendor) {
        return QSettings(key(vendor), QSettings::NativeFormat).value(QStringLiteral(".")).toString();
    };
    const auto bridge = QStringLiteral("C:/Program Files/Vaultwerk/vaultwerk-bridge.exe");
    QString error;
    QVERIFY2(registerBrowser(Browser::Chrome, bridge, error, root), qPrintable(error));
    QVERIFY2(registerBrowser(Browser::Edge, bridge, error, root), qPrintable(error));
    QVERIFY2(registerBrowser(Browser::Brave, bridge, error, root), qPrintable(error));

    const auto manifest = value(QStringLiteral("\\Google\\Chrome"));
    QVERIFY(manifest.endsWith(QStringLiteral("\\Vaultwerk\\browser\\com.vaultwerk.bridge.json")));
    QCOMPARE(value(QStringLiteral("\\Microsoft\\Edge")), manifest);
    QCOMPARE(value(QStringLiteral("\\BraveSoftware\\Brave-Browser")), manifest);
    QFile file(manifest);
    QVERIFY(file.open(QIODevice::ReadOnly));
    const auto host = QJsonDocument::fromJson(file.readAll()).object();
    file.close();
    QCOMPARE(host.value(QStringLiteral("name")).toString(), QStringLiteral("com.vaultwerk.bridge"));
    QCOMPARE(host.value(QStringLiteral("type")).toString(), QStringLiteral("stdio"));
    QCOMPARE(host.value(QStringLiteral("path")).toString(), QDir::toNativeSeparators(bridge));

    unregisterBrowser(Browser::Chrome, root);
    QVERIFY(value(QStringLiteral("\\Google\\Chrome")).isEmpty());
    QCOMPARE(value(QStringLiteral("\\Microsoft\\Edge")), manifest);
    QVERIFY(QFile::exists(manifest));
    unregisterBrowser(Browser::Edge, root);
    unregisterBrowser(Browser::Brave, root);
    // The last browser takes the manifest with it.
    QVERIFY(!QFile::exists(manifest));
    QSettings(QStringLiteral("HKEY_CURRENT_USER\\Software"), QSettings::NativeFormat).remove(root.section(QLatin1Char('\\'), 1));
}

void TestBridge::repairsTheRegistration()
{
    const auto root = QStringLiteral("Software\\VaultwerkTest-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
    const auto manifest = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation)
                          + QStringLiteral("/Vaultwerk/browser/com.vaultwerk.bridge.json");
    const auto content = [&manifest] {
        QFile file(manifest);
        return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
    };
    const auto old = QStringLiteral("C:/Old place/vaultwerk-bridge.exe");
    // Any file does as the helper of the new place.
    const auto here = QCoreApplication::applicationFilePath();
    QString error;
    // Left by a run that was cut off.
    QFile::remove(manifest);

    // Nobody turned it on: nothing is written.
    repairRegistration(here, root);
    QVERIFY(!QFile::exists(manifest));
    QVERIFY(!isRegistered(Browser::Chrome, root));

    QVERIFY2(registerBrowser(Browser::Chrome, old, error, root), qPrintable(error));
    QVERIFY(isRegistered(Browser::Chrome, root));
    repairRegistration(QStringLiteral("C:/No such place/vaultwerk-bridge.exe"), root);
    QCOMPARE(content(), hostManifest(old));
    repairRegistration(here, root);
    QCOMPARE(content(), hostManifest(here));
    QVERIFY(isRegistered(Browser::Chrome, root));
    QVERIFY(!isRegistered(Browser::Edge, root) && !isRegistered(Browser::Brave, root));
    // The file can be lost too.
    QVERIFY(QFile::remove(manifest));
    repairRegistration(here, root);
    QCOMPARE(content(), hostManifest(here));

    // Another choice: the chosen browsers only, and on a failure exactly what was there.
    const auto registered = [&root] {
        QStringList names;
        for (const auto browser : registeredBrowsers(root)) {
            names.append(browserName(browser));
        }
        return names.join(QLatin1Char(' '));
    };
    const auto works = [](QString&) { return true; };
    QVERIFY(changeRegistration({Browser::Chrome, Browser::Edge}, old, works, error, root));
    QCOMPARE(registered(), QStringLiteral("Chrome Edge"));
    const auto fails = [](QString& why) {
        why = QStringLiteral("dummy reason");
        return false;
    };
    QVERIFY(!changeRegistration({Browser::Edge, Browser::Brave}, here, fails, error, root));
    QCOMPARE(error, QStringLiteral("dummy reason"));
    QCOMPARE(registered(), QStringLiteral("Chrome Edge"));
    QCOMPARE(content(), hostManifest(old));
    // Windows refuses the second one: its key can only be read.
    const auto brave = (root + QStringLiteral("\\BraveSoftware")).toStdWString();
    QCOMPARE(RegDeleteTreeW(HKEY_CURRENT_USER, brave.c_str()), ERROR_SUCCESS);
    const auto allow = [&brave](const wchar_t* access) {
        HKEY key = nullptr;
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        const bool done =
            RegCreateKeyExW(HKEY_CURRENT_USER, brave.c_str(), 0, nullptr, 0, WRITE_DAC, nullptr, &key, nullptr)
                == ERROR_SUCCESS
            && ConvertStringSecurityDescriptorToSecurityDescriptorW(access, SDDL_REVISION_1, &descriptor, nullptr)
            && RegSetKeySecurity(key, DACL_SECURITY_INFORMATION, descriptor) == ERROR_SUCCESS;
        LocalFree(descriptor);
        RegCloseKey(key);
        return done;
    };
    QVERIFY(allow(L"D:P(A;;KRWD;;;WD)"));
    bool saved = false;
    const auto notes = [&saved](QString&) { return saved = true; };
    QVERIFY(!changeRegistration({Browser::Edge, Browser::Brave}, here, notes, error, root));
    QVERIFY(!saved && error.contains(QStringLiteral("could not be registered")));
    QCOMPARE(registered(), QStringLiteral("Chrome Edge"));
    QCOMPARE(content(), hostManifest(old));
    QVERIFY(changeRegistration({Browser::Edge}, here, notes, error, root));
    QVERIFY(saved);
    QCOMPARE(registered(), QStringLiteral("Edge"));
    QCOMPARE(content(), hostManifest(here));

    unregisterBrowser(Browser::Edge, root);
    QVERIFY(!isRegistered(Browser::Edge, root));
    // Nothing registered before, and nothing after a failure.
    QVERIFY(!changeRegistration({Browser::Chrome}, here, fails, error, root));
    QCOMPARE(registered(), QString());
    QVERIFY(!QFile::exists(manifest));
    QVERIFY(allow(L"D:P(A;;KA;;;WD)"));
    QSettings(QStringLiteral("HKEY_CURRENT_USER\\Software"), QSettings::NativeFormat).remove(root.section(QLatin1Char('\\'), 1));
}

void TestBridge::allowsOnlyOurExtension()
{
    QFile file(QStringLiteral(VAULTWERK_EXTENSION "/manifest.json"));
    QVERIFY(file.open(QIODevice::ReadOnly));
    const auto extension = QJsonDocument::fromJson(file.readAll()).object();
    const auto key = QByteArray::fromBase64(extension.value(QStringLiteral("key")).toString().toLatin1());
    QVERIFY(!key.isEmpty());
    // A browser derives the ID from the key: half of its SHA-256, written with the letters a to p.
    QString id;
    for (const char digit : QCryptographicHash::hash(key, QCryptographicHash::Sha256).first(16).toHex()) {
        id += QLatin1Char(static_cast<char>('a' + QByteArray("0123456789abcdef").indexOf(digit)));
    }
    const auto origins = QJsonDocument::fromJson(hostManifest(QStringLiteral("C:/x.exe")))
                             .object()
                             .value(QStringLiteral("allowed_origins"))
                             .toArray();
    QCOMPARE(origins, QJsonArray{QStringLiteral("chrome-extension://%1/").arg(id)});
}

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    if (QFileInfo(QCoreApplication::applicationFilePath()).completeBaseName() == QStringLiteral("vaultwerk")) {
        return standInForVaultwerk();
    }
    // Keeps the host manifest out of the real application data.
    QStandardPaths::setTestModeEnabled(true);
    TestBridge test;
    return QTest::qExec(&test, argc, argv);
}
#include "TestBridge.moc"
