/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

// Update checks with a fake fetcher and throwaway keys. Nothing here uses the network.
#include "projectvault/UpdateCore.h"
#include "projectvault/UpdateInstaller.h"
#include "projectvault/UpdatePublicKey.h"
#include "projectvault/UpdateService.h"
#include "projectvault/UpdateSigning.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>

using namespace ProjectVault;
using namespace ProjectVault::Update;

namespace
{
const QByteArray Passphrase = "test-only passphrase";
const QString ListUrl =
    QStringLiteral("https://api.github.com/repos/arnoldduo2/password-vault/releases?per_page=30");

struct TestKey
{
    SigningKey key;
    QByteArray sign(const QByteArray& data) const
    {
        QString error;
        const auto signature = signWithKey(key.encryptedPem, Passphrase, data, error);
        return signature ? signature->signature : QByteArray();
    }
};

TestKey makeKey()
{
    QString error;
    const auto key = generateSigningKey(Passphrase, error);
    if (!key) {
        qFatal("No test key: %s", qPrintable(error));
    }
    return {*key};
}

const TestKey& releaseKey()
{
    static const TestKey key = makeKey();
    return key;
}

Manifest manifestFor(const QString& version, const QByteArray& installer)
{
    return {version,
            installerName(version),
            installer.size(),
            QCryptographicHash::hash(installer, QCryptographicHash::Sha256),
            QStringLiteral("Fixes.")};
}

QByteArray releaseList(const QStringList& tags, bool draft = false, bool prerelease = false)
{
    QJsonArray releases;
    for (const auto& tag : tags) {
        releases.append(QJsonObject{{QStringLiteral("tag_name"), tag},
                                    {QStringLiteral("draft"), draft},
                                    {QStringLiteral("prerelease"), prerelease}});
    }
    return QJsonDocument(releases).toJson();
}

// GitHub in a map. Unknown URLs answer 404; every request is recorded.
struct FakeGitHub
{
    QHash<QString, Response> answers;
    QStringList requests;

    void put(const QString& url, const QByteArray& body)
    {
        Response response;
        response.status = 200;
        response.body = body;
        answers.insert(url, response);
    }
    void redirect(const QString& url, const QString& target)
    {
        Response response;
        response.status = 302;
        response.redirect = QUrl(target);
        answers.insert(url, response);
    }
    // A release with a correctly signed manifest.
    void publish(const QString& version, const QByteArray& installer)
    {
        const auto manifest = buildManifest(manifestFor(version, installer));
        put(ListUrl, releaseList({QStringLiteral("vaultwerk-v") + version}));
        put(assetUrl(version, ManifestName).toString(), manifest);
        put(assetUrl(version, SignatureName).toString(), releaseKey().sign(manifest));
        put(assetUrl(version, installerName(version)).toString(), installer);
    }
    Fetch fetch()
    {
        return [this](const QUrl& url, qint64 maxBytes) {
            requests << url.toString();
            Response response;
            response.status = 404;
            response = answers.value(url.toString(), response);
            if (response.body.size() > maxBytes) {
                response.body.clear();
                response.tooLarge = true;
            }
            return response;
        };
    }
};

CheckResult check(FakeGitHub& github, const QString& current = QStringLiteral("1.1.0"))
{
    return checkForUpdate(github.fetch(), releaseKey().key.publicKey, current);
}
} // namespace

class TestUpdate : public QObject
{
    Q_OBJECT

private slots:
    void versionsAreStrict()
    {
        QVERIFY(parseVersion(QStringLiteral("1.2.3")));
        for (const auto* bad : {"1.2", "1.2.3.4", "v1.2.3", "1.02.3", "1.2.3 ", "-1.0.0", "1.2.3-rc1", ""}) {
            QVERIFY2(!parseVersion(QString::fromLatin1(bad)), bad);
        }
        const auto v = [](const char* text) { return *parseVersion(QString::fromLatin1(text)); };
        QVERIFY(isNewer(v("1.10.0"), v("1.9.9")));
        QVERIFY(isNewer(v("2.0.0"), v("1.99.99")));
        QVERIFY(!isNewer(v("1.1.0"), v("1.1.0")));
        QVERIFY(!isNewer(v("1.0.9"), v("1.1.0")));
    }

    void findsASignedNewerRelease()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.2.0"), "installer bytes");
        const auto result = check(github);
        QCOMPARE(result.status, Status::Available);
        QVERIFY(result.release);
        QCOMPARE(result.release->manifest.version, QStringLiteral("1.2.0"));
        QCOMPARE(result.release->manifest.notes, QStringLiteral("Fixes."));
        const auto installer = downloadInstaller(github.fetch(), *result.release);
        QVERIFY2(installer.ok, qPrintable(installer.error));
        QCOMPARE(installer.body, QByteArray("installer bytes"));
    }

    void checkingNeverDownloadsTheInstaller()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.2.0"), "installer bytes");
        check(github);
        QVERIFY(!github.requests.contains(assetUrl(QStringLiteral("1.2.0"), installerName("1.2.0")).toString()));
    }

    void picksTheHighestVaultwerkRelease()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.10.0"), "new");
        github.put(ListUrl,
                   releaseList({"2.7.10", "vaultwerk-v1.9.0", "vaultwerk-v1.10.0", "vaultwerk-v1.2.0-rc1"}));
        const auto result = check(github);
        QCOMPARE(result.status, Status::Available);
        QCOMPARE(result.release->manifest.version, QStringLiteral("1.10.0"));
    }

    void ignoresDraftsAndPrereleases()
    {
        FakeGitHub github;
        github.put(ListUrl, releaseList({"vaultwerk-v9.0.0"}, true));
        QCOMPARE(check(github).status, Status::UpToDate);
        github.put(ListUrl, releaseList({"vaultwerk-v9.0.0"}, false, true));
        QCOMPARE(check(github).status, Status::UpToDate);
    }

    void sameOrOlderReleaseIsNoUpdate()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.1.0"), "same");
        QCOMPARE(check(github).status, Status::UpToDate);
        github.publish(QStringLiteral("1.0.0"), "older");
        QCOMPARE(check(github).status, Status::UpToDate);
    }

    // An old, correctly signed manifest re-published under a newer tag must not downgrade or confuse.
    void replayedOlderManifestIsRefused()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.0.0"), "old");
        const auto manifest = github.answers.value(assetUrl("1.0.0", ManifestName).toString()).body;
        github.put(ListUrl, releaseList({"vaultwerk-v1.5.0"}));
        github.put(assetUrl("1.5.0", ManifestName).toString(), manifest);
        github.put(assetUrl("1.5.0", SignatureName).toString(), releaseKey().sign(manifest));
        const auto result = check(github);
        QCOMPARE(result.status, Status::Failed);
        QVERIFY(!result.release);

        QString error;
        QVERIFY(!verifyRelease(manifest, releaseKey().sign(manifest), releaseKey().key.publicKey, "1.1.0", error));
        QVERIFY(!error.isEmpty());
    }

    void manifestVersionMustMatchTheTag()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.3.0"), "bytes");
        const auto manifest = github.answers.value(assetUrl("1.3.0", ManifestName).toString()).body;
        github.put(ListUrl, releaseList({"vaultwerk-v1.4.0"}));
        github.put(assetUrl("1.4.0", ManifestName).toString(), manifest);
        github.put(assetUrl("1.4.0", SignatureName).toString(), releaseKey().sign(manifest));
        QCOMPARE(check(github).status, Status::Failed);
    }

    void badSignatureIsRefused()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.2.0"), "bytes");
        const auto url = assetUrl("1.2.0", SignatureName).toString();
        auto signature = github.answers.value(url).body;
        signature[0] = static_cast<char>(signature.at(0) ^ 1);
        github.put(url, signature);
        QCOMPARE(check(github).status, Status::Failed);
        github.put(url, signature.left(10));
        QCOMPARE(check(github).status, Status::Failed);
        github.put(url, {});
        QCOMPARE(check(github).status, Status::Failed);
    }

    void anotherKeysSignatureIsRefused()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.2.0"), "bytes");
        const auto manifest = github.answers.value(assetUrl("1.2.0", ManifestName).toString()).body;
        github.put(assetUrl("1.2.0", SignatureName).toString(), makeKey().sign(manifest));
        QCOMPARE(check(github).status, Status::Failed);
    }

    void tamperedManifestIsRefused()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.2.0"), "bytes");
        const auto url = assetUrl("1.2.0", ManifestName).toString();
        auto manifest = github.answers.value(url).body;
        manifest.replace("Fixes.", "Fixes!");
        github.put(url, manifest);
        QCOMPARE(check(github).status, Status::Failed);
    }

    void manifestContentsAreValidated()
    {
        const auto good = manifestFor(QStringLiteral("1.2.0"), "bytes");
        QVERIFY(parseManifest(buildManifest(good)));
        auto bad = good;
        bad.installer = QStringLiteral("..\\evil.exe");
        QVERIFY(!parseManifest(buildManifest(bad)));
        bad = good;
        bad.size = 0;
        QVERIFY(!parseManifest(buildManifest(bad)));
        bad.size = MaxInstallerBytes + 1;
        QVERIFY(!parseManifest(buildManifest(bad)));
        bad = good;
        bad.sha256 = "short";
        QVERIFY(!parseManifest(buildManifest(bad)));
        bad = good;
        bad.notes = QString(MaxNotesChars + 1, QLatin1Char('a'));
        QVERIFY(!parseManifest(buildManifest(bad)));
        QVERIFY(!parseManifest("not json"));
        QVERIFY(!parseManifest("[]"));
        auto other = QJsonDocument::fromJson(buildManifest(good)).object();
        other.insert(QStringLiteral("product"), QStringLiteral("Other"));
        QVERIFY(!parseManifest(QJsonDocument(other).toJson()));
    }

    void hashMismatchIsRefused()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.2.0"), "installer bytes");
        const auto release = check(github).release;
        QVERIFY(release);
        const auto url = assetUrl("1.2.0", installerName("1.2.0")).toString();
        github.put(url, "installer byteZ");
        auto download = downloadInstaller(github.fetch(), *release);
        QVERIFY(!download.ok);
        QVERIFY(download.body.isEmpty());
        github.put(url, "short");
        QVERIFY(!downloadInstaller(github.fetch(), *release).ok);
    }

    void oversizedResponsesAreRefused()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.2.0"), "installer bytes");
        const auto release = check(github).release;
        QVERIFY(release);
        // One byte over the signed size.
        github.put(assetUrl("1.2.0", installerName("1.2.0")).toString(), "installer bytes!");
        QVERIFY(!downloadInstaller(github.fetch(), *release).ok);
        github.put(assetUrl("1.2.0", ManifestName).toString(), QByteArray(MaxManifestBytes + 1, ' '));
        QCOMPARE(check(github).status, Status::Failed);
        github.put(ListUrl, QByteArray(MaxReleaseListBytes + 1, ' '));
        QCOMPARE(check(github).status, Status::Failed);
        // A fetcher that ignores the cap is still refused.
        const auto careless = [](const QUrl&, qint64 maxBytes) {
            Response response;
            response.status = 200;
            response.body = QByteArray(maxBytes + 1, 'x');
            return response;
        };
        QVERIFY(!fetchAllowed(careless, QUrl(ListUrl), 16).ok);
    }

    void onlyGitHubHttpsUrlsAreAllowed()
    {
        for (const auto* good : {"https://github.com/a",
                                 "https://api.github.com/repos",
                                 "https://objects.githubusercontent.com/x?sig=1",
                                 "https://release-assets.githubusercontent.com/x"}) {
            QVERIFY2(allowedUrl(QUrl(QString::fromLatin1(good))), good);
        }
        for (const auto* bad : {"http://github.com/a",
                                "https://github.com.evil.example/a",
                                "https://evil.example/github.com",
                                "https://evilgithub.com/a",
                                "https://user@github.com/a",
                                "https://github.com:8443/a",
                                "https://raw.githubusercontent.com/a",
                                "file:///C:/x",
                                "/relative"}) {
            QVERIFY2(!allowedUrl(QUrl(QString::fromLatin1(bad))), bad);
        }
    }

    void followsGitHubRedirectsOnly()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.2.0"), "installer bytes");
        const auto release = check(github).release;
        QVERIFY(release);
        const auto url = assetUrl("1.2.0", installerName("1.2.0")).toString();
        const auto cdn = QStringLiteral("https://release-assets.githubusercontent.com/file?token=1");
        github.redirect(url, cdn);
        github.put(cdn, "installer bytes");
        QVERIFY(downloadInstaller(github.fetch(), *release).ok);

        for (const auto* target : {"https://evil.example/file", "http://github.com/file"}) {
            github.requests.clear();
            github.redirect(url, QString::fromLatin1(target));
            github.put(QString::fromLatin1(target), "installer bytes");
            QVERIFY2(!downloadInstaller(github.fetch(), *release).ok, target);
            // The refused address is never contacted.
            QVERIFY2(!github.requests.contains(QString::fromLatin1(target)), target);
        }
        // A redirect loop ends.
        github.requests.clear();
        github.redirect(url, url);
        QVERIFY(!downloadInstaller(github.fetch(), *release).ok);
        QCOMPARE(github.requests.size(), MaxRedirects + 1);
    }

    void networkFailuresGiveAReason()
    {
        FakeGitHub github;
        auto result = check(github);
        QCOMPARE(result.status, Status::Failed);
        QVERIFY(result.error.contains(QStringLiteral("404")));
    }

    void withoutAPublicKeyNothingHappens()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.2.0"), "bytes");
        const auto result = checkForUpdate(github.fetch(), {}, QStringLiteral("1.1.0"));
        QCOMPARE(result.status, Status::Disabled);
        QVERIFY(github.requests.isEmpty());
        QVERIFY(!verifySignature("x", QByteArray(64, 'a'), {}));
    }

    void compiledKeyIsEmptyOrWellFormed()
    {
        const QByteArray hex(UpdatePublicKeyHex);
        if (!hex.isEmpty()) {
            QCOMPARE(QByteArray::fromHex(hex).size(), PublicKeyBytes);
        }
    }

    void automaticCheckIsAtMostDaily()
    {
        const auto now = QDateTime(QDate(2026, 12, 20), QTime(12, 0), QTimeZone::UTC);
        QVERIFY(automaticCheckDue(true, {}, now));
        QVERIFY(!automaticCheckDue(false, {}, now));
        QVERIFY(!automaticCheckDue(true, now.addSecs(-3600), now));
        QVERIFY(automaticCheckDue(true, now.addSecs(-24 * 3600), now));
        // A clock that moved backwards must not switch checking off for good.
        QVERIFY(automaticCheckDue(true, now.addDays(30), now));
    }

    void signingKeyNeedsItsPassphrase()
    {
        QString error;
        QVERIFY(!generateSigningKey("too short", error));
        const auto& key = releaseKey().key;
        QVERIFY(key.encryptedPem.contains("ENCRYPTED PRIVATE KEY"));
        QCOMPARE(key.publicKey.size(), PublicKeyBytes);
        // Encrypted with AES-256-GCM under a scrypt key (the two object identifiers in the PKCS #8 header).
        const auto der = QByteArray::fromBase64(QByteArray(key.encryptedPem).replace("-----BEGIN ENCRYPTED PRIVATE KEY-----", "")
                                                    .replace("-----END ENCRYPTED PRIVATE KEY-----", ""));
        QVERIFY(der.contains(QByteArray::fromHex("2b06010401da47040b")));
        QVERIFY(der.contains(QByteArray::fromHex("60864801650304012e")));
        QVERIFY(!signWithKey(key.encryptedPem, "wrong passphrase!", "data", error));
        QVERIFY(!signWithKey("not a key", Passphrase, "data", error));
        const auto signature = signWithKey(key.encryptedPem, Passphrase, "data", error);
        QVERIFY(signature);
        QCOMPARE(signature->publicKey, key.publicKey);
        QVERIFY(verifySignature("data", signature->signature, key.publicKey));
        QVERIFY(publicKeyHeader(key.publicKey).contains(key.publicKey.toHex()));
    }

    void stagedInstallerCannotBeSwapped()
    {
        QTemporaryDir directory;
        const QByteArray bytes("installer bytes");
        const auto manifest = manifestFor(QStringLiteral("1.2.0"), bytes);
        QString error;
        QVERIFY(!StagedInstaller::create("other bytes", manifest, directory.path(), error));
        QVERIFY(!error.isEmpty());
        QCOMPARE(QDir(directory.path()).entryList(QDir::AllEntries | QDir::NoDotAndDotDot).size(), 0);

        auto staged = StagedInstaller::create(bytes, manifest, directory.path(), error);
        QVERIFY2(staged, qPrintable(error));
        const auto path = staged->path();
        QVERIFY(path.endsWith(installerName("1.2.0")));
        QVERIFY(!QFile(path).open(QIODevice::WriteOnly));
        QVERIFY(!QFile::remove(path));
        QVERIFY(!QFile::rename(path, path + QStringLiteral(".moved")));
        const auto folder = QFileInfo(path).absolutePath();
        QVERIFY(!QDir().rename(folder, folder + QStringLiteral(".moved")));
        QFile reader(path);
        QVERIFY(reader.open(QIODevice::ReadOnly));
        QCOMPARE(reader.readAll(), bytes);
        reader.close();
        staged.reset();
        StagedInstaller::removeStale(directory.path());
        QVERIFY(!QFile::exists(path));
    }

    // A folder swapped for a junction could be pointed at another file after the check.
    void stagedInstallerRefusesAJunction()
    {
        QTemporaryDir directory;
        const QByteArray bytes("installer bytes");
        const auto manifest = manifestFor(QStringLiteral("1.2.0"), bytes);
        const QDir root(directory.path());
        QVERIFY(root.mkpath(QStringLiteral("base/plain")));
        QVERIFY(root.mkpath(QStringLiteral("elsewhere")));
        for (const auto* folder : {"base/plain/", "elsewhere/"}) {
            QFile file(root.filePath(QString::fromLatin1(folder) + manifest.installer));
            QVERIFY(file.open(QIODevice::WriteOnly));
            file.write(bytes);
        }
        const auto junction = [&root](const QString& link, const QString& target) {
            return QProcess::execute(QStringLiteral("cmd"),
                                     {QStringLiteral("/c"),
                                      QStringLiteral("mklink"),
                                      QStringLiteral("/J"),
                                      QDir::toNativeSeparators(root.filePath(link)),
                                      QDir::toNativeSeparators(root.filePath(target))});
        };
        QCOMPARE(junction(QStringLiteral("base/swapped"), QStringLiteral("elsewhere")), 0);
        const auto base = root.filePath(QStringLiteral("base"));
        QString error;
        QVERIFY2(StagedInstaller::adopt(base, QStringLiteral("plain"), manifest, error), qPrintable(error));
        QVERIFY(!StagedInstaller::adopt(base, QStringLiteral("swapped"), manifest, error));
        QVERIFY(!error.isEmpty());

        // A base that is itself a junction works, and the path to launch no longer goes through it.
        QCOMPARE(junction(QStringLiteral("linkedBase"), QStringLiteral("base")), 0);
        const auto staged =
            StagedInstaller::adopt(root.filePath(QStringLiteral("linkedBase")), QStringLiteral("plain"), manifest, error);
        QVERIFY2(staged, qPrintable(error));
        QVERIFY(!staged->path().contains(QStringLiteral("linkedBase")));
        QVERIFY(staged->path().endsWith(QStringLiteral("base/plain/") + manifest.installer, Qt::CaseInsensitive));
        // Remove the junctions themselves so the temporary directory never follows them.
        QVERIFY(QDir().rmdir(root.filePath(QStringLiteral("base/swapped"))));
        QVERIFY(QDir().rmdir(root.filePath(QStringLiteral("linkedBase"))));
    }

    // The loader must be able to run the file while the guard handle is open.
    void stagedInstallerStarts()
    {
        QFile self(QCoreApplication::applicationFilePath());
        QVERIFY(self.open(QIODevice::ReadOnly));
        const auto bytes = self.readAll();
        QTemporaryDir directory;
        QString error;
        auto staged = StagedInstaller::create(bytes, manifestFor("1.2.0", bytes), directory.path(), error);
        QVERIFY2(staged, qPrintable(error));
        QVERIFY2(staged->launch(error, {QStringLiteral("--noop")}), qPrintable(error));
        staged.reset();
        QTRY_VERIFY_WITH_TIMEOUT(
            (StagedInstaller::removeStale(directory.path()),
             QDir(directory.path()).entryList(QDir::Dirs | QDir::NoDotAndDotDot).isEmpty()),
            15000);
    }

    void serviceChecksDownloadsAndRemembers()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.2.0"), "installer bytes");
        QTemporaryDir directory;
        const auto options = serviceOptions(github, directory);
        {
            UpdateService service(options);
            QVERIFY(service.enabled());
            QVERIFY(service.automaticChecks());
            QSignalSpy checked(&service, &UpdateService::checkFinished);
            service.checkIfDue();
            QVERIFY(checked.wait());
            QCOMPARE(checked.first().first().toBool(), false);
            QVERIFY(service.available());
            // Not again within a day.
            service.checkIfDue();
            QVERIFY(!service.busy());
            QSignalSpy downloaded(&service, &UpdateService::downloadFinished);
            service.download();
            QVERIFY(downloaded.wait());
            QVERIFY(downloaded.first().first().toBool());
            auto installer = service.takeInstaller();
            QVERIFY(installer);
            QVERIFY(QFile::exists(installer->path()));
        }
        github.requests.clear();
        UpdateService restarted(options);
        restarted.restoreCached();
        QVERIFY(restarted.available());
        QVERIFY(github.requests.isEmpty());
        // Once installed, the remembered manifest is no longer newer.
        auto updated = options;
        updated.currentVersion = QStringLiteral("1.2.0");
        UpdateService after(updated);
        after.restoreCached();
        QVERIFY(!after.available());
    }

    void serviceHidesAutomaticFailuresAndShowsManualOnes()
    {
        FakeGitHub github;
        QTemporaryDir directory;
        UpdateService service(serviceOptions(github, directory));
        QSignalSpy checked(&service, &UpdateService::checkFinished);
        service.checkIfDue();
        QVERIFY(checked.wait());
        QVERIFY(service.lastError().isEmpty());
        service.checkNow();
        QVERIFY(checked.wait());
        QVERIFY(!service.lastError().isEmpty());
    }

    void serviceRespectsTheSwitchAndAMissingKey()
    {
        FakeGitHub github;
        github.publish(QStringLiteral("1.2.0"), "bytes");
        QTemporaryDir directory;
        auto options = serviceOptions(github, directory);
        UpdateService service(options);
        service.setAutomaticChecks(false);
        service.checkIfDue();
        QVERIFY(!service.busy());
        QVERIFY(!UpdateService(options).automaticChecks());

        options.publicKey.clear();
        UpdateService disabled(options);
        QVERIFY(!disabled.enabled());
        disabled.checkNow();
        disabled.download();
        QVERIFY(!disabled.busy());
        QVERIFY(github.requests.isEmpty());
    }

private:
    static UpdateService::Options serviceOptions(FakeGitHub& github, const QTemporaryDir& directory)
    {
        UpdateService::Options options;
        options.publicKey = releaseKey().key.publicKey;
        options.currentVersion = QStringLiteral("1.1.0");
        options.fetch = [&github](std::shared_ptr<const std::atomic_bool>) { return github.fetch(); };
        options.settingsFile = directory.filePath(QStringLiteral("updates.ini"));
        options.downloadDirectory = directory.filePath(QStringLiteral("downloads"));
        return options;
    }
};

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    // stagedInstallerStarts() runs a copy of this executable.
    if (application.arguments().contains(QStringLiteral("--noop"))) {
        return 0;
    }
    TestUpdate test;
    return QTest::qExec(&test, argc, argv);
}

#include "TestUpdate.moc"
