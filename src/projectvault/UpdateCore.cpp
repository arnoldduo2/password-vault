/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "UpdateCore.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>

#include <botan/ed25519.h>
#include <botan/pubkey.h>

#include <tuple>

namespace ProjectVault::Update
{
namespace
{
const auto ReleaseList = QStringLiteral("https://api.github.com/repos/arnoldduo2/password-vault/releases?per_page=30");
const auto Downloads = QStringLiteral("https://github.com/arnoldduo2/password-vault/releases/download/");
const auto TagPrefix = QStringLiteral("vaultwerk-v");
const auto Product = QStringLiteral("Vaultwerk");

QString text(const char* source)
{
    return QCoreApplication::translate("Update", source);
}
} // namespace

std::optional<Version> parseVersion(const QString& value)
{
    static const QRegularExpression format(
        QStringLiteral("\\A(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})\\z"));
    const auto match = format.match(value);
    if (!match.hasMatch()) {
        return std::nullopt;
    }
    return Version{match.captured(1).toInt(), match.captured(2).toInt(), match.captured(3).toInt()};
}

bool isNewer(const Version& candidate, const Version& current)
{
    return std::tie(candidate.major, candidate.minor, candidate.patch)
           > std::tie(current.major, current.minor, current.patch);
}

QString installerName(const QString& version)
{
    return QStringLiteral("Vaultwerk-%1-setup.exe").arg(version);
}

QByteArray buildManifest(const Manifest& manifest)
{
    return QJsonDocument(QJsonObject{{QStringLiteral("format"), 1},
                                     {QStringLiteral("product"), Product},
                                     {QStringLiteral("version"), manifest.version},
                                     {QStringLiteral("installer"), manifest.installer},
                                     {QStringLiteral("size"), manifest.size},
                                     {QStringLiteral("sha256"), QString::fromLatin1(manifest.sha256.toHex())},
                                     {QStringLiteral("notes"), manifest.notes}})
        .toJson();
}

std::optional<Manifest> parseManifest(const QByteArray& json)
{
    if (json.size() > MaxManifestBytes) {
        return std::nullopt;
    }
    const auto object = QJsonDocument::fromJson(json).object();
    if (object.value(QStringLiteral("format")).toInt() != 1
        || object.value(QStringLiteral("product")).toString() != Product) {
        return std::nullopt;
    }
    Manifest manifest;
    manifest.version = object.value(QStringLiteral("version")).toString();
    manifest.installer = object.value(QStringLiteral("installer")).toString();
    manifest.size = object.value(QStringLiteral("size")).toInteger();
    const auto hex = object.value(QStringLiteral("sha256")).toString().toLatin1();
    manifest.sha256 = QByteArray::fromHex(hex);
    manifest.notes = object.value(QStringLiteral("notes")).toString();
    // The installer name is fixed by the version, so it can never carry a path.
    if (!parseVersion(manifest.version) || manifest.installer != installerName(manifest.version)
        || manifest.size <= 0 || manifest.size > MaxInstallerBytes || hex.size() != 64 || manifest.sha256.size() != 32
        || manifest.notes.size() > MaxNotesChars) {
        return std::nullopt;
    }
    return manifest;
}

bool verifySignature(const QByteArray& data, const QByteArray& signature, const QByteArray& publicKey)
{
    if (publicKey.size() != PublicKeyBytes || signature.size() != SignatureBytes) {
        return false;
    }
    try {
        const Botan::Ed25519_PublicKey key(reinterpret_cast<const uint8_t*>(publicKey.constData()),
                                           static_cast<size_t>(publicKey.size()));
        Botan::PK_Verifier verifier(key, "Pure");
        return verifier.verify_message(reinterpret_cast<const uint8_t*>(data.constData()),
                                       static_cast<size_t>(data.size()),
                                       reinterpret_cast<const uint8_t*>(signature.constData()),
                                       static_cast<size_t>(signature.size()));
    } catch (const std::exception&) {
        return false;
    }
}

bool allowedUrl(const QUrl& url)
{
    static const QStringList hosts{QStringLiteral("github.com"),
                                   QStringLiteral("api.github.com"),
                                   QStringLiteral("objects.githubusercontent.com"),
                                   QStringLiteral("release-assets.githubusercontent.com"),
                                   QStringLiteral("github-releases.githubusercontent.com")};
    return url.isValid() && url.scheme() == QStringLiteral("https") && url.port(443) == 443
           && url.userInfo().isEmpty() && hosts.contains(url.host());
}

Download fetchAllowed(const Fetch& fetch, QUrl url, qint64 maxBytes)
{
    for (int hop = 0; hop <= MaxRedirects; ++hop) {
        if (!allowedUrl(url)) {
            return {false, {}, text("The update was redirected outside GitHub.")};
        }
        const auto response = fetch(url, maxBytes);
        if (response.tooLarge || response.body.size() > maxBytes) {
            return {false, {}, text("The server sent more data than expected.")};
        }
        if (response.status == 301 || response.status == 302 || response.status == 303 || response.status == 307
            || response.status == 308) {
            url = url.resolved(response.redirect);
            continue;
        }
        if (response.status != 200 || !response.error.isEmpty()) {
            if (response.status == 0 || response.status == 200) {
                return {false, {}, text("Could not reach GitHub: %1").arg(response.error)};
            }
            return {false, {}, text("GitHub answered with HTTP %1.").arg(response.status)};
        }
        return {true, response.body, {}};
    }
    return {false, {}, text("Too many redirects.")};
}

QUrl assetUrl(const QString& version, const QString& name)
{
    return QUrl(Downloads + TagPrefix + version + QLatin1Char('/') + name);
}

std::optional<Release> verifyRelease(const QByteArray& manifestBytes,
                                     const QByteArray& signature,
                                     const QByteArray& publicKey,
                                     const QString& currentVersion,
                                     QString& error)
{
    if (!verifySignature(manifestBytes, signature, publicKey)) {
        error = text("The update is not signed by the Vaultwerk release key.");
        return std::nullopt;
    }
    const auto manifest = parseManifest(manifestBytes);
    if (!manifest) {
        error = text("The update information is not valid.");
        return std::nullopt;
    }
    const auto current = parseVersion(currentVersion);
    if (!current || !isNewer(*parseVersion(manifest->version), *current)) {
        error = text("The signed update is not newer than this version.");
        return std::nullopt;
    }
    return Release{*manifest, manifestBytes, signature};
}

CheckResult checkForUpdate(const Fetch& fetch, const QByteArray& publicKey, const QString& currentVersion)
{
    const auto failed = [](const QString& error) { return CheckResult{Status::Failed, std::nullopt, error}; };
    const auto current = parseVersion(currentVersion);
    if (publicKey.size() != PublicKeyBytes || !current) {
        return {Status::Disabled, std::nullopt, {}};
    }
    const auto list = fetchAllowed(fetch, QUrl(ReleaseList), MaxReleaseListBytes);
    if (!list.ok) {
        return failed(list.error);
    }
    const auto document = QJsonDocument::fromJson(list.body);
    if (!document.isArray()) {
        return failed(text("GitHub's release list is not readable."));
    }
    // Only the tag is read from this unsigned list; everything else comes from the signed manifest.
    QString best;
    Version bestVersion = *current;
    const auto releases = document.array();
    for (const auto& value : releases) {
        const auto release = value.toObject();
        const auto tag = release.value(QStringLiteral("tag_name")).toString();
        if (release.value(QStringLiteral("draft")).toBool() || release.value(QStringLiteral("prerelease")).toBool()
            || !tag.startsWith(TagPrefix)) {
            continue;
        }
        const auto name = tag.mid(TagPrefix.size());
        const auto version = parseVersion(name);
        if (version && isNewer(*version, bestVersion)) {
            best = name;
            bestVersion = *version;
        }
    }
    if (best.isEmpty()) {
        return {Status::UpToDate, std::nullopt, {}};
    }
    const auto manifest = fetchAllowed(fetch, assetUrl(best, ManifestName), MaxManifestBytes);
    if (!manifest.ok) {
        return failed(manifest.error);
    }
    const auto signature = fetchAllowed(fetch, assetUrl(best, SignatureName), SignatureBytes);
    if (!signature.ok) {
        return failed(signature.error);
    }
    QString error;
    const auto release = verifyRelease(manifest.body, signature.body, publicKey, currentVersion, error);
    if (!release) {
        return failed(error);
    }
    if (release->manifest.version != best) {
        return failed(text("The signed version does not match the release it was published under."));
    }
    return {Status::Available, release, {}};
}

bool matchesManifest(const QByteArray& installer, const Manifest& manifest)
{
    return installer.size() == manifest.size
           && QCryptographicHash::hash(installer, QCryptographicHash::Sha256) == manifest.sha256;
}

Download downloadInstaller(const Fetch& fetch, const Release& release)
{
    const auto& manifest = release.manifest;
    auto download = fetchAllowed(fetch, assetUrl(manifest.version, manifest.installer), manifest.size);
    if (download.ok && !matchesManifest(download.body, manifest)) {
        return {false, {}, text("The downloaded installer does not match the signed release.")};
    }
    return download;
}

bool automaticCheckDue(bool enabled, const QDateTime& lastCheck, const QDateTime& now)
{
    return enabled && (!lastCheck.isValid() || lastCheck > now || lastCheck.secsTo(now) >= 24 * 60 * 60);
}
} // namespace ProjectVault::Update
