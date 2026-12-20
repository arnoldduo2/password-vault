/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_UPDATECORE_H
#define PROJECTVAULT_UPDATECORE_H

#include <QByteArray>
#include <QDateTime>
#include <QString>
#include <QUrl>

#include <functional>
#include <optional>

// The update decisions and checks. Nothing here touches the network, the disk or the UI: the caller passes a
// Fetch function, so every rule is testable with a fake one. All remote content is untrusted.
namespace ProjectVault::Update
{
constexpr qint64 MaxReleaseListBytes = 4 * 1024 * 1024;
constexpr qint64 MaxManifestBytes = 64 * 1024;
constexpr qint64 MaxInstallerBytes = 200 * 1024 * 1024;
constexpr qsizetype MaxNotesChars = 16384;
constexpr qsizetype SignatureBytes = 64;
constexpr qsizetype PublicKeyBytes = 32;
constexpr int MaxRedirects = 5;

inline const QString ManifestName = QStringLiteral("vaultwerk-update.json");
inline const QString SignatureName = QStringLiteral("vaultwerk-update.json.sig");

struct Version
{
    int major = 0;
    int minor = 0;
    int patch = 0;
};

// Only x.y.z in decimal, no leading zeros: one spelling for one version.
std::optional<Version> parseVersion(const QString& text);
bool isNewer(const Version& candidate, const Version& current);

// What the release key signs.
struct Manifest
{
    QString version;
    QString installer;
    qint64 size = 0;
    QByteArray sha256; // 32 raw bytes
    QString notes;
};

QString installerName(const QString& version);
QByteArray buildManifest(const Manifest& manifest);
std::optional<Manifest> parseManifest(const QByteArray& json);
// Ed25519 over the exact bytes. False for any malformed key or signature.
bool verifySignature(const QByteArray& data, const QByteArray& signature, const QByteArray& publicKey);

struct Response
{
    int status = 0; // 0: no HTTP answer
    QByteArray body;
    QUrl redirect;
    bool tooLarge = false;
    QString error;
};

// One request, without following redirects. It must give up once the body passes maxBytes.
using Fetch = std::function<Response(const QUrl& url, qint64 maxBytes)>;

// HTTPS on the default port to a GitHub host.
bool allowedUrl(const QUrl& url);

struct Download
{
    bool ok = false;
    QByteArray body;
    QString error;
};

// Follows redirects itself so that every hop is checked against allowedUrl().
Download fetchAllowed(const Fetch& fetch, QUrl url, qint64 maxBytes);

// A release whose signature verified and which is newer than the running version.
struct Release
{
    Manifest manifest;
    QByteArray manifestBytes;
    QByteArray signature;
};

QUrl assetUrl(const QString& version, const QString& name);

// The one place a manifest becomes trusted: signature first, then version strictly newer.
std::optional<Release> verifyRelease(const QByteArray& manifestBytes,
                                     const QByteArray& signature,
                                     const QByteArray& publicKey,
                                     const QString& currentVersion,
                                     QString& error);

enum class Status
{
    Disabled,
    UpToDate,
    Available,
    Failed
};

struct CheckResult
{
    Status status = Status::Failed;
    std::optional<Release> release;
    QString error;
};

CheckResult checkForUpdate(const Fetch& fetch, const QByteArray& publicKey, const QString& currentVersion);

bool matchesManifest(const QByteArray& installer, const Manifest& manifest);
// The installer bytes, only if their size and SHA-256 are the signed ones.
Download downloadInstaller(const Fetch& fetch, const Release& release);

bool automaticCheckDue(bool enabled, const QDateTime& lastCheck, const QDateTime& now);
} // namespace ProjectVault::Update

#endif
