/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "CloudBackup.h"
#include "CloudBackupTransfer.h"

#include "DeviceProtection.h"
#include "crypto/Random.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDesktopServices>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QProgressDialog>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScopeGuard>
#include <QSettings>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>
#include <QUrlQuery>
#include <QUuid>

namespace ProjectVault
{
namespace
{
constexpr qint64 MaxTransfer = 528 * 1024 * 1024;
constexpr qint64 GoogleMultipartLimit = 5'000'000;
constexpr qint64 OneDriveSimpleUploadLimit = 250'000'000;
const auto Graph = QStringLiteral("https://graph.microsoft.com/v1.0/");
const auto Drive = QStringLiteral("https://www.googleapis.com/drive/v3/");
const auto AppFolder = QStringLiteral("me/drive/special/approot");

QString message(const char* text)
{
    return QCoreApplication::translate("CloudBackup", text);
}

QString settingKey(BackupProvider provider)
{
    return QStringLiteral("provider-%1").arg(static_cast<int>(provider));
}

bool saveConnection(const QDir& root, BackupProvider provider, const QJsonObject& config)
{
    auto bytes = QJsonDocument(config).toJson(QJsonDocument::Compact);
    const auto encrypted = protectDeviceData(bytes);
    bytes.fill(0);
    if (encrypted.isEmpty()) {
        return false;
    }
    QSettings settings(root.filePath(QStringLiteral("cloud-backup.ini")), QSettings::IniFormat);
    settings.setValue(settingKey(provider), encrypted);
    settings.sync();
    return settings.status() == QSettings::NoError;
}

QJsonObject loadConnection(const QDir& root, BackupProvider provider)
{
    QSettings settings(root.filePath(QStringLiteral("cloud-backup.ini")), QSettings::IniFormat);
    auto plaintext = unprotectDeviceData(settings.value(settingKey(provider)).toByteArray());
    const auto result = QJsonDocument::fromJson(plaintext).object();
    plaintext.fill(0);
    return result;
}

using Response = CloudResponse;

Response request(QWidget* parent, const QUrl& url, const QByteArray& method, const QString& token = {},
                 const QByteArray& contentType = {}, const QByteArray& content = {}, qint64 limit = 1024 * 1024,
                 const TransferHeaders& headers = {})
{
    if (!url.isValid() || url.scheme() != QStringLiteral("https") || !url.userInfo().isEmpty()
        || token.contains(QLatin1Char('\r')) || token.contains(QLatin1Char('\n'))) {
        return {};
    }
    QNetworkAccessManager manager;
    QNetworkRequest operation(url);
    operation.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    operation.setTransferTimeout(30000);
    if (!token.isEmpty()) {
        operation.setRawHeader("Authorization", "Bearer " + token.toUtf8());
    }
    if (!contentType.isEmpty()) {
        operation.setRawHeader("Content-Type", contentType);
    }
    for (const auto& header : headers) {
        operation.setRawHeader(header.first, header.second);
    }
    auto* reply = manager.sendCustomRequest(operation, method, content);
    QEventLoop loop;
    QTimer deadline;
    deadline.setSingleShot(true);
    deadline.start(180000);
    QObject::connect(&deadline, &QTimer::timeout, reply, &QNetworkReply::abort);
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QProgressDialog progress(message("Contacting backup provider"), message("Cancel"), 0, 0, parent);
    progress.setWindowModality(Qt::ApplicationModal);
    progress.setMinimumDuration(350);
    Response response;
    QObject::connect(&progress, &QProgressDialog::canceled, reply, [&] {
        response.cancelled = true;
        reply->abort();
    });
    const auto receive = [&] {
        response.body += reply->read(limit + 1 - response.body.size());
        if (response.body.size() > limit) {
            reply->abort();
        }
    };
    QObject::connect(reply, &QNetworkReply::readyRead, &loop, receive);
    if (!reply->isFinished()) {
        loop.exec();
    }
    if (response.body.size() <= limit) {
        receive();
    }
    response.status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    response.redirect = url.resolved(reply->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl());
    response.complete = reply->error() == QNetworkReply::NoError && response.body.size() <= limit;
    response.location = reply->rawHeader("Location");
    response.range = reply->rawHeader("Range");
    return response;
}

QByteArray form(const QMap<QString, QString>& fields)
{
    QByteArray body;
    for (auto field = fields.cbegin(); field != fields.cend(); ++field) {
        if (!body.isEmpty()) {
            body += '&';
        }
        body += QUrl::toPercentEncoding(field.key()) + '=' + QUrl::toPercentEncoding(field.value());
    }
    return body;
}

QString oauthBase(BackupProvider provider)
{
    return provider == BackupProvider::GoogleDrive ? QStringLiteral("https://accounts.google.com/o/oauth2/v2/auth")
        : QStringLiteral("https://login.microsoftonline.com/common/oauth2/v2.0/authorize");
}

QUrl tokenEndpoint(BackupProvider provider)
{
    return QUrl(provider == BackupProvider::GoogleDrive ? QStringLiteral("https://oauth2.googleapis.com/token")
        : QStringLiteral("https://login.microsoftonline.com/common/oauth2/v2.0/token"));
}

QString receiveCode(QWidget* parent, QTcpServer& server, QUrl authorization, const QString& state, QString& error)
{
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    timeout.start(180000);
    QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    QProgressDialog prompt(message("Complete sign-in in your browser"), message("Cancel"), 0, 0, parent);
    prompt.setWindowModality(Qt::ApplicationModal);
    prompt.setMinimumDuration(0);
    QObject::connect(&prompt, &QProgressDialog::canceled, &loop, &QEventLoop::quit);
    QString code;
    QObject::connect(&server, &QTcpServer::newConnection, &loop, [&] {
        auto* socket = server.nextPendingConnection();
        if (!socket) {
            return;
        }
        socket->setReadBufferSize(16384);
        QObject::connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
        const auto receive = [&, socket] {
            if (!socket->canReadLine()) {
                if (socket->bytesAvailable() >= 16384) {
                    socket->disconnectFromHost();
                }
                return;
            }
            const auto parts = socket->readLine().trimmed().split(' ');
            const auto callback = parts.size() == 3 && parts[0] == "GET"
                                      ? QUrl::fromEncoded(parts[1], QUrl::StrictMode)
                                      : QUrl();
            const QUrlQuery parameters(callback);
            const bool ours = callback.isRelative() && callback.path() == QStringLiteral("/callback")
                              && parameters.queryItemValue(QStringLiteral("state"), QUrl::FullyDecoded) == state;
            if (ours) {
                code = parameters.queryItemValue(QStringLiteral("code"), QUrl::FullyDecoded);
                // RFC 6749 4.1.2.1: a declined or failed sign-in returns error= instead of code=.
                // Never accept a code alongside it, and report it instead of a generic failure.
                // Only a short token-shaped value is shown, never the provider's free text.
                const auto denial = parameters.queryItemValue(QStringLiteral("error"), QUrl::FullyDecoded);
                static const QRegularExpression errorCode(QStringLiteral("^[a-z_]{1,64}$"));
                if (parameters.hasQueryItem(QStringLiteral("error"))) {
                    code.clear();
                    error = errorCode.match(denial).hasMatch()
                                ? message("The provider declined the sign-in (%1).").arg(denial)
                                : message("The provider declined the sign-in.");
                }
            }
            const auto text = ours && !code.isEmpty() ? QByteArrayLiteral("Return to Vaultwerk to finish signing in.")
                                                       : QByteArrayLiteral("Sign-in could not be completed.");
            socket->write("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: "
                          + QByteArray::number(text.size()) + "\r\n\r\n" + text);
            socket->disconnectFromHost();
            if (ours) {
                loop.quit();
            }
        };
        QObject::connect(socket, &QTcpSocket::readyRead, &loop, receive);
        receive();
    });
    if (QDesktopServices::openUrl(authorization)) {
        loop.exec();
    }
    return code;
}

QUrl gatewayUrl(const QString& input)
{
    auto url = QUrl(input, QUrl::StrictMode);
    if (!url.isValid() || url.scheme() != QStringLiteral("https") || url.host().isEmpty() || !url.userInfo().isEmpty()
        || url.hasQuery() || url.hasFragment() || (!url.path().isEmpty() && url.path() != QStringLiteral("/"))) {
        return {};
    }
    url.setPath(QString());
    return url;
}

QUrl withParameters(QUrl endpoint, const QMap<QString, QString>& fields)
{
    endpoint.setQuery(QString::fromLatin1(form(fields)), QUrl::StrictMode);
    return endpoint;
}
} // namespace

CloudBackup::CloudBackup(BackupProvider provider, const QDir& configuration, QWidget* parent)
    : m_provider(provider)
    , m_configuration(configuration)
    , m_parent(parent)
{
}

bool CloudBackup::connectAccount(const QString& identifier, const QString& secret, QString& error)
{
    QJsonObject config;
    if (m_provider == BackupProvider::MyStorage) {
        const auto endpoint = gatewayUrl(identifier);
        if (endpoint.isEmpty() || secret.isEmpty()) {
            error = message("Could not connect to the MyStorage backup gateway.");
            return false;
        }
        const auto listUrl = endpoint.resolved(QUrl(QStringLiteral("/v1/list?bucket=vaultwerk-backups&limit=1")));
        const auto probe = request(m_parent, listUrl, "GET", secret);
        if (!probe.complete || probe.status != 200
            || !QJsonDocument::fromJson(probe.body).object().value(QStringLiteral("items")).isArray()) {
            error = message("The MyStorage gateway did not return an authenticated backup listing.");
            return false;
        }
        config = {{QStringLiteral("endpoint"), endpoint.toString()}, {QStringLiteral("refresh"), secret}};
    } else {
        QTcpServer server;
        if (identifier.isEmpty() || !server.listen(QHostAddress::LocalHost)) {
            error = message("Enter an OAuth client ID and allow the local sign-in callback.");
            return false;
        }
        const bool google = m_provider == BackupProvider::GoogleDrive;
        const auto state = QString::fromLatin1(randomGen()->randomArray(32).toHex());
        const auto verifier = randomGen()->randomArray(48).toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
        const auto challenge = QCryptographicHash::hash(verifier, QCryptographicHash::Sha256)
                                   .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
        const auto callback = QStringLiteral("http://127.0.0.1:%1/callback").arg(server.serverPort());
        QMap<QString, QString> fields{{QStringLiteral("client_id"), identifier},
                                     {QStringLiteral("redirect_uri"), callback},
                                     {QStringLiteral("response_type"), QStringLiteral("code")},
                                     {QStringLiteral("state"), state},
                                     {QStringLiteral("code_challenge"), QString::fromLatin1(challenge)},
                                     {QStringLiteral("code_challenge_method"), QStringLiteral("S256")},
                                     {QStringLiteral("scope"), google ? QStringLiteral("https://www.googleapis.com/auth/drive.appdata")
                                                                     : QStringLiteral("offline_access Files.ReadWrite.AppFolder")}};
        if (google) {
            fields.insert(QStringLiteral("access_type"), QStringLiteral("offline"));
            fields.insert(QStringLiteral("prompt"), QStringLiteral("consent"));
        }
        QString declined;
        const auto code = receiveCode(m_parent, server, withParameters(QUrl(oauthBase(m_provider)), fields), state, declined);
        if (code.isEmpty()) {
            error = declined.isEmpty() ? message("The provider sign-in was cancelled or did not complete.") : declined;
            return false;
        }
        fields = {{QStringLiteral("client_id"), identifier},
                  {QStringLiteral("redirect_uri"), callback},
                  {QStringLiteral("grant_type"), QStringLiteral("authorization_code")},
                  {QStringLiteral("code_verifier"), QString::fromLatin1(verifier)},
                  {QStringLiteral("code"), code}};
        if (google && !secret.isEmpty()) {
            fields.insert(QStringLiteral("client_secret"), secret);
        }
        auto response = request(m_parent, tokenEndpoint(m_provider), "POST", {}, "application/x-www-form-urlencoded", form(fields));
        const auto tokens = QJsonDocument::fromJson(response.body).object();
        response.body.fill(0);
        const auto refresh = tokens.value(QStringLiteral("refresh_token")).toString();
        if (!response.complete || refresh.isEmpty()) {
            error = message("The provider rejected the authorization or did not grant offline access.");
            return false;
        }
        config = {{QStringLiteral("client"), identifier}, {QStringLiteral("secret"), secret}, {QStringLiteral("refresh"), refresh}};
    }
    if (!saveConnection(m_configuration, m_provider, config)) {
        error = message("Windows could not save the provider connection securely.");
        return false;
    }
    return true;
}

QString CloudBackup::accessToken(QString& error)
{
    auto config = loadConnection(m_configuration, m_provider);
    QString refresh = config.value(QStringLiteral("refresh")).toString();
    QString secret;
    QString rotated;
    QByteArray body;
    QMap<QString, QString> fields;
    // Clear the map first so the strings below are sole owners and fill() overwrites in place.
    // The QJsonObject copies cannot be overwritten through Qt's API and are only released.
    const auto wipe = qScopeGuard([&] {
        fields.clear();
        refresh.fill(QChar());
        secret.fill(QChar());
        rotated.fill(QChar());
        body.fill(0);
    });
    if (refresh.isEmpty()) {
        error = message("Connect your backup account first.");
        return {};
    }
    if (m_provider == BackupProvider::MyStorage) {
        return QString(refresh.constData(), refresh.size());
    }
    fields = {{QStringLiteral("grant_type"), QStringLiteral("refresh_token")},
              {QStringLiteral("client_id"), config.value(QStringLiteral("client")).toString()},
              {QStringLiteral("refresh_token"), refresh}};
    secret = config.value(QStringLiteral("secret")).toString();
    if (!secret.isEmpty() && m_provider == BackupProvider::GoogleDrive) {
        fields.insert(QStringLiteral("client_secret"), secret);
    }
    body = form(fields);
    auto response = request(m_parent, tokenEndpoint(m_provider), "POST", {}, "application/x-www-form-urlencoded", body);
    const auto tokens = QJsonDocument::fromJson(response.body).object();
    response.body.fill(0);
    const auto access = tokens.value(QStringLiteral("access_token")).toString();
    if (!response.complete || access.isEmpty()) {
        error = message("The provider session expired or could not be refreshed. Sign in again.");
        return {};
    }
    rotated = tokens.value(QStringLiteral("refresh_token")).toString();
    if (!rotated.isEmpty()) {
        config.insert(QStringLiteral("refresh"), rotated);
        if (!saveConnection(m_configuration, m_provider, config)) {
            error = message("Windows could not save the renewed connection.");
            return {};
        }
    }
    return access;
}

const auto KdbxSignature = QByteArray::fromHex("03d9a29a67fb4bb5");

bool validBackupName(const QString& name)
{
    static const QRegularExpression pattern(QStringLiteral("^Vaultwerk-[A-Za-z0-9-]{1,100}\\.vwbak$"));
    return pattern.match(name).hasMatch();
}

bool validRemoteId(BackupProvider provider, const QString& id)
{
    if (provider == BackupProvider::MyStorage) {
        return validBackupName(id);
    }
    static const QRegularExpression pattern(QStringLiteral("^[A-Za-z0-9._!:-]{1,256}$"));
    return id != QStringLiteral(".") && id != QStringLiteral("..") && pattern.match(id).hasMatch();
}

bool trustedDownloadRedirect(const QUrl& url)
{
    if (!url.isValid() || url.scheme() != QStringLiteral("https") || url.port(443) != 443
        || url.authority().contains(QLatin1Char('@')) || url.hasFragment()) {
        return false;
    }
    const auto host = url.host();
    return host.endsWith(QStringLiteral(".1drv.com")) || host.endsWith(QStringLiteral(".sharepoint.com"))
           || host.endsWith(QStringLiteral(".storage.live.com")) || host.endsWith(QStringLiteral(".svc.ms"))
           || host == QStringLiteral("api.onedrive.com");
}

bool CloudBackup::upload(const QString& localPath, QString& error, const QByteArray& expectedHash)
{
    QFile file(localPath);
    if (QFileInfo(localPath).isSymLink() || !file.open(QIODevice::ReadOnly) || file.size() > MaxTransfer) {
        error = message("The encrypted backup could not be read for upload.");
        return false;
    }
    const auto token = accessToken(error);
    if (token.isEmpty()) {
        return false;
    }
    const auto localName = QFileInfo(localPath).fileName();
    const auto name = validBackupName(localName)
                          ? localName
                          : QStringLiteral("Vaultwerk-%1-%2.vwbak")
                                .arg(QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss")),
                                     QUuid::createUuid().toString(QUuid::WithoutBraces));
    const auto bytes = file.read(MaxTransfer + 1);
    if (!file.atEnd() || bytes.size() > MaxTransfer || file.error() != QFile::NoError) {
        error = message("Could not read the complete encrypted backup.");
        return false;
    }
    if ((!expectedHash.isEmpty() && QCryptographicHash::hash(bytes, QCryptographicHash::Sha256) != expectedHash)
        || !bytes.startsWith(KdbxSignature)) {
        error = message("The encrypted local backup changed before upload.");
        return false;
    }
    if ((m_provider == BackupProvider::GoogleDrive && bytes.size() > GoogleMultipartLimit)
        || (m_provider == BackupProvider::OneDrive && bytes.size() > OneDriveSimpleUploadLimit)) {
        const auto send = [this](const QUrl& endpoint, const QByteArray& method, const QString& bearer,
                                 const QByteArray& type, const QByteArray& content, const TransferHeaders& headers) {
            return request(m_parent, endpoint, method, bearer, type, content, 1024 * 1024, headers);
        };
        if (uploadInFragments(m_provider, name, bytes, token, send)) {
            return true;
        }
        error = message("The provider did not confirm the large backup upload. The local backup is available for retry.");
        return false;
    }
    Response response;
    if (m_provider == BackupProvider::GoogleDrive) {
        const auto metadata = QJsonDocument(QJsonObject{{QStringLiteral("name"), name},
                                                        {QStringLiteral("parents"), QJsonArray{QStringLiteral("appDataFolder")}}})
                                  .toJson(QJsonDocument::Compact);
        const auto boundary = randomGen()->randomArray(24).toHex();
        const auto body = "--" + boundary + "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n" + metadata
                          + "\r\n--" + boundary + "\r\nContent-Type: application/octet-stream\r\n\r\n" + bytes
                          + "\r\n--" + boundary + "--\r\n";
        response = request(m_parent, QUrl(QStringLiteral("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart")),
                           "POST", token, "multipart/related; boundary=" + boundary, body);
    } else {
        const auto url = m_provider == BackupProvider::OneDrive
                             ? QUrl(Graph + AppFolder + QStringLiteral(":/") + name + QStringLiteral(":/content"))
                             : gatewayUrl(loadConnection(m_configuration, m_provider).value(QStringLiteral("endpoint")).toString())
                                   .resolved(QUrl(QStringLiteral("/v1/o/vaultwerk-backups/") + name));
        response = request(m_parent, url, "PUT", token, "application/octet-stream", bytes);
        // The MyStorage gateway is write-once. A retried upload whose earlier confirmation was lost
        // gets 409; accept it only when the stored object is byte-identical to this backup.
        if (m_provider == BackupProvider::MyStorage && response.complete && response.status == 409) {
            const auto stored = request(m_parent, url, "GET", token, {}, {}, MaxTransfer);
            if (stored.complete && stored.status == 200 && stored.body == bytes) {
                return true;
            }
            error = message("A different backup with this name already exists on MyStorage.");
            return false;
        }
    }
    if (!response.complete || response.status < 200 || response.status >= 300) {
        error = message("The provider did not confirm the backup upload.");
        return false;
    }
    return true;
}

QVector<CloudBackupFile> CloudBackup::list(QString& error)
{
    QVector<CloudBackupFile> backups;
    const auto token = accessToken(error);
    if (token.isEmpty()) {
        return backups;
    }
    const bool google = m_provider == BackupProvider::GoogleDrive;
    const bool oneDrive = m_provider == BackupProvider::OneDrive;
    const QUrl gateway = gatewayUrl(loadConnection(m_configuration, m_provider).value(QStringLiteral("endpoint")).toString());
    const QUrl endpoint = google ? QUrl(Drive + QStringLiteral("files"))
                          : oneDrive ? QUrl(Graph + AppFolder + QStringLiteral("/children"))
                                     : gateway.resolved(QUrl(QStringLiteral("/v1/list")));
    QMap<QString, QString> parameters;
    if (google) {
        parameters = {{QStringLiteral("spaces"), QStringLiteral("appDataFolder")},
                      {QStringLiteral("orderBy"), QStringLiteral("createdTime desc")},
                      {QStringLiteral("fields"), QStringLiteral("nextPageToken,files(id,name,createdTime)")},
                      {QStringLiteral("pageSize"), QStringLiteral("100")}};
    } else if (!oneDrive) {
        parameters = {{QStringLiteral("bucket"), QStringLiteral("vaultwerk-backups")},
                      {QStringLiteral("limit"), QStringLiteral("100")}};
    }
    auto page = withParameters(endpoint, parameters);
    for (int count = 0; count < 100 && !page.isEmpty(); ++count) {
        const auto response = request(m_parent, page, "GET", token);
        const auto data = QJsonDocument::fromJson(response.body).object();
        if (!response.complete || response.status != 200 || data.isEmpty()) {
            error = message("Could not list backups at the provider.");
            return {};
        }
        const auto entries = data.value(google ? QStringLiteral("files")
                                              : oneDrive ? QStringLiteral("value") : QStringLiteral("items")).toArray();
        for (const auto& item : entries) {
            const auto object = item.toObject();
            const auto name = object.value(oneDrive || google ? QStringLiteral("name") : QStringLiteral("key")).toString();
            const auto id = oneDrive || google ? object.value(QStringLiteral("id")).toString() : name;
            if (validBackupName(name) && validRemoteId(m_provider, id)) {
                backups.append({id,
                                name,
                                object.value(google ? QStringLiteral("createdTime")
                                                    : oneDrive ? QStringLiteral("createdDateTime") : QStringLiteral("updatedAt")).toString()});
            }
        }
        if (oneDrive) {
            page = QUrl(data.value(QStringLiteral("@odata.nextLink")).toString(), QUrl::StrictMode);
            if (!page.isValid() || page.scheme() != QStringLiteral("https")
                || page.host() != QStringLiteral("graph.microsoft.com") || page.port(443) != 443
                || page.authority().contains(QLatin1Char('@')) || page.hasFragment()
                || !page.adjusted(QUrl::NormalizePathSegments).path().startsWith(QStringLiteral("/v1.0/"))) {
                page.clear();
            }
        } else {
            const auto cursor = data.value(google ? QStringLiteral("nextPageToken") : QStringLiteral("nextCursor")).toString();
            if (cursor.isEmpty()) {
                page.clear();
            } else {
                parameters.insert(google ? QStringLiteral("pageToken") : QStringLiteral("cursor"), cursor);
                page = withParameters(endpoint, parameters);
            }
        }
    }
    return backups;
}

bool CloudBackup::download(const CloudBackupFile& file, const QString& destination, QString& error)
{
    if (!validRemoteId(m_provider, file.id) || destination.isEmpty() || QFileInfo(destination).isSymLink()
        || QFileInfo::exists(destination)) {
        error = message("The encrypted backup could not be downloaded.");
        return false;
    }
    const auto token = accessToken(error);
    if (token.isEmpty()) {
        return false;
    }
    const auto encoded = QString::fromLatin1(QUrl::toPercentEncoding(file.id));
    QUrl endpoint;
    if (m_provider == BackupProvider::GoogleDrive) {
        endpoint = QUrl(Drive + QStringLiteral("files/") + encoded + QStringLiteral("?alt=media"));
    } else if (m_provider == BackupProvider::OneDrive) {
        endpoint = QUrl(Graph + QStringLiteral("me/drive/items/") + encoded + QStringLiteral("/content"));
    } else {
        endpoint = gatewayUrl(loadConnection(m_configuration, m_provider).value(QStringLiteral("endpoint")).toString())
                       .resolved(QUrl(QStringLiteral("/v1/o/vaultwerk-backups/") + encoded));
    }
    auto response = request(m_parent, endpoint, "GET", token, {}, {}, MaxTransfer);
    if (m_provider == BackupProvider::OneDrive && response.status >= 300 && response.status < 400
        && response.redirect != endpoint && trustedDownloadRedirect(response.redirect)) {
        response = request(m_parent, response.redirect, "GET", {}, {}, {}, MaxTransfer);
    }
    QSaveFile output(destination);
    output.setDirectWriteFallback(false);
    if (!response.complete || response.status != 200 || !response.body.startsWith(KdbxSignature)
        || QFileInfo(destination).isSymLink() || QFileInfo::exists(destination) || !output.open(QIODevice::WriteOnly)
        || output.write(response.body) != response.body.size() || !output.commit()) {
        error = message("The encrypted backup could not be downloaded.");
        return false;
    }
    return true;
}
} // namespace ProjectVault
