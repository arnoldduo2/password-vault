/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "CloudBackupTransfer.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>

#include <algorithm>
#include <limits>
#include <optional>

namespace ProjectVault
{
namespace
{
const auto Graph = QStringLiteral("https://graph.microsoft.com/v1.0/");

bool isSuccess(const CloudResponse& response)
{
    return response.complete && (response.status == 200 || response.status == 201);
}

QJsonObject responseObject(const CloudResponse& response)
{
    return QJsonDocument::fromJson(response.body).object();
}

QUrl beginUpload(BackupProvider provider, const QString& name, qsizetype size, const QString& bearer,
                 const SendCloudRequest& send)
{
    if (provider == BackupProvider::GoogleDrive) {
        const auto metadata = QJsonDocument(QJsonObject{{QStringLiteral("name"), name},
                                                        {QStringLiteral("parents"), QJsonArray{QStringLiteral("appDataFolder")}}})
                                  .toJson(QJsonDocument::Compact);
        const auto response = send(QUrl(QStringLiteral("https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable")),
                                   "POST",
                                   bearer,
                                   "application/json",
                                   metadata,
                                   {{"X-Upload-Content-Type", "application/octet-stream"},
                                    {"X-Upload-Content-Length", QByteArray::number(size)}});
        return isSuccess(response) ? QUrl::fromEncoded(response.location, QUrl::StrictMode) : QUrl();
    }

    const auto folder = send(QUrl(Graph + QStringLiteral("me/drive/special/approot")), "GET", bearer, {}, {}, {});
    const auto folderId = responseObject(folder).value(QStringLiteral("id")).toString();
    if (!isSuccess(folder) || folderId.isEmpty()) {
        return {};
    }
    const auto encodedFolder = QString::fromLatin1(QUrl::toPercentEncoding(folderId));
    const auto encodedName = QString::fromLatin1(QUrl::toPercentEncoding(name));
    const auto endpoint = QUrl(Graph + QStringLiteral("me/drive/items/") + encodedFolder + QStringLiteral(":/")
                               + encodedName + QStringLiteral(":/createUploadSession"));
    const auto metadata = QJsonDocument(QJsonObject{{QStringLiteral("item"),
                                                    QJsonObject{{QStringLiteral("@microsoft.graph.conflictBehavior"),
                                                                 QStringLiteral("fail")},
                                                                {QStringLiteral("name"), name}}}})
                              .toJson(QJsonDocument::Compact);
    const auto response = send(endpoint, "POST", bearer, "application/json", metadata, {});
    return isSuccess(response) ? QUrl(responseObject(response).value(QStringLiteral("uploadUrl")).toString(), QUrl::StrictMode)
                               : QUrl();
}

bool trustedUpload(BackupProvider provider, const QUrl& url)
{
    if (!url.isValid() || url.scheme() != QStringLiteral("https") || url.port(443) != 443
        || url.authority().contains(QLatin1Char('@')) || url.hasFragment()) {
        return false;
    }
    const auto host = url.host();
    if (provider == BackupProvider::GoogleDrive) {
        return host == QStringLiteral("www.googleapis.com") && url.path().startsWith(QStringLiteral("/upload/drive/"));
    }
    return host.endsWith(QStringLiteral(".up.1drv.com")) || host.endsWith(QStringLiteral(".sharepoint.com"))
           || host == QStringLiteral("api.onedrive.com") || host.endsWith(QStringLiteral(".storage.live.com"));
}

std::optional<qint64> nextOffset(BackupProvider provider, const CloudResponse& response)
{
    if (provider == BackupProvider::GoogleDrive) {
        if (response.status != 308) {
            return std::nullopt;
        }
        if (response.range.isEmpty()) {
            return 0;
        }
        constexpr qsizetype PrefixSize = sizeof("bytes=0-") - 1;
        bool valid = false;
        const auto last = response.range.mid(PrefixSize).toLongLong(&valid);
        if (!response.range.startsWith("bytes=0-") || !valid || last < 0 || last == std::numeric_limits<qint64>::max()) {
            return std::nullopt;
        }
        return last + 1;
    }
    if (!response.complete || (response.status != 200 && response.status != 202)) {
        return std::nullopt;
    }
    const auto ranges = responseObject(response).value(QStringLiteral("nextExpectedRanges")).toArray();
    const auto first = ranges.isEmpty() ? QString() : ranges.first().toString();
    static const QRegularExpression format(QStringLiteral("^([0-9]+)-([0-9]*)$"));
    const auto match = format.match(first);
    bool valid = false;
    const auto offset = match.captured(1).toLongLong(&valid);
    return match.hasMatch() && valid ? std::optional<qint64>(offset) : std::nullopt;
}

bool shouldProbe(const CloudResponse& response)
{
    return !response.cancelled && (response.status == 0 || response.status == 408 || response.status >= 500);
}

CloudResponse querySession(BackupProvider provider, const QUrl& url, qsizetype total, const SendCloudRequest& send)
{
    if (provider == BackupProvider::GoogleDrive) {
        return send(url, "PUT", {}, {}, {}, {{"Content-Length", "0"}, {"Content-Range", "bytes */" + QByteArray::number(total)}});
    }
    return send(url, "GET", {}, {}, {}, {});
}
} // namespace

bool uploadInFragments(BackupProvider provider,
                       const QString& name,
                       const QByteArray& content,
                       const QString& bearer,
                       const SendCloudRequest& send)
{
    if ((provider != BackupProvider::GoogleDrive && provider != BackupProvider::OneDrive) || content.isEmpty()) {
        return false;
    }
    const auto url = beginUpload(provider, name, content.size(), bearer, send);
    if (!trustedUpload(provider, url)) {
        return false;
    }
    const qsizetype chunkSize = provider == BackupProvider::GoogleDrive ? 4 * 1024 * 1024 : 5 * 1024 * 1024;
    const auto total = content.size();
    const auto totalLabel = QByteArray::number(total);
    qsizetype offset = 0;
    for (qsizetype attempts = 0, limit = ((total + chunkSize - 1) / chunkSize) * 4 + 8; attempts < limit; ++attempts) {
        const auto count = std::min(chunkSize, total - offset);
        const auto end = offset + count;
        const auto range = "bytes " + QByteArray::number(offset) + '-' + QByteArray::number(end - 1) + '/' + totalLabel;
        auto response = send(url, "PUT", {}, "application/octet-stream", content.mid(offset, count),
                             {{"Content-Length", QByteArray::number(count)}, {"Content-Range", range}});
        if (shouldProbe(response)) {
            response = querySession(provider, url, total, send);
        }
        if (response.cancelled) {
            return false;
        }
        if (isSuccess(response) && !responseObject(response).value(QStringLiteral("id")).toString().isEmpty()) {
            return end == total;
        }
        const auto next = nextOffset(provider, response);
        if (!next || *next < offset || *next > end || *next >= total) {
            return false;
        }
        offset = static_cast<qsizetype>(*next);
    }
    return false;
}
} // namespace ProjectVault
