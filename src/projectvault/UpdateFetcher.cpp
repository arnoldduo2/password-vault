/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

// The real network side of the updater: one HTTPS request at a time, no redirects, no cookies, no credentials.
#include "UpdatePublicKey.h"
#include "UpdateService.h"

#include <QDir>
#include <QEventLoop>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QStandardPaths>
#include <QTimer>

namespace ProjectVault
{
namespace
{
constexpr int StallMs = 30000;
constexpr qint64 DeadlineMs = 15 * 60 * 1000;

Update::Response request(const QUrl& url, qint64 maxBytes, const std::atomic_bool& cancelled)
{
    Update::Response response;
    // Belt and braces: the pure code checks every address too.
    if (!Update::allowedUrl(url) || cancelled.load()) {
        return response;
    }
    QNetworkAccessManager network;
    QNetworkRequest get(url);
    get.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("Vaultwerk-Updater"));
    get.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    get.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
    get.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
    get.setAttribute(QNetworkRequest::CacheSaveControlAttribute, false);
    get.setTransferTimeout(StallMs);
    auto* reply = network.get(get);

    QByteArray body;
    const auto read = [&] {
        body += reply->readAll();
        if (body.size() > maxBytes) {
            response.tooLarge = true;
            reply->abort();
        }
    };
    QEventLoop loop;
    QObject::connect(reply, &QNetworkReply::readyRead, &loop, read);
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    // Stops a cancelled job, and a server that trickles bytes forever.
    QTimer watch;
    qint64 elapsed = 0;
    QObject::connect(&watch, &QTimer::timeout, &loop, [&] {
        elapsed += watch.interval();
        if (cancelled.load() || elapsed > DeadlineMs) {
            reply->abort();
        }
    });
    watch.start(100);
    if (!reply->isFinished()) {
        loop.exec();
    }
    if (!response.tooLarge) {
        read();
    }
    response.status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    response.redirect = reply->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl();
    if (!response.tooLarge) {
        response.body = body;
    }
    // An HTTP error status speaks for itself; this is for a transfer that did not finish.
    if (reply->error() != QNetworkReply::NoError && response.status < 300) {
        response.error = reply->errorString();
    }
    delete reply;
    return response;
}
} // namespace

UpdateService::Options defaultUpdateOptions(const QString& currentVersion)
{
    UpdateService::Options options;
    options.publicKey = QByteArray::fromHex(UpdatePublicKeyHex);
    options.currentVersion = currentVersion;
    options.downloadDirectory =
        QDir(QStandardPaths::writableLocation(QStandardPaths::TempLocation)).filePath(QStringLiteral("VaultwerkUpdate"));
    options.fetch = [](std::shared_ptr<const std::atomic_bool> cancelled) -> Update::Fetch {
        return [cancelled](const QUrl& url, qint64 maxBytes) { return request(url, maxBytes, *cancelled); };
    };
    return options;
}
} // namespace ProjectVault
