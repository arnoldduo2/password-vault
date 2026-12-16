/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/CloudBackupTransfer.h"

#include <cstdio>
#include <cstdlib>

using namespace ProjectVault;

namespace
{
void require(bool condition, const char* message)
{
    if (!condition) {
        std::fprintf(stderr, "%s\n", message);
        std::exit(1);
    }
}

CloudResponse reply(int status, const QByteArray& body = {})
{
    CloudResponse response;
    response.status = status;
    response.body = body;
    response.complete = status >= 200 && status < 300;
    return response;
}

void resumesGoogle()
{
    const auto name = QStringLiteral("Vaultwerk-synthetic.vwbak");
    const auto token = QStringLiteral("synthetic-test-token");
    const auto session = QUrl(QStringLiteral("https://www.googleapis.com/upload/drive/v3/files?upload_id=synthetic"));
    const QByteArray bytes(4 * 1024 * 1024 + 11, 'A');
    const auto total = QByteArray::number(bytes.size());
    int calls = 0;
    const auto send = [&](const QUrl& url, const QByteArray& method, const QString& bearer, const QByteArray& type,
                          const QByteArray& body, const TransferHeaders& headers) {
        ++calls;
        if (calls == 1) {
            require(url.query() == QStringLiteral("uploadType=resumable") && method == "POST" && bearer == token,
                    "Google Drive initiates an authenticated resumable session");
            require(type == "application/json" && body.contains("appDataFolder")
                        && headers.contains({"X-Upload-Content-Length", total}),
                    "Google metadata contains the private folder and declared encrypted size");
            auto response = reply(200);
            response.location = session.toEncoded();
            return response;
        }
        require(url == session && method == "PUT" && bearer.isEmpty(), "Google chunks do not forward the account token");
        if (calls == 2) {
            require(body == bytes.left(4194304) && headers.contains({"Content-Range", "bytes 0-4194303/" + total}),
                    "Google first range is aligned and byte-exact");
            return reply(503);
        }
        if (calls == 3) {
            require(body.isEmpty() && headers.contains({"Content-Range", "bytes */" + total}),
                    "Google checks its acknowledged range after a transient error");
            auto response = reply(308);
            response.range = "bytes=0-4194303";
            return response;
        }
        require(calls == 4 && body == bytes.right(11)
                    && headers.contains({"Content-Range", "bytes 4194304-4194314/" + total}),
                "Google resumes from the acknowledged byte and sends an exact final fragment");
        return reply(201, R"({"id":"fixture"})");
    };
    require(uploadInFragments(BackupProvider::GoogleDrive, name, bytes, token, send) && calls == 4,
            "Google resumable upload must confirm the final item");
}

void sendsOneDriveFragments()
{
    const auto name = QStringLiteral("Vaultwerk-synthetic.vwbak");
    const auto token = QStringLiteral("synthetic-test-token");
    const auto session = QUrl(QStringLiteral("https://fixture.up.1drv.com/upload?session=synthetic"));
    const QByteArray bytes(5 * 1024 * 1024 + 3, 'B');
    const auto total = QByteArray::number(bytes.size());
    int calls = 0;
    const auto send = [&](const QUrl& url, const QByteArray& method, const QString& bearer, const QByteArray&,
                          const QByteArray& body, const TransferHeaders& headers) {
        ++calls;
        if (calls == 1) {
            require(method == "GET" && bearer == token && url.path() == QStringLiteral("/v1.0/me/drive/special/approot"),
                    "OneDrive resolves its app folder");
            return reply(200, R"({"id":"fixture-folder"})");
        }
        if (calls == 2) {
            require(method == "POST" && bearer == token && body.contains("conflictBehavior")
                        && url.path() == QStringLiteral("/v1.0/me/drive/items/fixture-folder:/Vaultwerk-synthetic.vwbak:/createUploadSession"),
                    "OneDrive creates an upload session for the file in its app folder");
            return reply(200, R"({"uploadUrl":"https://fixture.up.1drv.com/upload?session=synthetic"})");
        }
        require(url == session && method == "PUT" && bearer.isEmpty(), "OneDrive fragments use only their preauthorized URL");
        if (calls == 3) {
            require(body == bytes.left(5242880) && headers.contains({"Content-Range", "bytes 0-5242879/" + total}),
                    "OneDrive first range is a multiple of 320 KiB");
            return reply(202, R"({"nextExpectedRanges":["5242880-"]})");
        }
        require(calls == 4 && body == bytes.right(3)
                    && headers.contains({"Content-Range", "bytes 5242880-5242882/" + total}),
                "OneDrive sends the final bytes at the acknowledged offset");
        return reply(201, R"({"id":"fixture"})");
    };
    require(uploadInFragments(BackupProvider::OneDrive, name, bytes, token, send) && calls == 4,
            "OneDrive resumable upload must confirm the final item");
}

void refusesUntrustedUrl()
{
    int calls = 0;
    const auto send = [&](const QUrl&, const QByteArray&, const QString&, const QByteArray&, const QByteArray&,
                          const TransferHeaders&) {
        ++calls;
        auto response = reply(200);
        response.location = "https://example.invalid/upload/drive/v3/files?upload_id=untrusted";
        return response;
    };
    require(!uploadInFragments(BackupProvider::GoogleDrive, QStringLiteral("synthetic.vwbak"), "fixture",
                               QStringLiteral("synthetic-token"), send)
                && calls == 1,
            "Unexpected upload hosts receive neither the account token nor the encrypted file");
}

void stopsWhenCancelled()
{
    int calls = 0;
    const auto send = [&](const QUrl&, const QByteArray&, const QString&, const QByteArray&, const QByteArray&,
                          const TransferHeaders&) {
        ++calls;
        if (calls == 1) {
            auto response = reply(200);
            response.location = "https://www.googleapis.com/upload/drive/v3/files?upload_id=synthetic";
            return response;
        }
        auto response = reply(308);
        response.cancelled = true;
        return response;
    };
    require(!uploadInFragments(BackupProvider::GoogleDrive, QStringLiteral("synthetic.vwbak"), "fixture",
                               QStringLiteral("synthetic-token"), send)
                && calls == 2,
            "Cancellation stops a resumable transfer without a status probe or retry");
}
} // namespace

int main()
{
    resumesGoogle();
    sendsOneDriveFragments();
    refusesUntrustedUrl();
    stopsWhenCancelled();
}
