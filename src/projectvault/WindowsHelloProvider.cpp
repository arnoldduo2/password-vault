/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

// The only file that talks to Windows Hello. The key-credential calls follow src/quickunlock/WindowsHello.cpp,
// with the difference that the key here protects a secret that is kept on disk.

#include "HelloProtection.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <winrt/base.h>
#include <winrt/windows.foundation.h>
#include <winrt/windows.security.credentials.h>
#include <winrt/windows.security.cryptography.h>
#include <winrt/windows.storage.streams.h>

#include "core/AsyncTask.h"

#include <QCoreApplication>
#include <QGuiApplication>
#include <QTimer>

#include <ppltasks.h>

using namespace winrt;
using namespace Windows::Security::Credentials;
using namespace Windows::Security::Cryptography;

namespace ProjectVault
{
namespace
{
// One credential per Windows account, shared by every vault directory and never replaced or deleted here: each
// vault signs its own random challenge, and replacing the key would lock out the other vaults and their backups.
const std::wstring KeyName{L"vaultwerk_vault_key"};

QString message(const char* text)
{
    return QCoreApplication::translate("HelloProtection", text);
}

// The Hello dialog can open behind the window; bring it forward.
void focusPrompt(int attempt = 0)
{
    QTimer::singleShot(500, qApp, [attempt] {
        if (auto window = ::FindWindowA("Credential Dialog Xaml Host", nullptr)) {
            ::SetForegroundWindow(window);
        } else if (attempt < 3) {
            focusPrompt(attempt + 1);
        }
    });
}

class WindowsHelloProvider final : public HelloProvider
{
public:
    QString unavailableReason() override
    {
        const auto unavailable = message("Windows Hello is not set up on this PC. Add a PIN, fingerprint or face in "
                                         "Windows Settings, under Accounts, Sign-in options.");
        // Never from a test or offscreen run.
        if (QGuiApplication::platformName() != QStringLiteral("windows")) {
            return unavailable;
        }
        try {
            const auto supported =
                concurrency::create_task([] { return KeyCredentialManager::IsSupportedAsync().get(); }).get();
            return supported ? QString() : unavailable;
        } catch (winrt::hresult_error const&) {
            return unavailable;
        }
    }

    QByteArray sign(const QByteArray& challenge, bool create, QString& error, bool* cancelled) override
    {
        if (cancelled) {
            *cancelled = false;
        }
        error = unavailableReason();
        if (!error.isEmpty()) {
            return {};
        }
        focusPrompt();
        QByteArray signature;
        QString failure;
        bool byUser = false;
        AsyncTask::runAndWaitForFuture([&] {
            try {
                auto copy = challenge;
                const auto buffer = CryptographicBuffer::CreateFromByteArray(
                    array_view<uint8_t>(reinterpret_cast<uint8_t*>(copy.data()), static_cast<uint32_t>(copy.size())));
                auto opened = KeyCredentialManager::OpenAsync(KeyName).get();
                if (opened.Status() == KeyCredentialStatus::NotFound && create) {
                    opened = KeyCredentialManager::RequestCreateAsync(KeyName, KeyCredentialCreationOption::FailIfExists)
                                 .get();
                }
                if (opened.Status() == KeyCredentialStatus::NotFound) {
                    failure = message("Windows Hello has no key for this vault (it was reset, or this is another PC). "
                                      "Use the recovery key.");
                    return false;
                }
                if (opened.Status() != KeyCredentialStatus::Success) {
                    byUser = opened.Status() == KeyCredentialStatus::UserCanceled;
                    failure = byUser ? message("Windows Hello was cancelled.")
                                     : message("Windows Hello is not available right now.");
                    return false;
                }
                const auto result = opened.Credential().RequestSignAsync(buffer).get();
                if (result.Status() != KeyCredentialStatus::Success) {
                    byUser = result.Status() == KeyCredentialStatus::UserCanceled;
                    failure = byUser ? message("Windows Hello was cancelled.")
                                     : message("Windows Hello could not verify you.");
                    return false;
                }
                const auto response = result.Result();
                signature = QByteArray(reinterpret_cast<const char*>(response.data()),
                                       static_cast<int>(response.Length()));
                return true;
            } catch (winrt::hresult_error const& ex) {
                failure = QString::fromStdString(winrt::to_string(ex.message()));
                return false;
            }
        });
        error = failure;
        if (cancelled) {
            *cancelled = byUser;
        }
        return signature;
    }
};
} // namespace

std::unique_ptr<HelloProvider> createWindowsHelloProvider()
{
    return std::make_unique<WindowsHelloProvider>();
}
} // namespace ProjectVault
