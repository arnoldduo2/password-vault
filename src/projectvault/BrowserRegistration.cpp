/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "BrowserRegistration.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QStandardPaths>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <iterator>
#include <string>

namespace ProjectVault
{
namespace
{
const auto HostName = QStringLiteral("com.vaultwerk.bridge");
// Follows from "key" in extension/manifest.json.
const auto ExtensionId = QStringLiteral("agnnphjoeifpghfioeffabcnmheopjng");

std::wstring registryKey(Browser browser, const QString& root)
{
    const auto vendor = browser == Browser::Chrome ? QStringLiteral("Google\\Chrome")
                        : browser == Browser::Edge ? QStringLiteral("Microsoft\\Edge")
                                                   : QStringLiteral("BraveSoftware\\Brave-Browser");
    return QStringLiteral("%1\\%2\\NativeMessagingHosts\\%3").arg(root, vendor, HostName).toStdWString();
}

QString manifestPath()
{
    return QDir(QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation))
        .filePath(QStringLiteral("Vaultwerk/browser/%1.json").arg(HostName));
}

} // namespace

bool isRegistered(Browser browser, const QString& root)
{
    return RegGetValueW(HKEY_CURRENT_USER, registryKey(browser, root).c_str(), nullptr, RRF_RT_REG_SZ, nullptr, nullptr,
                        nullptr)
           == ERROR_SUCCESS;
}

QString browserName(Browser browser)
{
    return browser == Browser::Chrome ? QStringLiteral("Chrome")
           : browser == Browser::Edge ? QStringLiteral("Edge")
                                      : QStringLiteral("Brave");
}

void repairRegistration(const QString& bridgePath, const QString& root)
{
    QFile file(manifestPath());
    if (!QFile::exists(bridgePath) || (file.open(QIODevice::ReadOnly) && file.readAll() == hostManifest(bridgePath))) {
        return;
    }
    file.close();
    for (const auto browser : AllBrowsers) {
        if (isRegistered(browser, root)) {
            // Tried again at the next unlock when it fails.
            QString ignored;
            registerBrowser(browser, bridgePath, ignored, root);
        }
    }
}

QByteArray hostManifest(const QString& bridgePath)
{
    const QJsonObject manifest{
        {QStringLiteral("name"), HostName},
        {QStringLiteral("description"), QStringLiteral("Connects the Vaultwerk extension to Vaultwerk")},
        {QStringLiteral("path"), QDir::toNativeSeparators(bridgePath)},
        {QStringLiteral("type"), QStringLiteral("stdio")},
        {QStringLiteral("allowed_origins"), QJsonArray{QStringLiteral("chrome-extension://%1/").arg(ExtensionId)}}};
    return QJsonDocument(manifest).toJson();
}

bool registerBrowser(Browser browser, const QString& bridgePath, QString& error, const QString& root)
{
    const auto path = manifestPath();
    const auto manifest = hostManifest(bridgePath);
    QSaveFile file(path);
    if (!QDir().mkpath(QFileInfo(path).absolutePath()) || !file.open(QIODevice::WriteOnly)
        || file.write(manifest) != manifest.size() || !file.commit()) {
        error = QCoreApplication::translate("BrowserRegistration", "The browser connection file could not be written.");
        return false;
    }
    const auto value = QDir::toNativeSeparators(path).toStdWString();
    HKEY key = nullptr;
    bool written = RegCreateKeyExW(HKEY_CURRENT_USER, registryKey(browser, root).c_str(), 0, nullptr,
                                   REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &key, nullptr)
                   == ERROR_SUCCESS;
    if (written) {
        written = RegSetValueExW(key, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()),
                                 static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)))
                  == ERROR_SUCCESS;
        RegCloseKey(key);
    }
    if (!written) {
        error = QCoreApplication::translate("BrowserRegistration", "The browser could not be registered with Windows.");
    }
    return written;
}

void unregisterBrowser(Browser browser, const QString& root)
{
    RegDeleteTreeW(HKEY_CURRENT_USER, registryKey(browser, root).c_str());
    if (registeredBrowsers(root).isEmpty()) {
        QFile::remove(manifestPath());
    }
}

QVector<Browser> registeredBrowsers(const QString& root)
{
    QVector<Browser> found;
    std::copy_if(std::begin(AllBrowsers), std::end(AllBrowsers), std::back_inserter(found),
                 [&root](Browser browser) { return isRegistered(browser, root); });
    return found;
}

bool changeRegistration(const QVector<Browser>& browsers,
                        const QString& bridgePath,
                        const std::function<bool(QString&)>& save,
                        QString& error,
                        const QString& root)
{
    const auto content = [] {
        QFile file(manifestPath());
        return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
    };
    const auto before = registeredBrowsers(root);
    const auto manifest = content();
    const bool done = std::all_of(browsers.cbegin(), browsers.cend(),
                                  [&](Browser browser) { return registerBrowser(browser, bridgePath, error, root); })
                      && save(error);
    // The ones to go: those no longer chosen, or after a failure the new ones.
    const auto& stay = done ? browsers : before;
    for (const auto browser : AllBrowsers) {
        if (!stay.contains(browser)) {
            unregisterBrowser(browser, root);
        }
    }
    if (!done && !before.isEmpty() && !manifest.isEmpty() && content() != manifest) {
        QSaveFile file(manifestPath());
        if (file.open(QIODevice::WriteOnly) && file.write(manifest) == manifest.size()) {
            file.commit();
        }
    }
    return done;
}
} // namespace ProjectVault
