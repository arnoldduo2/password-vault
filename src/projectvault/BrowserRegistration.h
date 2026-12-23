/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_BROWSERREGISTRATION_H
#define PROJECTVAULT_BROWSERREGISTRATION_H

#include <QByteArray>
#include <QString>

namespace ProjectVault
{
enum class Browser
{
    Chrome,
    Edge,
    Brave
};

// Tells a browser of the current user where the helper is and which extension may start it. `root` is a path under
// HKEY_CURRENT_USER; only tests change it.
bool registerBrowser(Browser browser,
                     const QString& bridgePath,
                     QString& error,
                     const QString& root = QStringLiteral("Software"));
// The last browser to go also removes the manifest file.
void unregisterBrowser(Browser browser, const QString& root = QStringLiteral("Software"));
bool isRegistered(Browser browser, const QString& root = QStringLiteral("Software"));
// Puts the entries of the registered browsers right when they do not name `bridgePath`, as after Vaultwerk was moved.
// Registers no further browser, and does nothing when there is no helper at that path.
void repairRegistration(const QString& bridgePath, const QString& root = QStringLiteral("Software"));

inline constexpr Browser AllBrowsers[] = {Browser::Chrome, Browser::Edge, Browser::Brave};
QString browserName(Browser browser);

// The native messaging host manifest, the same for every browser.
QByteArray hostManifest(const QString& bridgePath);
} // namespace ProjectVault

#endif
