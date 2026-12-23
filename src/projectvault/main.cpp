/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ProjectVaultWidget.h"
#include "BackupService.h"
#include "BridgeServer.h"
#include "BrowserRegistration.h"
#include "RunningInstance.h"
#include "UpdateInstaller.h"
#include "UpdateService.h"
#include "VaultFonts.h"
#include "core/Bootstrap.h"
#include "crypto/Crypto.h"

#include <QApplication>
#include <QCommandLineParser>
#include <QDir>
#include <QFile>
#include <QFont>
#include <QMessageBox>
#include <QLockFile>
#include <QStandardPaths>

#include <cstdio>
#include <cstring>
#include <memory>

namespace
{
// Temporary, for the trial of plan Task 1 in real browsers; the broker of Task 6 replaces it. It registers the browsers,
// always answers "locked" and shows the window on "unlock". It never touches the vault.
std::unique_ptr<ProjectVault::BridgeServer> startBrowserTrial(QWidget& window)
{
    using namespace ProjectVault;
    const auto bridge = QCoreApplication::applicationDirPath() + QStringLiteral("/vaultwerk-bridge.exe");
    for (const auto browser : {Browser::Chrome, Browser::Edge, Browser::Brave}) {
        QString error;
        if (!registerBrowser(browser, bridge, error)) {
            QMessageBox::warning(&window, QObject::tr("Vaultwerk"), error);
        }
    }
    auto server = std::make_unique<BridgeServer>(
        [](quint32 pid) { return isNeighbour(pid, QStringLiteral("vaultwerk-bridge.exe")); });
    auto* pipe = server.get();
    QObject::connect(pipe, &BridgeServer::received, &window, [pipe, &window](quint64 client, const QJsonObject& request) {
        const auto type = request.value(QStringLiteral("type")).toString();
        QJsonObject reply{{QStringLiteral("v"), BridgeVersion},
                          {QStringLiteral("id"), request.value(QStringLiteral("id"))},
                          {QStringLiteral("ok"), true}};
        if (type == QStringLiteral("status")) {
            reply.insert(QStringLiteral("state"), QStringLiteral("locked"));
            reply.insert(QStringLiteral("paired"), false);
        } else if (type == QStringLiteral("unlock")) {
            window.setWindowState(window.windowState() & ~Qt::WindowMinimized);
            window.show();
            window.raise();
            window.activateWindow();
        } else {
            reply = errorReply(request, QStringLiteral("notPaired"));
        }
        pipe->reply(client, reply);
    });
    if (!server->listen(bridgePipeName())) {
        QMessageBox::warning(&window, QObject::tr("Vaultwerk"), QObject::tr("The browser connection could not be started."));
    }
    return server;
}
} // namespace

int main(int argc, char* argv[])
{
    // For Package-Vaultwerk.ps1: what this executable itself carries. Opens no window and no vault.
    if (argc == 2 && std::strcmp(argv[1], "--build-info") == 0) {
        const auto key = ProjectVault::defaultUpdateOptions(QStringLiteral(VAULTWERK_VERSION)).publicKey.toHex();
        std::printf("version %s\npublickey %s\n", VAULTWERK_VERSION, key.constData());
        return 0;
    }
    // Harden the process before any window or plugin exists: restrict the process DACL so other
    // non-elevated processes cannot read vault memory, disable crash dumps, and stop DLL loading
    // from the current directory. Bootstrap::bootstrap() is not used because it installs
    // KeePassXC translators.
#ifdef QT_NO_DEBUG
    Bootstrap::disableCoreDumps();
#endif
    Bootstrap::setupSearchPaths();
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("Vaultwerk"));
    QApplication::setApplicationVersion(QStringLiteral(VAULTWERK_VERSION));
    QApplication::setStyle(QStringLiteral("Fusion"));
    // Bundled fonts register before any stylesheet applies; without them the UI stays on Segoe UI.
    const bool hasGeist = ProjectVault::loadBundledFonts().contains(QStringLiteral("Geist"));
    QApplication::setFont(QFont(hasGeist ? QStringLiteral("Geist") : QStringLiteral("Segoe UI"), 10));

    if (!Crypto::init()) {
        QMessageBox::critical(nullptr, QObject::tr("Vaultwerk"), QObject::tr("The vault's cryptography could not be initialized."));
        return 1;
    }
    QCommandLineParser parser;
    parser.setApplicationDescription(QObject::tr("Encrypted project credential vault"));
    parser.addHelpOption();
    const QCommandLineOption dataDirectory(QStringLiteral("data-directory"),
                                           QObject::tr("Open a separate local vault directory."),
                                           QObject::tr("absolute path"));
    parser.addOption(dataDirectory);
    const QCommandLineOption browserTrial(QStringLiteral("browser-trial"),
                                          QStringLiteral("Temporary: register the browsers and answer the extension."));
    parser.addOption(browserTrial);
    parser.process(app);
    const auto directory = parser.isSet(dataDirectory) ? parser.value(dataDirectory)
                                                       : QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    if (!QDir::isAbsolutePath(directory) || !QDir().mkpath(directory)) {
        QMessageBox::critical(nullptr, QObject::tr("Vaultwerk"), QObject::tr("Could not create the vault directory."));
        return 1;
    }
    const QDir root(directory);
    QLockFile instance(root.filePath(QStringLiteral("vaultwerk.instance")));
    instance.setStaleLockTime(0);
    if (!instance.tryLock(0)) {
        // It can run with its window hidden, so a second start is how to find it.
        if (ProjectVault::RunningInstance::show(directory)) {
            return 0;
        }
        QMessageBox::warning(nullptr, QObject::tr("Vaultwerk"), QObject::tr("The vault is already open or its directory is unavailable."));
        return 1;
    }
    // Before the slower steps below, so that a second start meanwhile is answered.
    ProjectVault::RunningInstance running(directory);
    running.listen();
    QString error;
    const auto catalogPath = ProjectVault::BackupService::activeCatalog(root, error);
    if (catalogPath.isEmpty()) {
        QMessageBox::warning(nullptr, QObject::tr("Vaultwerk"), error);
    }
    std::unique_ptr<ProjectVault::StagedInstaller> installer;
    int result = 0;
    {
        ProjectVault::ProjectVaultWidget window(catalogPath, directory);
        QObject::connect(&running, &ProjectVault::RunningInstance::showRequested, &window,
                         &ProjectVault::ProjectVaultWidget::bringForward);
        window.show();
        window.startUpdates();
        const auto trial = parser.isSet(browserTrial) ? startBrowserTrial(window) : nullptr;
        result = app.exec();
        installer = window.takePendingInstaller();
    }
    // The vault is closed and its lock released before the setup touches the program files.
    instance.unlock();
    if (installer && !installer->launch(error)) {
        QMessageBox::warning(nullptr, QObject::tr("Vaultwerk"), error);
        return 1;
    }
    return result;
}
