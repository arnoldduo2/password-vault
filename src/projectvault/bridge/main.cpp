/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

// vaultwerk-bridge.exe: a browser starts it for the Vaultwerk extension. It passes messages between the browser
// (standard input and output) and the vaultwerk.exe beside it (a named pipe), and keeps nothing.

#include "../BridgeProtocol.h"

#include <QCoreApplication>
#include <QJsonValue>
#include <QLocalSocket>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <string>
#include <thread>
#include <utility>

using namespace ProjectVault;

namespace
{
const auto Vaultwerk = QStringLiteral("vaultwerk.exe");

// Ends at once. A normal exit can wait for the other thread, which is blocked reading standard input.
[[noreturn]] void leave()
{
    TerminateProcess(GetCurrentProcess(), 0);
    std::abort();
}

void sendToBrowser(const QJsonObject& message)
{
    auto bytes = frame(message);
    DWORD written = 0;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes.constData(), static_cast<DWORD>(bytes.size()), &written, nullptr)
        || written != static_cast<DWORD>(bytes.size())) {
        leave();
    }
    bytes.fill(0);
}

// Starts the vaultwerk.exe beside this program, without the browser's handles and outside its job if that is allowed.
bool startVaultwerk()
{
    auto folder = programPath(GetCurrentProcessId()).section(QLatin1Char('\\'), 0, -2);
    if (folder.isEmpty()) {
        return false;
    }
    const auto program = (folder + QLatin1Char('\\') + Vaultwerk).toStdWString();
    const auto directory = folder.toStdWString();
    const auto start = [&](DWORD flags) {
        auto command = L'"' + program + L'"';
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        if (!CreateProcessW(program.c_str(), command.data(), nullptr, nullptr, FALSE, flags, nullptr, directory.c_str(),
                            &startup, &process)) {
            return false;
        }
        AllowSetForegroundWindow(process.dwProcessId);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return true;
    };
    return start(CREATE_BREAKAWAY_FROM_JOB) || start(0);
}

class Relay
{
public:
    Relay()
    {
        QObject::connect(&m_pipe, &QLocalSocket::readyRead, &m_pipe, [this] { fromVaultwerk(); });
        // Vaultwerk is gone, perhaps for an update that replaces this file too. The extension starts a new helper.
        QObject::connect(&m_pipe, &QLocalSocket::disconnected, &m_pipe, [this] {
            if (m_connected) {
                leave();
            }
        });
    }

    void fromBrowser(const QByteArray& bytes)
    {
        m_browser.feed(bytes);
        while (const auto request = m_browser.next()) {
            pass(*request);
            wipeSecrets(*request);
        }
        if (m_browser.failed()) {
            leave();
        }
    }

private:
    void pass(const QJsonObject& request)
    {
        const bool connected = connectToVaultwerk();
        if (request.value(QStringLiteral("type")) == QStringLiteral("launch")) {
            if (connected || startVaultwerk()) {
                sendToBrowser({{QStringLiteral("v"), BridgeVersion},
                               {QStringLiteral("id"), request.value(QStringLiteral("id"))},
                               {QStringLiteral("ok"), true}});
            } else {
                sendToBrowser(errorReply(request, QStringLiteral("failed")));
            }
            return;
        }
        if (!connected) {
            sendToBrowser(errorReply(request, QStringLiteral("notRunning")));
            return;
        }
        // Windows lets a program come to the front only with the right of the one in front, which started this helper.
        AllowSetForegroundWindow(m_serverPid);
        auto bytes = frame(request);
        if (bytes.isEmpty()) {
            sendToBrowser(errorReply(request, QStringLiteral("badRequest")));
            return;
        }
        m_pipe.write(bytes);
        m_pipe.flush();
        bytes.fill(0);
    }

    bool connectToVaultwerk()
    {
        if (m_connected) {
            return true;
        }
        m_pipe.connectToServer(bridgePipeName());
        if (!m_pipe.waitForConnected(1000)) {
            m_pipe.abort();
            return false;
        }
        // Any program of this user can take the pipe's name; only our own Vaultwerk may read a request.
        if (!GetNamedPipeServerProcessId(reinterpret_cast<HANDLE>(m_pipe.socketDescriptor()), &m_serverPid)
            || !isNeighbour(m_serverPid, Vaultwerk)) {
            m_pipe.abort();
            return false;
        }
        m_connected = true;
        return true;
    }

    void fromVaultwerk()
    {
        if (!m_connected) {
            return;
        }
        auto bytes = m_pipe.readAll();
        m_vaultwerk.feed(bytes);
        bytes.fill(0);
        while (const auto message = m_vaultwerk.next()) {
            sendToBrowser(*message);
            wipeSecrets(*message);
        }
        if (m_vaultwerk.failed()) {
            leave();
        }
    }

    QLocalSocket m_pipe;
    FrameReader m_browser;
    FrameReader m_vaultwerk;
    ULONG m_serverPid = 0;
    bool m_connected = false;
};
} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    Relay relay;
    std::thread([&relay, &app] {
        const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        char buffer[4096];
        DWORD size = 0;
        while (ReadFile(input, buffer, sizeof(buffer), &size, nullptr) && size > 0) {
            auto pass = [&relay, bytes = QByteArray(buffer, static_cast<qsizetype>(size))]() mutable {
                relay.fromBrowser(bytes);
                bytes.fill(0);
            };
            QMetaObject::invokeMethod(&app, std::move(pass), Qt::QueuedConnection);
            SecureZeroMemory(buffer, sizeof(buffer));
        }
        // The browser closed the connection.
        leave();
    }).detach();
    QCoreApplication::exec();
    leave();
}
