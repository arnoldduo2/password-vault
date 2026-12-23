/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "RunningInstance.h"
#include "BridgeProtocol.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QLocalSocket>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace ProjectVault
{
namespace
{
constexpr int AnswerMs = 3000;

QString pipeName(const QString& directory)
{
    // The same folder can be written in several ways. The name does not show the path to other programs.
    const auto canonical = QFileInfo(directory).canonicalFilePath();
    const auto path = (canonical.isEmpty() ? QDir::cleanPath(directory) : canonical).toCaseFolded().toUtf8();
    return QStringLiteral("vaultwerk-window-")
           + QString::fromLatin1(QCryptographicHash::hash(path, QCryptographicHash::Sha256).toHex());
}
} // namespace

RunningInstance::RunningInstance(const QString& directory, QObject* parent)
    : QObject(parent)
    , m_name(pipeName(directory))
{
    // Other Windows users can't open the pipe.
    m_server.setSocketOptions(QLocalServer::UserAccessOption);
    connect(&m_server, &QLocalServer::newConnection, this, [this] {
        while (auto* socket = m_server.nextPendingConnection()) {
            connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
            // The byte comes once the other one has passed on its right to come to the front.
            const auto answer = [this, socket] {
                if (socket->bytesAvailable() > 0) {
                    socket->readAll();
                    emit showRequested();
                    socket->disconnectFromServer();
                }
            };
            connect(socket, &QLocalSocket::readyRead, this, answer);
            answer();
        }
    });
}

bool RunningInstance::listen()
{
    return m_server.listen(m_name);
}

bool RunningInstance::show(const QString& directory)
{
    QLocalSocket socket;
    socket.connectToServer(pipeName(directory));
    if (!socket.waitForConnected(AnswerMs)) {
        return false;
    }
    ULONG pid = 0;
    if (!GetNamedPipeServerProcessId(reinterpret_cast<HANDLE>(socket.socketDescriptor()), &pid)
        || programPath(pid).compare(programPath(GetCurrentProcessId()), Qt::CaseInsensitive) != 0) {
        return false;
    }
    // Windows lets a program come to the front only with the right of the one the user just started.
    AllowSetForegroundWindow(pid);
    socket.write("1");
    socket.flush();
    return socket.state() == QLocalSocket::UnconnectedState || socket.waitForDisconnected(AnswerMs);
}
} // namespace ProjectVault
