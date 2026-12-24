/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "BridgeServer.h"

#include <QLocalSocket>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <utility>

namespace ProjectVault
{
BridgeServer::BridgeServer(std::function<bool(quint32)> trusted, QObject* parent)
    : QObject(parent)
    , m_trusted(std::move(trusted))
{
    // Other Windows users can't open the pipe.
    m_server.setSocketOptions(QLocalServer::UserAccessOption);
    connect(&m_server, &QLocalServer::newConnection, this, &BridgeServer::accept);
}

BridgeServer::~BridgeServer()
{
    blockSignals(true);
    close();
}

bool BridgeServer::listen(const QString& name)
{
    if (name.isEmpty() || m_nameTaken) {
        return false;
    }
    // Windows lets a second server listen on the same name and shares the clients out, so the name is claimed first.
    const auto claim = QStringLiteral("Global\\") + name;
    m_nameTaken = CreateMutexW(nullptr, FALSE, reinterpret_cast<const wchar_t*>(claim.utf16()));
    if (!m_nameTaken) {
        return false;
    }
    if (GetLastError() == ERROR_ALREADY_EXISTS || !m_server.listen(name)) {
        releaseName();
        return false;
    }
    return true;
}

void BridgeServer::releaseName()
{
    if (m_nameTaken) {
        CloseHandle(m_nameTaken);
        m_nameTaken = nullptr;
    }
}

void BridgeServer::close()
{
    m_server.close();
    releaseName();
    const auto ids = clients();
    for (const auto id : ids) {
        drop(id);
    }
}

void BridgeServer::accept()
{
    while (auto* socket = m_server.nextPendingConnection()) {
        ULONG pid = 0;
        if (!GetNamedPipeClientProcessId(reinterpret_cast<HANDLE>(socket->socketDescriptor()), &pid) || !m_trusted(pid)) {
            socket->abort();
            socket->deleteLater();
            continue;
        }
        const auto id = ++m_lastId;
        socket->setParent(this);
        m_clients[id].socket = socket;
        // Queued: a receiver can show a dialog, and the socket reports nothing new until this signal has returned.
        connect(socket, &QLocalSocket::readyRead, this, [this, id] { read(id); }, Qt::QueuedConnection);
        connect(socket, &QLocalSocket::disconnected, this, [this, id] { drop(id); });
        // What arrived before the signals were connected; later, so that a receiver never runs inside accept().
        QMetaObject::invokeMethod(this, [this, id] { read(id); }, Qt::QueuedConnection);
    }
}

void BridgeServer::read(quint64 id)
{
    const auto found = m_clients.find(id);
    if (found == m_clients.end()) {
        return;
    }
    auto& [socket, reader] = found->second;
    auto bytes = socket->readAll();
    reader.feed(bytes);
    bytes.fill(0);
    const auto message = reader.next();
    if (message) {
        // One at a time, the next one from the event loop: the receiver can show a dialog, and what came in the same
        // write must not wait until that closes. A client that left meanwhile is not found any more.
        QMetaObject::invokeMethod(this, [this, id] { read(id); }, Qt::QueuedConnection);
        emit received(id, *message);
        wipeSecrets(*message);
    } else if (reader.failed()) {
        drop(id);
    }
}

void BridgeServer::drop(quint64 id)
{
    const auto found = m_clients.find(id);
    if (found == m_clients.end()) {
        return;
    }
    auto* socket = found->second.socket;
    m_clients.erase(found);
    socket->disconnect(this);
    socket->abort();
    socket->deleteLater();
    emit left(id);
}

void BridgeServer::reply(quint64 client, const QJsonObject& message)
{
    const auto found = m_clients.find(client);
    if (found == m_clients.end()) {
        return;
    }
    auto* socket = found->second.socket;
    auto bytes = frame(message);
    if (bytes.isEmpty()) {
        // Too long to send: the browser still gets an answer.
        bytes = frame(errorReply(message, QStringLiteral("failed")));
    }
    socket->write(bytes);
    socket->flush();
    // It can hold a password.
    bytes.fill(0);
}

void BridgeServer::broadcast(const QJsonObject& message)
{
    const auto ids = clients();
    for (const auto id : ids) {
        reply(id, message);
    }
}

QList<quint64> BridgeServer::clients() const
{
    QList<quint64> ids;
    for (const auto& [id, client] : m_clients) {
        ids.append(id);
    }
    return ids;
}
} // namespace ProjectVault
