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
    return !name.isEmpty() && m_server.listen(name);
}

void BridgeServer::close()
{
    m_server.close();
    const auto ids = m_clients.keys();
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
        m_clients.insert(id, {socket, {}});
        connect(socket, &QLocalSocket::readyRead, this, [this, id] { read(id); });
        connect(socket, &QLocalSocket::disconnected, this, [this, id] { drop(id); });
        // What arrived before the signals were connected; later, so that a receiver never runs inside accept().
        QMetaObject::invokeMethod(this, [this, id] { read(id); }, Qt::QueuedConnection);
    }
}

void BridgeServer::read(quint64 id)
{
    auto client = m_clients.find(id);
    if (client == m_clients.end()) {
        return;
    }
    client->reader.feed(client->socket->readAll());
    while (const auto message = client->reader.next()) {
        emit received(id, *message);
        // The receiver may have closed the server, or shown a dialog during which the client left.
        client = m_clients.find(id);
        if (client == m_clients.end()) {
            return;
        }
    }
    if (client->reader.failed()) {
        drop(id);
    }
}

void BridgeServer::drop(quint64 id)
{
    auto* socket = m_clients.take(id).socket;
    if (!socket) {
        return;
    }
    socket->disconnect(this);
    socket->abort();
    socket->deleteLater();
    emit left(id);
}

void BridgeServer::reply(quint64 client, const QJsonObject& message)
{
    auto* socket = m_clients.value(client).socket;
    if (!socket) {
        return;
    }
    auto bytes = frame(message);
    if (bytes.isEmpty()) {
        // Too long to send: the browser still gets an answer.
        bytes = frame(errorReply(message, QStringLiteral("failed")));
    }
    socket->write(bytes);
    socket->flush();
}

void BridgeServer::broadcast(const QJsonObject& message)
{
    const auto ids = m_clients.keys();
    for (const auto id : ids) {
        reply(id, message);
    }
}
} // namespace ProjectVault
