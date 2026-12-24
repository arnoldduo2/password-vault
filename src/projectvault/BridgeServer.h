/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_BRIDGESERVER_H
#define PROJECTVAULT_BRIDGESERVER_H

#include "BridgeProtocol.h"

#include <QList>
#include <QLocalServer>
#include <QObject>

#include <functional>
#include <map>

class QLocalSocket;

namespace ProjectVault
{
// The named pipe the browser helpers connect to. It passes messages on and knows nothing about the vault.
class BridgeServer final : public QObject
{
    Q_OBJECT

public:
    // `trusted` decides by process whether a client may stay; one that may not is disconnected unread.
    explicit BridgeServer(std::function<bool(quint32 pid)> trusted, QObject* parent = nullptr);
    ~BridgeServer() override;

    // False also when another server has the name, which keeps it.
    bool listen(const QString& name);
    void close();
    // Does nothing when the client is gone.
    void reply(quint64 client, const QJsonObject& message);
    void broadcast(const QJsonObject& message);

signals:
    void received(quint64 client, QJsonObject message);
    void left(quint64 client);

private:
    struct Client
    {
        QLocalSocket* socket = nullptr;
        FrameReader reader;
    };
    void accept();
    void read(quint64 id);
    void drop(quint64 id);
    QList<quint64> clients() const;
    void releaseName();

    std::function<bool(quint32)> m_trusted;
    QLocalServer m_server;
    // A Windows handle, held while the name is this server's.
    void* m_nameTaken = nullptr;
    std::map<quint64, Client> m_clients;
    quint64 m_lastId = 0;
};
} // namespace ProjectVault

#endif
