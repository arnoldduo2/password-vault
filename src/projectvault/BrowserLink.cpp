/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "BrowserLink.h"
#include "BrowserBroker.h"
#include "VaultSession.h"

#include <utility>

namespace ProjectVault
{
namespace
{
QJsonObject stateEvent(bool unlocked)
{
    return {{QStringLiteral("v"), BridgeVersion},
            {QStringLiteral("event"), QStringLiteral("state")},
            {QStringLiteral("state"), unlocked ? QStringLiteral("unlocked") : QStringLiteral("locked")}};
}
} // namespace

BrowserLink::BrowserLink(VaultSession& session,
                         BrowserBroker& broker,
                         std::function<bool(quint32)> trusted,
                         const QString& pipe,
                         std::function<bool()> registered,
                         QObject* parent)
    : QObject(parent)
    , m_server(std::move(trusted))
    , m_pipe(pipe)
    , m_registered(std::move(registered))
{
    connect(&m_server, &BridgeServer::received, &broker, [this, &broker](quint64 client, const QJsonObject& request) {
        broker.handle(client, request, [this, client](const QJsonObject& reply) { m_server.reply(client, reply); });
    });
    connect(&m_server, &BridgeServer::left, &broker, &BrowserBroker::clientLeft);
    connect(&session, &VaultSession::stateChanged, this,
            [this](bool unlocked) { m_server.broadcast(stateEvent(unlocked)); });
    connect(&session, &VaultSession::unlocked, this, [this, &session] {
        if (!session.isEnabled()) {
            // This vault has no browser connection. A browser that waits for the unlock asks for the status now.
            m_server.broadcast(stateEvent(false));
        }
    });
    connect(&session, &VaultSession::enabledChanged, this, [this](bool on) {
        if (!on) {
            // Also when it opens again at once: whatever a browser waits for does not come.
            dropAll();
        }
        refresh();
    });
    // The browsers that are still registered come back by themselves, and the others can't.
    connect(&session, &VaultSession::browsersChanged, this, [this] {
        dropAll();
        refresh();
    });
    connect(&session, &VaultSession::epochChanged, this, &BrowserLink::refresh);
}

void BrowserLink::dropAll()
{
    m_server.close();
    m_listening = false;
}

void BrowserLink::refresh()
{
    const bool wanted = m_registered();
    if (wanted && !m_listening) {
        m_listening = m_server.listen(m_pipe);
    } else if (!wanted && m_listening) {
        dropAll();
    }
    const bool taken = wanted && !m_listening;
    if (taken != m_taken) {
        m_taken = taken;
        emit takenChanged(taken);
    }
}
} // namespace ProjectVault
