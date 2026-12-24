/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_BROWSERLINK_H
#define PROJECTVAULT_BROWSERLINK_H

#include "BridgeServer.h"

#include <QObject>
#include <QString>

#include <functional>

namespace ProjectVault
{
class BrowserBroker;
class VaultSession;

// Lets the browser helpers reach the broker. The pipe is there only while a browser is registered for this Windows user,
// so from the moment the browser connection is turned on until it is turned off. Until the vault is unlocked the broker
// tells no more than "locked", and shows the unlock page: that is how a browser starts and unlocks Vaultwerk.
class BrowserLink final : public QObject
{
    Q_OBJECT

public:
    // `trusted` decides by process whether a helper may stay, `registered` whether there is a registered browser.
    BrowserLink(VaultSession& session,
                BrowserBroker& broker,
                std::function<bool(quint32 pid)> trusted,
                const QString& pipe,
                std::function<bool()> registered,
                QObject* parent = nullptr);

    // Opens or closes the pipe. It runs by itself when the vault is unlocked, locked, or the connection turned on or off.
    void refresh();

signals:
    // Whether another Vaultwerk has the pipe, so that this one can't be reached.
    void takenChanged(bool taken);

private:
    // Closes the pipe with everything on it.
    void dropAll();

    BridgeServer m_server;
    QString m_pipe;
    std::function<bool()> m_registered;
    bool m_listening = false;
    bool m_taken = false;
};
} // namespace ProjectVault

#endif
