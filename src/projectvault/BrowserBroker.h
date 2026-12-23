/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_BROWSERBROKER_H
#define PROJECTVAULT_BROWSERBROKER_H

#include "CatalogStore.h"

#include <QDeadlineTimer>
#include <QHash>
#include <QJsonObject>
#include <QObject>
#include <QString>
#include <QUuid>

#include <functional>
#include <optional>

namespace ProjectVault
{
class BrowserPrompt;
class HelloProvider;
class VaultSession;
struct ApprovalRequest;

// Answers what the browser extension asks (docs/project-vault-browser-design.md, "Messages"). It decides everything that
// matters itself: which browser is paired, which logins belong to a site, and that the user approved. A password leaves
// it only in the reply to an approved `fill`.
class BrowserBroker final : public QObject
{
    Q_OBJECT

public:
    BrowserBroker(VaultSession& session, HelloProvider& hello, BrowserPrompt& prompt, QObject* parent = nullptr);

    // Calls `reply` exactly once, before it returns. Prompts and vault reads run nested event loops, in which further
    // requests can come in here.
    void handle(quint64 client, const QJsonObject& request, std::function<void(QJsonObject)> reply);
    // The browser is gone: its prompt closes and its handles are forgotten.
    void clientLeft(quint64 client);

    // Brings the Vaultwerk window forward.
    std::function<void()> showWindow;
    // Tests shorten it.
    int handleMs = 2 * 60 * 1000;

private:
    // An empty error means it was done.
    struct Outcome
    {
        QJsonObject fields;
        QString error;
    };
    // Stands for one login offered to one tab.
    struct Handle
    {
        quint64 client = 0;
        int tab = 0;
        QString origin;
        QUuid record;
        QDeadlineTimer until;
    };

    Outcome answer(quint64 client, const QString& type, const QJsonObject& request);
    Outcome status(const QJsonObject& request) const;
    Outcome unlock();
    Outcome pair(const QJsonObject& request);
    Outcome find(quint64 client, const QJsonObject& request);
    Outcome fill(quint64 client, const QJsonObject& request);
    bool isPaired(const QJsonObject& request) const;

    // These ask until the answer is right. They return the error to reply with; empty when approved.
    QString approveFill(const ApprovalRequest& request);
    QString approvePin(const ApprovalRequest& request);
    // `check` is given the typed text, which is wiped after it.
    QString approveMaster(const QString& reason, const std::function<bool(QString&)>& check);
    bool isMasterPassword(const QString& typed) const;
    // Why the running request must end now, checked after every prompt and vault read.
    QString interrupted() const;

    VaultSession& m_session;
    HelloProvider& m_hello;
    BrowserPrompt& m_prompt;
    QHash<QString, Handle> m_handles;
    // The client whose request is being approved: one at a time.
    std::optional<quint64> m_active;
    bool m_activeLeft = false;
    quint64 m_epoch = 0;
    int m_wrongPins = 0;
};
} // namespace ProjectVault

#endif
