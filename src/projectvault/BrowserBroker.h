/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_BROWSERBROKER_H
#define PROJECTVAULT_BROWSERBROKER_H

#include "CatalogStore.h"

#include <QDeadlineTimer>
#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QObject>
#include <QSharedPointer>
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
// matters itself: which browser is paired, which logins belong to a site, which frames may have a card's number, and that
// the user approved. A password leaves it only in the reply to an approved `fill`, a card only in that to `fillCard`.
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
    // How long after a fill its 2FA code needs no approval of its own.
    int codeMs = 60 * 1000;
    int guessMs = 60 * 60 * 1000;

private:
    // An empty error means it was done.
    struct Outcome
    {
        QJsonObject fields;
        QString error;
    };
    // Stands for one login offered to one tab, or offered for an update when a password is saved.
    struct Handle
    {
        quint64 client = 0;
        // None for an update; such a handle does not fill, and the other kind does not save.
        std::optional<int> tab;
        QString origin;
        QUuid record;
        QDeadlineTimer until;
        // For the code of a login that was just filled; it does not fill the login again.
        bool codeOnly = false;
        // Until then the approval of that fill counts for the code too.
        QDeadlineTimer approved = {};
        // For a card: the origin of the frame its fields are in. Such a handle fills only that card, and one without it
        // never a card.
        QString payee = {};
    };
    // The logins a user name on a page can belong to.
    struct Known
    {
        QVector<CatalogRecord> records;
        // Of this very host; else they are of other hosts of the domain.
        bool sameHost = false;
        // The page gave no user name, so it can be any of them, or none.
        bool unnamed = false;
    };
    // The last filled password of an item with its own password, which a check can't read. It counts only for the value
    // it was read from.
    struct Filled
    {
        QByteArray salt;
        QByteArray hash;
        QUuid payloadId;
        QByteArray payloadDigest;
        // Of the browser that got it.
        QString token;
    };

    // What the vault knows of a card typed on a page.
    struct CardMatch
    {
        enum State
        {
            New,
            Changed,
            Same
        };
        State state = New;
        // The one to update, when it is Changed.
        std::optional<CatalogRecord> record;
        bool hasCode = false;
        // The generation of the shared vault this was read from.
        QUuid readFrom;
    };

    // How often a check was wrong about one item.
    struct Guesses
    {
        QList<QDeadlineTimer> wrong;
        bool stopped = false;
    };

    Outcome answer(quint64 client, const QString& type, const QJsonObject& request);
    Outcome status(const QJsonObject& request) const;
    Outcome unlock();
    Outcome pair(const QJsonObject& request);
    Outcome find(quint64 client, const QJsonObject& request);
    Outcome fill(quint64 client, const QJsonObject& request);
    Outcome code(quint64 client, const QJsonObject& request);
    // Any site can ask for the cards, so it tells no more than the user agreed to show before a PIN.
    Outcome findCards(quint64 client, const QJsonObject& request);
    Outcome fillCard(quint64 client, const QJsonObject& request);
    // What a tab was offered before is replaced by a new list.
    void forgetOffers(quint64 client, int tab);
    static Outcome generate(const QJsonObject& request);
    // The 2FA item of a login.
    std::optional<CatalogRecord> seedOf(const QUuid& login) const;
    // Reads the value of an item, and asks for its own password when it has one. An error comes without a value.
    QString readValue(const CatalogRecord& record, const ApprovalRequest& request, std::optional<QString>& value);
    Outcome check(quint64 client, const QJsonObject& request);
    Outcome save(quint64 client, const QJsonObject& request);
    Outcome saveNew(const QJsonObject& request);
    Outcome update(const CatalogRecord& known, const QJsonObject& request);
    Outcome never(const QJsonObject& request);
    bool isPaired(const QString& token) const;
    // Whether the browser of the running request was removed in Settings since it asked.
    bool activeRemoved() const;
    // Those of the same host, or else those of other hosts of the domain. Without a user name all of the same host.
    Known knownLogins(const QJsonObject& request) const;
    // Whether there is nothing to choose: one login of this very host with the user name of the page.
    static bool isOne(const Known& known);
    // Whether a new login can be saved beside the known ones: there is none with this user name for this host.
    static bool canAdd(const Known& known);
    // The password last filled for this item, null when none is known.
    const Filled* filledOf(const CatalogRecord& record) const;
    // Offers the known logins for an update, and a new login where that is possible.
    Outcome choose(quint64 client, const QJsonObject& request, const Known& known);
    QString newHandle(const Handle& handle);
    // Compares a typed card with the stored ones that have its last four digits. Returns the error to reply with.
    QString matchCard(const QJsonObject& request, CardMatch& match);
    Outcome checkCard(const QJsonObject& request);
    Outcome saveCard(const QJsonObject& request);
    // Both return the error to reply with.
    QString saveNewCard(const QJsonObject& request, const CardMatch& match);
    QString updateCard(const QJsonObject& request, const CardMatch& match);
    // Whether a check of these items must be refused. Asked before they are read.
    bool guessesUsedUp(const QVector<CatalogRecord>& records);
    void countWrongGuess(const QVector<CatalogRecord>& records);
    // Both store `value` in one step with the record, or change nothing. They return the error to reply with.
    // `amend` changes the record as it is at that moment, or refuses with false because the window changed it.
    // `readFrom` is the generation `value` was made from, when it was made from a stored one: with any other it is Busy.
    QString storeShared(const std::optional<QUuid>& known,
                        CatalogRecord record,
                        const QString& value,
                        const std::function<bool(CatalogRecord&)>& amend = {},
                        const std::optional<QUuid>& readFrom = {},
                        bool keepPrevious = true);
    QString storeOwn(const CatalogRecord& known, const ApprovalRequest& request, const QString& value);

    // These ask until the answer is right. They return the error to reply with; empty when approved.
    QString approveFill(const ApprovalRequest& request);
    QString approvePin(const ApprovalRequest& request);
    // `check` is given the key of the typed password, and can fail.
    QString approveOwn(const ApprovalRequest& request,
                       const std::function<bool(const QSharedPointer<const CompositeKey>&)>& check);
    // `check` is given the typed text, which is wiped after it.
    QString approveMaster(const QString& reason, const std::function<bool(QString&)>& check);
    bool isMasterPassword(const QString& typed) const;
    // Why the running request must end now, checked after every prompt and vault read.
    QString interrupted() const;

    VaultSession& m_session;
    HelloProvider& m_hello;
    BrowserPrompt& m_prompt;
    QHash<QString, Handle> m_handles;
    // By record: a check of several counts for each of them; forgotten at the next unlock.
    QHash<QUuid, Guesses> m_guesses;
    // By record. In memory only, and forgotten when everything locks.
    QHash<QUuid, Filled> m_filled;
    // The client whose request is being approved: one at a time.
    std::optional<quint64> m_active;
    // Empty for `pair`.
    QString m_activeToken;
    bool m_activeLeft = false;
    quint64 m_epoch = 0;
    // Towards the lock, which starts it again.
    int m_wrongPins = 0;
    // Since the last right one, to tell the user of tries that were not theirs.
    int m_wrongSinceRight = 0;
};
} // namespace ProjectVault

#endif
