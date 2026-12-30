/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_BROWSERPROMPT_H
#define PROJECTVAULT_BROWSERPROMPT_H

#include <QPointer>
#include <QString>
#include <QStringList>

#include <optional>

class QDialog;

namespace ProjectVault
{
// What an approval is for: filling a login or its 2FA code, or updating its password. The sites are hosts in their ASCII form, so a
// look-alike name is recognised as one.
struct ApprovalRequest
{
    QString site;
    // Where the login was saved for; another host of the same domain when it differs from `site`.
    QString storedSite;
    // The item's name in Vaultwerk: several can have the same user name.
    QString name;
    // The user name; can be empty.
    QString account;
    // The linked 2FA item when it is for its code; else empty.
    QString seed;
    // Of the item that is read: the login, or the 2FA item.
    bool needsOwnPassword = false;
    bool update = false;
    // Whether an update replaces a saved password, or gives the item its first one.
    bool replaces = true;
    // For a payment card; else empty and unused. `site` is then the shop.
    bool card = false;
    QString lastFour;
    // The host the card fields come from when that is not the shop.
    QString payee;
    bool knownPayee = false;
    // What each can get of the card at most, for a fill: "number", "cvv", "cardholder" and "expires". A page can ask
    // for more than the user sees fields for.
    QStringList shopParts;
    QStringList payeeParts;
    // For an update of a card: the month to store, "yyyy-MM" or empty, and whether the stored security code goes.
    QString expires;
    bool dropsCode = false;
};

// The card's name with its last four digits.
QString cardText(const ApprovalRequest& request);
// The registered domain of `site`, which can be hard to find in a long address. Empty when that is all there is to it.
QStringList domainLines(const QString& site);
// What the shop can get of a card. Empty for nothing.
QStringList shopLines(const ApprovalRequest& request);
// Whose fields the card goes into, with a warning for a company that is not known, and what it can get. Empty when they
// are the shop's.
QStringList payeeLines(const ApprovalRequest& request);

// "Saved for %1, this page is %2.", or empty when the two are the same.
QString otherSiteText(const ApprovalRequest& request);

// The questions the browser connection asks. Each returns nothing when it was cancelled or dismissed, and what it
// returns is for the caller to wipe. `problem` says why it asks again. Every call runs a nested event loop.
class BrowserPrompt
{
public:
    virtual ~BrowserPrompt() = default;
    virtual std::optional<QString> pin(const ApprovalRequest& request, const QString& problem) = 0;
    virtual std::optional<QString> masterPassword(const QString& reason, const QString& problem) = 0;
    virtual std::optional<QString> ownPassword(const ApprovalRequest& request, const QString& problem) = 0;
    // Closes the open question, if any.
    virtual void dismiss() = 0;
};

// The real ones: a window that stays on top of the browser.
class BrowserPromptWindow final : public BrowserPrompt
{
public:
    std::optional<QString> pin(const ApprovalRequest& request, const QString& problem) override;
    std::optional<QString> masterPassword(const QString& reason, const QString& problem) override;
    std::optional<QString> ownPassword(const ApprovalRequest& request, const QString& problem) override;
    void dismiss() override;

private:
    std::optional<QString> ask(const QString& title, const QStringList& lines, const QString& field, const QString& problem);

    QPointer<QDialog> m_dialog;
};
} // namespace ProjectVault

#endif
