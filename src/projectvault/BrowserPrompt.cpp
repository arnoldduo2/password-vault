/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "BrowserPrompt.h"
#include "PaymentData.h"
#include "SiteMatch.h"

#include <QCoreApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTextBoundaryFinder>
#include <QTimer>
#include <QVBoxLayout>

namespace ProjectVault
{
namespace
{
constexpr int MaxTyped = 4096;

QString message(const char* text)
{
    return QCoreApplication::translate("BrowserPrompt", text);
}

QString titleFor(const ApprovalRequest& request)
{
    return request.card               ? request.update ? message("Update this card?") : message("Fill this card?")
           : request.update           ? message("Update a password")
           : request.seed.isEmpty() ? message("Fill a login")
                                    : message("Fill a 2FA code");
}

// A long address has nowhere to break, and its end, which says whose it is, would be cut off. So a line can break
// anywhere in a long word. Only for a label: the text is no longer the address itself.
QString breakable(const QString& text)
{
    // Shorter ones always fit.
    constexpr qsizetype LongWord = 24;
    constexpr QChar ZeroWidthSpace(0x200B);
    QString result;
    QString word;
    const auto endWord = [&result, &word] {
        if (word.size() > LongWord) {
            QTextBoundaryFinder finder(QTextBoundaryFinder::Grapheme, word);
            for (qsizetype from = 0, to = finder.toNextBoundary(); to > 0; from = to, to = finder.toNextBoundary()) {
                result += QStringView(word).sliced(from, to - from);
                result += ZeroWidthSpace;
            }
        } else {
            result += word;
        }
        word.clear();
    };
    for (const auto character : text) {
        if (character.isSpace()) {
            endWord();
            result += character;
        } else {
            word += character;
        }
    }
    endWord();
    return result;
}

// The parts of a card in plain words.
QString partsText(const QStringList& parts)
{
    QStringList words;
    for (const auto& part : parts) {
        words.append(part == QStringLiteral("number")       ? message("card number")
                     : part == QStringLiteral("cvv")        ? message("security code")
                     : part == QStringLiteral("cardholder") ? message("name")
                                                            : message("expiry"));
    }
    return words.join(QStringLiteral(", "));
}

QStringList requestLines(const ApprovalRequest& request)
{
    if (request.card) {
        return QStringList{cardText(request), message("Shop: %1").arg(request.site)} + domainLines(request.site)
               + shopLines(request) + payeeLines(request);
    }
    QStringList lines{message("Site: %1").arg(request.site)};
    lines.append(domainLines(request.site));
    lines.append(message("Login: %1").arg(request.name));
    if (!request.account.isEmpty()) {
        lines.append(message("Account: %1").arg(request.account));
    }
    if (!request.seed.isEmpty()) {
        lines.append(message("2FA item: %1").arg(request.seed));
    }
    const auto other = otherSiteText(request);
    if (!other.isEmpty()) {
        lines.append(other);
    }
    return lines;
}
} // namespace

QString cardText(const ApprovalRequest& request)
{
    return request.lastFour.isEmpty() ? request.name : QStringLiteral("%1, ... %2").arg(request.name, request.lastFour);
}

QStringList domainLines(const QString& site)
{
    const auto parsed = parseSite(QStringLiteral("https://") + site);
    return !parsed || parsed->domain.isEmpty() || parsed->domain == parsed->host
               ? QStringList()
               : QStringList{message("Belongs to: %1").arg(parsed->domain)};
}

QStringList payeeLines(const ApprovalRequest& request)
{
    if (request.payee.isEmpty()) {
        return {};
    }
    QStringList lines{message("Card fields from: %1").arg(request.payee)};
    lines.append(domainLines(request.payee));
    if (!request.knownPayee) {
        lines.append(message("Vaultwerk doesn't know this payment company. Go on only if you trust it."));
    }
    if (!request.payeeParts.isEmpty()) {
        lines.append(message("These card fields can get: %1.").arg(partsText(request.payeeParts)));
    }
    return lines;
}

QStringList shopLines(const ApprovalRequest& request)
{
    return request.shopParts.isEmpty() ? QStringList()
                                       : QStringList{message("The shop can get: %1.").arg(partsText(request.shopParts))};
}

QString otherSiteText(const ApprovalRequest& request)
{
    return request.storedSite == request.site
               ? QString()
               : message("Saved for %1, this page is %2.").arg(request.storedSite, request.site);
}

std::optional<QString> BrowserPromptWindow::pin(const ApprovalRequest& request, const QString& problem)
{
    auto lines = requestLines(request);
    if (request.card && request.update) {
        if (!request.expires.isEmpty()) {
            lines.append(message("Expires: %1").arg(displayExpiry(request.expires)));
        }
        lines.append(request.dropsCode ? message("What you typed replaces the stored details. The stored security code is "
                                                 "removed, as a renewed card has a new one.")
                                       : message("What you typed replaces the stored details."));
    } else if (request.update) {
        lines.append(!request.replaces
                         ? message("This login has no password yet. The new one is saved in it.")
                     : request.needsOwnPassword
                         ? message("The new password replaces the saved one, which is kept as a previous password. "
                                   "The password of this item comes next.")
                         : message("The new password replaces the saved one, which is kept as a previous password."));
    } else {
        lines.append(request.needsOwnPassword
                         ? request.seed.isEmpty() ? message("Windows Hello comes next, then the password of this item.")
                                                  : message("Windows Hello comes next, then the password of the 2FA item.")
                         : message("Windows Hello comes next."));
    }
    return ask(titleFor(request), lines, message("Vaultwerk PIN"), problem);
}

std::optional<QString> BrowserPromptWindow::masterPassword(const QString& reason, const QString& problem)
{
    return ask(message("Vaultwerk"), {reason}, message("Master password"), problem);
}

std::optional<QString> BrowserPromptWindow::ownPassword(const ApprovalRequest& request, const QString& problem)
{
    return ask(titleFor(request), requestLines(request),
               request.seed.isEmpty() ? message("Password of this item") : message("Password of the 2FA item"), problem);
}

void BrowserPromptWindow::dismiss()
{
    if (m_dialog) {
        m_dialog->reject();
    }
}

std::optional<QString> BrowserPromptWindow::ask(const QString& title,
                                                const QStringList& lines,
                                                const QString& field,
                                                const QString& problem)
{
    // No parent: the Vaultwerk window can be hidden, and must not come forward with it.
    QDialog dialog(nullptr, Qt::WindowTitleHint | Qt::WindowSystemMenuHint | Qt::WindowCloseButtonHint
                                | Qt::WindowStaysOnTopHint);
    m_dialog = &dialog;
    dialog.setWindowTitle(title);
    auto* layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(22, 20, 22, 20);
    layout->setSpacing(12);
    const auto addLine = [layout](const QString& text) {
        auto* line = new QLabel(breakable(text));
        line->setAccessibleName(text);
        // Site and account names come from outside.
        line->setTextFormat(Qt::PlainText);
        line->setWordWrap(true);
        layout->addWidget(line);
        return line;
    };
    for (const auto& line : lines) {
        addLine(line);
    }
    auto* name = addLine(field);
    auto* input = new QLineEdit();
    input->setEchoMode(QLineEdit::Password);
    input->setInputMethodHints(Qt::ImhHiddenText | Qt::ImhNoPredictiveText);
    input->setMaxLength(MaxTyped);
    input->setAccessibleName(field);
    name->setBuddy(input);
    layout->addWidget(input);
    if (!problem.isEmpty()) {
        addLine(problem)->setObjectName(QStringLiteral("promptProblem"));
    }
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto* accept = buttons->button(QDialogButtonBox::Ok);
    accept->setText(message("Continue"));
    accept->setEnabled(false);
    QObject::connect(input, &QLineEdit::textChanged, accept,
                     [accept](const QString& text) { accept->setEnabled(!text.isEmpty()); });
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    dialog.setMinimumWidth(420);
    // The size it would take by itself cuts off a long text.
    dialog.adjustSize();
    dialog.setMinimumHeight(layout->totalHeightForWidth(dialog.width()));
    input->setFocus();
    // Once it is shown: the browser is in front.
    QTimer::singleShot(0, &dialog, [&dialog] {
        dialog.raise();
        dialog.activateWindow();
    });
    const bool accepted = dialog.exec() == QDialog::Accepted;
    m_dialog.clear();
    std::optional<QString> typed;
    if (accepted) {
        typed = input->text();
    }
    input->clear();
    return typed;
}
} // namespace ProjectVault
