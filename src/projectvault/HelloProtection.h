/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_HELLOPROTECTION_H
#define PROJECTVAULT_HELLOPROTECTION_H

#include <QByteArray>
#include <QString>

#include <memory>

namespace ProjectVault
{
// The Windows Hello second factor. A random secret is part of the vault's encryption key, next to the master
// password. It is stored only encrypted under a key derived from a Windows Hello signature, and shown once to the
// user as the recovery key.
class HelloProvider
{
public:
    virtual ~HelloProvider() = default;
    // Why Windows Hello cannot be used here; empty when it can. Never shows a prompt.
    virtual QString unavailableReason() = 0;
    // Asks the user to verify and signs the challenge with this app's Hello key. The same challenge always gives
    // the same signature. A key is made only when `create` is set and there is none; an existing one is never replaced.
    // Returns empty and sets `error` otherwise, and `cancelled` to whether the user cancelled.
    virtual QByteArray sign(const QByteArray& challenge, bool create, QString& error, bool* cancelled = nullptr) = 0;
};

std::unique_ptr<HelloProvider> createWindowsHelloProvider();

QByteArray newVaultSecret();
// The blob the catalog keeps: version, challenge, IV and the secret encrypted with AES-256-GCM.
QByteArray wrapSecret(HelloProvider& provider, const QByteArray& secret, QString& error);
QByteArray unwrapSecret(HelloProvider& provider, const QByteArray& blob, QString& error);
// The secret as eight groups of eight hex characters.
QString formatRecoveryKey(const QByteArray& secret);
// Ignores spaces, dashes and case. Empty when the text is not a recovery key.
QByteArray parseRecoveryKey(const QString& text);
} // namespace ProjectVault

#endif
