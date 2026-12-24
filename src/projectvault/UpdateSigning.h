/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_UPDATESIGNING_H
#define PROJECTVAULT_UPDATESIGNING_H

#include <QByteArray>
#include <QString>

#include <optional>

// Used by the release tool and the tests only. The application never links this.
namespace ProjectVault::Update
{
constexpr qsizetype MinPassphraseChars = 12;

struct SigningKey
{
    QByteArray encryptedPem; // PKCS #8, encrypted with the passphrase
    QByteArray publicKey;    // 32 raw bytes
};

std::optional<SigningKey> generateSigningKey(const QByteArray& passphrase, QString& error);
struct Signature
{
    QByteArray signature;
    QByteArray publicKey;
};
// Fails on a wrong passphrase, or a file that is not an encrypted Ed25519 key.
std::optional<Signature> signWithKey(const QByteArray& encryptedPem,
                                     const QByteArray& passphrase,
                                     const QByteArray& data,
                                     QString& error);
// The whole of UpdatePublicKey.h for a key.
QByteArray publicKeyHeader(const QByteArray& publicKey);
} // namespace ProjectVault::Update

#endif
