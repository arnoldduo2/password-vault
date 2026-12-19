/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "HelloProtection.h"

#include "crypto/Random.h"
#include "crypto/SymmetricCipher.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QRegularExpression>

namespace ProjectVault
{
namespace
{
constexpr char Version = 1;
constexpr int ChallengeSize = 32;
constexpr int SecretSize = 32;
constexpr int TagSize = 16;

QString message(const char* text)
{
    return QCoreApplication::translate("HelloProtection", text);
}

// Encrypts or decrypts `data` in place with a key derived from the Hello signature of the challenge.
bool crypt(HelloProvider& provider,
           bool encrypt,
           const QByteArray& challenge,
           const QByteArray& iv,
           QByteArray& data,
           QString& error)
{
    auto signature = provider.sign(challenge, encrypt, error);
    if (signature.isEmpty()) {
        return false;
    }
    QCryptographicHash hash(QCryptographicHash::Sha256);
    hash.addData(QByteArrayLiteral("Vaultwerk Hello wrap v1"));
    hash.addData(signature);
    signature.fill(0);
    auto key = hash.result();
    SymmetricCipher cipher;
    const bool done = cipher.init(SymmetricCipher::Aes256_GCM,
                                  encrypt ? SymmetricCipher::Encrypt : SymmetricCipher::Decrypt, key, iv)
                      && cipher.finish(data);
    key.fill(0);
    if (!done) {
        data.fill(0);
        data.clear();
        error = message("Windows Hello did not open this vault's key. Use the recovery key.");
    }
    return done;
}
} // namespace

QByteArray newVaultSecret()
{
    return randomGen()->randomArray(SecretSize);
}

QByteArray wrapSecret(HelloProvider& provider, const QByteArray& secret, QString& error)
{
    if (secret.size() != SecretSize) {
        return {};
    }
    const auto challenge = randomGen()->randomArray(ChallengeSize);
    const auto iv = randomGen()->randomArray(SymmetricCipher::defaultIvSize(SymmetricCipher::Aes256_GCM));
    QByteArray data(secret.constData(), secret.size());
    if (!crypt(provider, true, challenge, iv, data, error)) {
        data.fill(0);
        return {};
    }
    return QByteArray(1, Version) + challenge + iv + data;
}

QByteArray unwrapSecret(HelloProvider& provider, const QByteArray& blob, QString& error)
{
    const int ivSize = SymmetricCipher::defaultIvSize(SymmetricCipher::Aes256_GCM);
    if (blob.size() != 1 + ChallengeSize + ivSize + SecretSize + TagSize || blob.at(0) != Version) {
        error = message("The stored Windows Hello key is damaged. Use the recovery key.");
        return {};
    }
    auto data = blob.mid(1 + ChallengeSize + ivSize);
    if (!crypt(provider, false, blob.mid(1, ChallengeSize), blob.mid(1 + ChallengeSize, ivSize), data, error)) {
        return {};
    }
    return data;
}

QString formatRecoveryKey(const QByteArray& secret)
{
    const auto hex = QString::fromLatin1(secret.toHex().toUpper());
    QString text;
    for (qsizetype i = 0; i < hex.size(); ++i) {
        if (i && i % 8 == 0) {
            text += QLatin1Char(' ');
        }
        text += hex.at(i);
    }
    return text;
}

QByteArray parseRecoveryKey(const QString& text)
{
    static const QRegularExpression separators(QStringLiteral("[\\s-]+"));
    static const QRegularExpression hex(QStringLiteral("^[0-9a-fA-F]{64}$"));
    auto compact = text;
    compact.remove(separators);
    return hex.match(compact).hasMatch() ? QByteArray::fromHex(compact.toLatin1()) : QByteArray();
}
} // namespace ProjectVault
