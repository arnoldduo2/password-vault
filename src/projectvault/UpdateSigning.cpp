/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "UpdateSigning.h"

#include "UpdateCore.h"

#include <botan/auto_rng.h>
#include <botan/data_src.h>
#include <botan/ed25519.h>
#include <botan/pkcs8.h>
#include <botan/pubkey.h>

#include <chrono>

namespace ProjectVault::Update
{
namespace
{
std::string_view view(const QByteArray& value)
{
    return {value.constData(), static_cast<size_t>(value.size())};
}

QByteArray bytes(const std::vector<uint8_t>& value)
{
    return {reinterpret_cast<const char*>(value.data()), static_cast<qsizetype>(value.size())};
}
} // namespace

std::optional<SigningKey> generateSigningKey(const QByteArray& passphrase, QString& error)
{
    if (QString::fromUtf8(passphrase).size() < MinPassphraseChars) {
        error = QStringLiteral("Use a passphrase of at least %1 characters.").arg(MinPassphraseChars);
        return std::nullopt;
    }
    try {
        Botan::AutoSeeded_RNG rng;
        const Botan::Ed25519_PrivateKey key(rng);
        // Scrypt makes guessing the passphrase of a stolen key file costly in memory too; GCM detects tampering.
        const auto pem = Botan::PKCS8::PEM_encode(
            key, rng, view(passphrase), std::chrono::milliseconds(1000), "PBE-PKCS5v20(AES-256/GCM,Scrypt)");
        return SigningKey{QByteArray::fromStdString(pem), bytes(key.raw_public_key_bits())};
    } catch (const std::exception& failure) {
        error = QString::fromUtf8(failure.what());
        return std::nullopt;
    }
}

std::optional<Signature> signWithKey(const QByteArray& encryptedPem,
                                     const QByteArray& passphrase,
                                     const QByteArray& data,
                                     QString& error)
{
    if (!encryptedPem.contains("ENCRYPTED PRIVATE KEY")) {
        error = QStringLiteral("That is not a password-protected signing key.");
        return std::nullopt;
    }
    try {
        Botan::DataSource_Memory source(view(encryptedPem));
        const auto key = Botan::PKCS8::load_key(source, view(passphrase));
        if (!key || key->algo_name() != "Ed25519") {
            error = QStringLiteral("That is not an Ed25519 signing key.");
            return std::nullopt;
        }
        Botan::AutoSeeded_RNG rng;
        Botan::PK_Signer signer(*key, rng, "Pure");
        const auto signature = signer.sign_message(
            reinterpret_cast<const uint8_t*>(data.constData()), static_cast<size_t>(data.size()), rng);
        return Signature{bytes(signature), bytes(key->raw_public_key_bits())};
    } catch (const std::exception&) {
        error = QStringLiteral("Could not open the signing key. Check the passphrase.");
        return std::nullopt;
    }
}

QByteArray publicKeyHeader(const QByteArray& publicKey)
{
    return "/*\n"
           " * SPDX-License-Identifier: GPL-3.0-only\n"
           " */\n\n"
           "#ifndef PROJECTVAULT_UPDATEPUBLICKEY_H\n"
           "#define PROJECTVAULT_UPDATEPUBLICKEY_H\n\n"
           "// The Ed25519 public key that every update must be signed with (64 hex digits). This is the only place it\n"
           "// lives. Empty turns updates off. New-VaultwerkUpdateKey.ps1 writes this file. Changing the key strands every\n"
           "// installed copy: they only accept updates signed by the key they were built with.\n"
           "namespace ProjectVault\n"
           "{\n"
           "inline constexpr char UpdatePublicKeyHex[] = \""
           + publicKey.toHex()
           + "\";\n"
             "} // namespace ProjectVault\n\n"
             "#endif\n";
}
} // namespace ProjectVault::Update
