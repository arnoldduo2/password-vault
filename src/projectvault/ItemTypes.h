/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_ITEMTYPES_H
#define PROJECTVAULT_ITEMTYPES_H

#include "CatalogStore.h"
#include "NavIcon.h"
#include "Navigation.h"

#include <QString>
#include <QVector>

#include <optional>

namespace ProjectVault
{
// The stored type names. They are written to the catalog, so they are never translated or renamed.
namespace TypeName
{
inline const QString ApiKey = QStringLiteral("API key");
inline const QString OAuthToken = QStringLiteral("OAuth token");
inline const QString Password = QStringLiteral("Password");
inline const QString SshKey = QStringLiteral("SSH private key");
inline const QString Certificate = QStringLiteral("Certificate");
inline const QString EncryptionKey = QStringLiteral("Encryption key");
inline const QString ConfigJson = QStringLiteral("Config (JSON)");
inline const QString EnvFile = QStringLiteral("Env file");
inline const QString OtpSeed = QStringLiteral("OTP seed");
inline const QString RecoveryCodes = QStringLiteral("Recovery codes");
inline const QString SecureNote = QStringLiteral("Secure note");
inline const QString PaymentCard = QStringLiteral("Payment card");
inline const QString BankAccount = QStringLiteral("Bank account");
inline const QString OnlineWallet = QStringLiteral("Mobile or online wallet");
inline const QString CryptoWallet = QStringLiteral("Crypto wallet");
} // namespace TypeName

// Everything that depends only on a record's type. A type this build does not know gets the defaults below.
struct ItemType
{
    QString name;
    // The sidebar category that lists it, or All when it has none of its own.
    Category category = Category::All;
    NavIcon icon = NavIcon::Vault;
    // Added to the record name when a value without a file name of its own is exported.
    QString extension = QStringLiteral(".bin");
    // A developer secret needs a project or app tag, except for these.
    bool needsTag = true;
    // Whether one value makes a `NAME=value` line.
    bool copyAsEnv = true;
    // Shown with the Algorithm / Protection / File name cards.
    bool specCards = false;
    // A new production item of this type starts in an independent vault.
    bool highImpact = false;
    // The caption over a multi-line value (JSON, env file, key or certificate text), in the QObject translation
    // context; null for a value of one line.
    const char* blockCaption = nullptr;
    // How it can belong to a login.
    std::optional<LinkKind> link;
    // Holds the fields of PaymentData.h instead of one value. It is never exported, imported from a file,
    // generated or copied as .env, and its type can't be changed.
    bool payment = false;
};

// Every known type, in the order the form offers them.
const QVector<ItemType>& itemTypes();
// Looks the name up without regard to case.
const ItemType& itemType(const QString& name);
bool isPayment(const CatalogRecord& record);
} // namespace ProjectVault

#endif
