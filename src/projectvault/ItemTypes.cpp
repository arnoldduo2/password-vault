/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ItemTypes.h"

#include <QtGlobal>

#include <algorithm>

namespace ProjectVault
{
const QVector<ItemType>& itemTypes()
{
    static const QVector<ItemType> types{
        {.name = TypeName::ApiKey, .category = Category::ApiKeys, .icon = NavIcon::ApiKey},
        {.name = TypeName::OAuthToken, .category = Category::ApiKeys, .icon = NavIcon::ApiKey},
        // A developer secret of the legacy type "Password" has no secrets category of its own; it is listed under
        // Logins (and All) so that no record is orphaned from the sidebar.
        {.name = TypeName::Password, .category = Category::Logins, .icon = NavIcon::Login},
        {.name = TypeName::SshKey,
         .category = Category::SshCerts,
         .icon = NavIcon::SshCert,
         .extension = QStringLiteral(".pem"),
         .specCards = true,
         .highImpact = true,
         .blockCaption = QT_TRANSLATE_NOOP("QObject", "Private key (PEM)")},
        {.name = TypeName::Certificate,
         .category = Category::SshCerts,
         .icon = NavIcon::SshCert,
         .extension = QStringLiteral(".pem"),
         .specCards = true,
         .blockCaption = QT_TRANSLATE_NOOP("QObject", "Certificate")},
        {.name = TypeName::EncryptionKey,
         .category = Category::SshCerts,
         .icon = NavIcon::SshCert,
         .specCards = true,
         .highImpact = true},
        {.name = TypeName::ConfigJson,
         .category = Category::EnvBundles,
         .icon = NavIcon::EnvBundle,
         .extension = QStringLiteral(".json"),
         .copyAsEnv = false,
         .blockCaption = QT_TRANSLATE_NOOP("QObject", "Configuration")},
        {.name = TypeName::EnvFile,
         .category = Category::EnvBundles,
         .icon = NavIcon::EnvBundle,
         .extension = QStringLiteral(".env"),
         .copyAsEnv = false,
         .blockCaption = QT_TRANSLATE_NOOP("QObject", "Environment variables")},
        {.name = TypeName::OtpSeed,
         .category = Category::RecoveryCodes,
         .icon = NavIcon::RecoveryCodes,
         .needsTag = false,
         .copyAsEnv = false,
         .link = LinkKind::Seed},
        {.name = TypeName::RecoveryCodes,
         .category = Category::RecoveryCodes,
         .icon = NavIcon::RecoveryCodes,
         .extension = QStringLiteral(".txt"),
         .needsTag = false,
         .highImpact = true,
         .link = LinkKind::Codes},
        {.name = TypeName::SecureNote,
         .category = Category::Notes,
         .icon = NavIcon::SecureNote,
         .extension = QStringLiteral(".txt")},
        {.name = TypeName::PaymentCard,
         .category = Category::Payments,
         .icon = NavIcon::Payment,
         .needsTag = false,
         .copyAsEnv = false,
         .payment = true},
        {.name = TypeName::BankAccount,
         .category = Category::Payments,
         .icon = NavIcon::Payment,
         .needsTag = false,
         .copyAsEnv = false,
         .payment = true},
        {.name = TypeName::OnlineWallet,
         .category = Category::Payments,
         .icon = NavIcon::Payment,
         .needsTag = false,
         .copyAsEnv = false,
         .payment = true},
        {.name = TypeName::CryptoWallet,
         .category = Category::Payments,
         .icon = NavIcon::Payment,
         .needsTag = false,
         .copyAsEnv = false,
         .payment = true}};
    return types;
}

bool isPayment(const CatalogRecord& record)
{
    return !record.isAccount && itemType(record.type).payment;
}

const ItemType& itemType(const QString& name)
{
    static const ItemType unknown;
    const auto& types = itemTypes();
    const auto found = std::find_if(types.cbegin(), types.cend(), [&name](const ItemType& type) {
        return type.name.compare(name, Qt::CaseInsensitive) == 0;
    });
    return found == types.cend() ? unknown : *found;
}
} // namespace ProjectVault
