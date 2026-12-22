/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/ItemTypes.h"

#include <QStringList>

#include <cstdlib>

using namespace ProjectVault;

namespace
{
void require(bool condition, const QString& context)
{
    if (!condition) {
        qCritical("Item type regression: %s", qPrintable(context));
        std::exit(1);
    }
}

// What each list of type names said before they were gathered in ItemTypes, written out by hand.
struct Expected
{
    const char* name;
    Category category;
    NavIcon icon;
    const char* extension;
    bool needsTag;
    bool copyAsEnv;
    bool specCards;
    bool highImpact;
    const char* blockCaption;
    std::optional<LinkKind> link;
};
} // namespace

int main()
{
    const QVector<Expected> expected{
        {"API key", Category::ApiKeys, NavIcon::ApiKey, ".bin", true, true, false, false, nullptr, {}},
        {"OAuth token", Category::ApiKeys, NavIcon::ApiKey, ".bin", true, true, false, false, nullptr, {}},
        {"Password", Category::Logins, NavIcon::Login, ".bin", true, true, false, false, nullptr, {}},
        {"SSH private key", Category::SshCerts, NavIcon::SshCert, ".pem", true, true, true, true, "Private key (PEM)", {}},
        {"Certificate", Category::SshCerts, NavIcon::SshCert, ".pem", true, true, true, false, "Certificate", {}},
        {"Encryption key", Category::SshCerts, NavIcon::SshCert, ".bin", true, true, true, true, nullptr, {}},
        {"Config (JSON)", Category::EnvBundles, NavIcon::EnvBundle, ".json", true, false, false, false, "Configuration", {}},
        {"Env file", Category::EnvBundles, NavIcon::EnvBundle, ".env", true, false, false, false, "Environment variables", {}},
        {"OTP seed", Category::RecoveryCodes, NavIcon::RecoveryCodes, ".bin", false, false, false, false, nullptr,
         LinkKind::Seed},
        {"Recovery codes", Category::RecoveryCodes, NavIcon::RecoveryCodes, ".txt", false, true, false, true, nullptr,
         LinkKind::Codes},
        {"Secure note", Category::Notes, NavIcon::SecureNote, ".txt", true, true, false, false, nullptr, {}}};

    const auto check = [](const ItemType& type, const Expected& wanted) {
        const auto name = QLatin1String(wanted.name);
        require(type.category == wanted.category, name + QStringLiteral(": category"));
        require(type.icon == wanted.icon, name + QStringLiteral(": icon"));
        require(type.extension == QLatin1String(wanted.extension), name + QStringLiteral(": extension"));
        require(type.needsTag == wanted.needsTag, name + QStringLiteral(": tag"));
        require(type.copyAsEnv == wanted.copyAsEnv, name + QStringLiteral(": .env"));
        require(type.specCards == wanted.specCards, name + QStringLiteral(": cards"));
        require(type.highImpact == wanted.highImpact, name + QStringLiteral(": tier"));
        require(QLatin1String(type.blockCaption) == QLatin1String(wanted.blockCaption), name + QStringLiteral(": caption"));
        require(type.link == wanted.link, name + QStringLiteral(": link"));
    };
    for (int i = 0; i < expected.size(); ++i) {
        // The form lists them in this order.
        require(itemTypes().at(i).name == QLatin1String(expected[i].name), QStringLiteral("order of the types"));
        check(itemType(QLatin1String(expected[i].name)), expected[i]);
        check(itemType(QString::fromLatin1(expected[i].name).toUpper()), expected[i]);
    }

    // The payment types come after them. They need no tag and are never one `NAME=value` line.
    const QStringList payments{QStringLiteral("Payment card"), QStringLiteral("Bank account"),
                               QStringLiteral("Mobile or online wallet"), QStringLiteral("Crypto wallet")};
    require(itemTypes().size() == expected.size() + payments.size(), QStringLiteral("number of types"));
    for (int i = 0; i < itemTypes().size(); ++i) {
        const auto& type = itemTypes().at(i);
        CatalogRecord record;
        record.type = type.name;
        const bool payment = i >= expected.size();
        require(type.payment == payment && isPayment(record) == payment, type.name + QStringLiteral(": payment"));
        if (payment) {
            require(type.name == payments[i - expected.size()] && !type.needsTag && !type.copyAsEnv && !type.link
                        && !type.highImpact && !type.blockCaption && type.icon == NavIcon::Payment
                        && type.category == Category::Payments,
                    type.name + QStringLiteral(": payment rules"));
        }
        record.isAccount = true;
        require(!isPayment(record), type.name + QStringLiteral(": an account is not a payment"));
    }

    // A type written by another build stays visible under All items, with no special treatment.
    check(itemType(QStringLiteral("Something else")),
          {"unknown", Category::All, NavIcon::Vault, ".bin", true, true, false, false, nullptr, {}});
    require(itemType(QStringLiteral("Something else")).name.isEmpty(), QStringLiteral("an unknown type has no name"));
    return 0;
}
