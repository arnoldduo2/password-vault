/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/Navigation.h"

#include <QStringList>

#include <cstdlib>

using namespace ProjectVault;

namespace
{
void require(bool condition, const char* context)
{
    if (!condition) {
        qCritical("Navigation regression: %s", context);
        std::exit(1);
    }
}

CatalogRecord secret(const QString& name, const QString& type, const QStringList& projects, const QStringList& apps = {})
{
    CatalogRecord record;
    record.name = name;
    record.type = type;
    record.projects = projects;
    record.apps = apps;
    return record;
}

CatalogRecord account(const QString& name, const QString& username)
{
    CatalogRecord record;
    record.name = name;
    record.type = QStringLiteral("Password");
    record.isAccount = true;
    record.username = username;
    return record;
}

NavSelection select(Category category, const QString& tag = QString())
{
    NavSelection selection;
    selection.category = category;
    selection.tag = tag;
    return selection;
}
} // namespace

int main()
{
    // Category table: one record per type lands under exactly its category, plus All.
    {
        struct Row
        {
            const char* type;
            Category category;
        };
        const Row table[] = {{"API key", Category::ApiKeys},
                             {"OAuth token", Category::ApiKeys},
                             {"SSH private key", Category::SshCerts},
                             {"Certificate", Category::SshCerts},
                             {"Encryption key", Category::SshCerts},
                             {"Config (JSON)", Category::EnvBundles},
                             {"Env file", Category::EnvBundles},
                             {"Recovery codes", Category::RecoveryCodes},
                             {"OTP seed", Category::RecoveryCodes},
                             {"Secure note", Category::Notes},
                             {"Payment card", Category::Payments},
                             {"Bank account", Category::Payments},
                             {"Mobile or online wallet", Category::Payments},
                             {"Crypto wallet", Category::Payments}};
        QVector<CatalogRecord> records;
        for (const auto& row : table) {
            records.append(secret(QString::fromLatin1(row.type), QString::fromLatin1(row.type), {QStringLiteral("P")}));
        }
        for (qsizetype i = 0; i < records.size(); ++i) {
            const auto expected = table[i].category;
            for (auto category : {Category::Logins, Category::ApiKeys, Category::SshCerts, Category::EnvBundles,
                                  Category::RecoveryCodes, Category::Notes, Category::Payments}) {
                require(inSelection(records[i], select(category)) == (category == expected), table[i].type);
            }
            require(inSelection(records[i], select(Category::All)), "every secret is under All");
        }
        const auto counts = countRecords(records);
        require(counts.categories.value(Category::All) == 14 && counts.categories.value(Category::Payments) == 4
                    && counts.categories.value(Category::ApiKeys) == 2
                    && counts.categories.value(Category::SshCerts) == 3 && counts.categories.value(Category::EnvBundles) == 2
                    && counts.categories.value(Category::RecoveryCodes) == 2 && counts.categories.value(Category::Notes) == 1
                    && counts.categories.value(Category::Logins) == 0,
                "category counts");
    }

    // Accounts appear only under All and Logins; a legacy Password secret is under Logins, never orphaned.
    {
        QVector<CatalogRecord> records{account(QStringLiteral("GitHub"), QStringLiteral("me@example.test")),
                                       secret(QStringLiteral("Legacy"), QStringLiteral("Password"), {QStringLiteral("P")}),
                                       secret(QStringLiteral("Key"), QStringLiteral("API key"), {QStringLiteral("P")})};
        records[0].projects = {QStringLiteral("P")};
        require(inSelection(records[0], select(Category::All)) && inSelection(records[0], select(Category::Logins)),
                "account under All and Logins");
        for (auto category : {Category::ApiKeys, Category::SshCerts, Category::EnvBundles, Category::RecoveryCodes,
                              Category::Notes, Category::Payments, Category::Project, Category::App}) {
            require(!inSelection(records[0], select(category, QStringLiteral("P"))), "account only under All and Logins");
        }
        require(inSelection(records[1], select(Category::Logins)) && !inSelection(records[1], select(Category::ApiKeys)),
                "legacy Password secret under Logins");
        const auto counts = countRecords(records);
        require(counts.categories.value(Category::All) == 3 && counts.categories.value(Category::Logins) == 2
                    && counts.projects.value(QStringLiteral("P")) == 2,
                "account counts");
    }

    // Project and app tags: multi-tag counts once in All and once per tag; same name stays separate; app-only counts.
    {
        const QVector<CatalogRecord> records{
            secret(QStringLiteral("Two projects"), QStringLiteral("API key"), {QStringLiteral("Web"), QStringLiteral("mobile")}),
            secret(QStringLiteral("Project Stripe"), QStringLiteral("API key"), {QStringLiteral("Stripe")}),
            secret(QStringLiteral("App Stripe"), QStringLiteral("API key"), {}, {QStringLiteral("stripe")}),
            secret(QStringLiteral("Both"), QStringLiteral("Env file"), {QStringLiteral("WEB")}, {QStringLiteral("Docker")})};
        const auto counts = countRecords(records);
        require(counts.categories.value(Category::All) == 4, "all counts each record once");
        require(counts.projects.value(QStringLiteral("Web")) == 2 && counts.projects.value(QStringLiteral("mobile")) == 1
                    && counts.projects.size() == 3,
                "project counts, case-insensitive merge, one count per tag");
        require(counts.apps.value(QStringLiteral("stripe")) == 1 && counts.apps.value(QStringLiteral("Docker")) == 1
                    && counts.apps.size() == 2,
                "app counts include app-only secrets");
        require(counts.projects.value(QStringLiteral("Stripe")) == 1, "project Stripe separate from app stripe");

        require(itemsFor(records, select(Category::Project, QStringLiteral("stripe")), {}) == QVector<int>{1},
                "project selection ignores app tag of same name");
        require(itemsFor(records, select(Category::App, QStringLiteral("STRIPE")), {}) == QVector<int>{2},
                "app selection ignores project tag of same name, case-insensitive");
        require(itemsFor(records, select(Category::Project, QStringLiteral("web")), {}) == QVector<int>({0, 3}),
                "project selection matches either tag position");
        require(itemsFor(records, select(Category::All), {}) == QVector<int>({0, 1, 2, 3}), "All lists everything");
        require(itemsFor(records, select(Category::App, QStringLiteral("nothing")), {}).isEmpty(), "unknown tag");
    }

    // Query: name, username, service, variable, tags and type; case-insensitive; never notes.
    {
        auto first = secret(QStringLiteral("Deploy token"), QStringLiteral("OAuth token"), {QStringLiteral("Atlas")}, {QStringLiteral("Terraform")});
        first.service = QStringLiteral("Cloudflare");
        first.variable = QStringLiteral("CF_API_TOKEN");
        first.username = QStringLiteral("ops-bot");
        first.notes = QStringLiteral("hunter2-notes-only");
        first.environment = QStringLiteral("Staging");
        const QVector<CatalogRecord> records{first, secret(QStringLiteral("Other"), QStringLiteral("Env file"), {QStringLiteral("P")})};
        const auto all = select(Category::All);
        require(itemsFor(records, all, QStringLiteral("DEPLOY")) == QVector<int>{0}, "name");
        require(itemsFor(records, all, QStringLiteral("OPS-BOT")) == QVector<int>{0}, "username");
        require(itemsFor(records, all, QStringLiteral("cloudflare")) == QVector<int>{0}, "service");
        require(itemsFor(records, all, QStringLiteral("cf_api")) == QVector<int>{0}, "variable");
        require(itemsFor(records, all, QStringLiteral("atlas")) == QVector<int>{0}, "project tag");
        require(itemsFor(records, all, QStringLiteral("TERRAFORM")) == QVector<int>{0}, "app tag");
        require(itemsFor(records, all, QStringLiteral("env file")) == QVector<int>{1}, "type");
        require(itemsFor(records, all, QStringLiteral("staging")) == QVector<int>{0}, "environment");
        require(itemsFor(records, all, QStringLiteral("hunter2")).isEmpty(), "notes never searched");
        require(itemsFor(records, all, QStringLiteral("  ")).size() == 2, "blank query matches all");
        require(itemsFor(records, select(Category::EnvBundles), QStringLiteral("deploy")).isEmpty(),
                "query applies within the selection");
        require(itemsFor(records, select(Category::App, QStringLiteral("terraform")), QStringLiteral("deploy"))
                    == QVector<int>{0},
                "query within an app");

        // A payment item is found by what the catalog shows of it, never by its notes.
        auto card = secret(QStringLiteral("Everyday card"), QStringLiteral("Payment card"), {});
        card.service = QStringLiteral("Example Bank");
        card.lastFour = QStringLiteral("1111");
        card.notes = QStringLiteral("hunter2-notes-only");
        auto wallet = secret(QStringLiteral("Savings"), QStringLiteral("Crypto wallet"), {});
        wallet.network = QStringLiteral("Bitcoin");
        const QVector<CatalogRecord> payments{first, card, wallet};
        for (auto category : {Category::All, Category::Payments}) {
            require(itemsFor(payments, select(category), QStringLiteral("everyday")) == QVector<int>{1}, "payment name");
            require(itemsFor(payments, select(category), QStringLiteral("EXAMPLE BANK")) == QVector<int>{1}, "bank");
            require(itemsFor(payments, select(category), QStringLiteral("1111")) == QVector<int>{1}, "last four");
            require(itemsFor(payments, select(category), QStringLiteral("bitcoin")) == QVector<int>{2}, "network");
            require(itemsFor(payments, select(category), QStringLiteral("hunter2")).isEmpty(), "payment notes");
        }
    }

    // Invariant: every sidebar count equals the size of the list its entry shows.
    {
        auto tagged = account(QStringLiteral("Tagged account"), QStringLiteral("a@example.test"));
        tagged.projects = {QStringLiteral("Web")};
        tagged.apps = {QStringLiteral("Docker")};
        auto dupes = secret(QStringLiteral("Case dupes"), QStringLiteral("API key"), {QStringLiteral("web"), QStringLiteral("WEB")},
                            {QStringLiteral("docker"), QStringLiteral("Docker")});
        const QVector<CatalogRecord> records{
            tagged,
            dupes,
            account(QStringLiteral("Plain account"), QStringLiteral("b@example.test")),
            secret(QStringLiteral("Legacy password"), QStringLiteral("Password"), {QStringLiteral("Web")}),
            secret(QStringLiteral("Token"), QStringLiteral("OAuth token"), {}, {QStringLiteral("OpenCode")}),
            secret(QStringLiteral("Deploy"), QStringLiteral("SSH private key"), {QStringLiteral("Ops")}),
            secret(QStringLiteral("Cert"), QStringLiteral("Certificate"), {QStringLiteral("Ops")}, {QStringLiteral("Nginx")}),
            secret(QStringLiteral("Config"), QStringLiteral("Config (JSON)"), {QStringLiteral("Web")}),
            secret(QStringLiteral(".env"), QStringLiteral("Env file"), {}, {QStringLiteral("Docker")}),
            secret(QStringLiteral("Codes"), QStringLiteral("Recovery codes"), {QStringLiteral("Ops")}),
            secret(QStringLiteral("Seed"), QStringLiteral("OTP seed"), {QStringLiteral("Web")}),
            secret(QStringLiteral("Note"), QStringLiteral("Secure note"), {QStringLiteral("Ops")}),
            secret(QStringLiteral("Card"), QStringLiteral("Payment card"), {}),
            secret(QStringLiteral("Unknown type"), QStringLiteral("Something else"), {QStringLiteral("Misc")}),
            secret(QStringLiteral("Same name"), QStringLiteral("API key"), {QStringLiteral("Vaultwerk")}),
            secret(QStringLiteral("Same name app"), QStringLiteral("API key"), {}, {QStringLiteral("Vaultwerk")})};
        const auto counts = countRecords(records);
        for (auto category : {Category::All, Category::Logins, Category::ApiKeys, Category::SshCerts, Category::EnvBundles,
                              Category::RecoveryCodes, Category::Notes, Category::Payments}) {
            require(counts.categories.value(category) == itemsFor(records, select(category), {}).size(),
                    "category count equals list size");
        }
        for (auto it = counts.projects.cbegin(); it != counts.projects.cend(); ++it) {
            require(it.value() == itemsFor(records, select(Category::Project, it.key()), {}).size(),
                    "project count equals list size");
        }
        for (auto it = counts.apps.cbegin(); it != counts.apps.cend(); ++it) {
            require(it.value() == itemsFor(records, select(Category::App, it.key()), {}).size(), "app count equals list size");
        }
        require(counts.projects.size() == 4 && counts.apps.size() == 4, "every tag has an entry");
    }
    return 0;
}
