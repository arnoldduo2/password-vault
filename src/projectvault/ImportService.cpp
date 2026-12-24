/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ImportService.h"
#include "ItemTypes.h"
#include "PayloadStore.h"
#include "PaymentData.h"
#include "keys/CompositeKey.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QHash>
#include <QScopeGuard>
#include <QUrl>

#include <algorithm>
#include <utility>

namespace ProjectVault
{
namespace
{
// The record dialog's limits: a longer value would be cut the next time the record is edited.
constexpr int MaxName = 100;
constexpr int MaxUsername = 200;
constexpr int MaxNotes = 4000;

QString message(const char* text)
{
    return QCoreApplication::translate("Import", text);
}

// The site a login belongs to; empty when it has no web address.
QString siteOf(const QString& url)
{
    auto site = QUrl(url).host().toCaseFolded();
    if (site.startsWith(QStringLiteral("www."))) {
        site.remove(0, 4);
    }
    return site;
}

// Nothing is cut silently: what the record cannot hold goes to the notes...
QString fullNotes(const ImportItem& item)
{
    auto notes = item.notes;
    if (item.username.size() > MaxUsername) {
        notes.prepend(message("Full username: %1").arg(item.username) + QLatin1Char('\n'));
    }
    if (item.name.size() > MaxName) {
        notes.prepend(message("Full name: %1").arg(item.name) + QLatin1Char('\n'));
    }
    return notes;
}

// ...and notes too long for the record go to a secure note of their own.
QString notesTitle(const ImportItem& item)
{
    return message("%1 notes").arg(item.name.left(MaxName - 6));
}

QString recordNotes(const ImportItem& item)
{
    const auto notes = fullNotes(item);
    return notes.size() > MaxNotes ? message("The full notes are in the secure note \"%1\".").arg(notesTitle(item))
                                   : notes;
}

// The secure note that holds an item's `secret`.
QString hiddenTitle(const ImportItem& item)
{
    if (item.card) {
        return message("%1 notes and fields").arg(item.name.left(MaxName - 17));
    }
    return message("%1 hidden fields").arg(item.name.left(MaxName - 14));
}

bool samePlace(const ImportItem& item, const CatalogRecord& record)
{
    if (item.secureNote) {
        return record.type == TypeName::SecureNote && !record.isAccount && record.name == item.name.left(MaxName);
    }
    if (item.card) {
        return !record.isAccount && record.type == TypeName::PaymentCard && record.name == item.name.left(MaxName)
               && record.expires == item.expires
               && record.lastFour == paymentLastFour(TypeName::PaymentCard, {{QStringLiteral("number"), item.cardNumber}});
    }
    const auto site = siteOf(item.url);
    return record.isAccount && siteOf(record.consoleUrl) == site
           && record.username.toCaseFolded() == item.username.left(MaxUsername).toCaseFolded()
           && (!site.isEmpty() || record.name == item.name.left(MaxName));
}

// A digest, so that no further copies of the secrets are held.
QByteArray contentKey(const ImportItem& item)
{
    const auto site = item.secureNote ? QString() : siteOf(item.url);
    const QString parts[] = {item.secureNote ? QStringLiteral("note")
                             : item.card     ? QStringLiteral("card")
                                             : QStringLiteral("login"),
                             site,
                             item.username.toCaseFolded(),
                             // The name only ever keeps entries apart.
                             site.isEmpty() ? item.name : QString(),
                             item.password,
                             item.totp,
                             item.secret,
                             item.notes,
                             item.cardholder,
                             item.cardNumber,
                             item.cardCode,
                             item.expires};
    QCryptographicHash hash(QCryptographicHash::Sha256);
    for (const auto& part : parts) {
        auto bytes = part.toUtf8();
        hash.addData(QByteArray::number(bytes.size()) + ':');
        hash.addData(bytes);
        bytes.fill(0);
    }
    return hash.result();
}

// The card fields by payment field id, sharing the item's text.
PaymentChange cardFields(const ImportItem& item)
{
    PaymentChange change;
    change.values = {{QStringLiteral("cardholder"), item.cardholder},
                     {QStringLiteral("number"), item.cardNumber},
                     {QStringLiteral("cvv"), item.cardCode}};
    return change;
}

// Whether a stored card already has every field the item carries. More, such as a PIN added since, is no difference.
bool cardHolds(const QString& stored, const ImportItem& item)
{
    PaymentData data;
    if (readPayment(TypeName::PaymentCard, stored, data) != PaymentRead::Ok) {
        return false;
    }
    const auto fields = cardFields(item);
    for (auto it = fields.values.cbegin(); it != fields.values.cend(); ++it) {
        if (!it.value().isEmpty() && data.values.value(it.key()) != it.value()) {
            return false;
        }
    }
    return true;
}
} // namespace

QSet<int> importDuplicates(const QVector<ImportItem>& items)
{
    QSet<QByteArray> seen;
    QSet<int> duplicates;
    for (int i = 0; i < items.size(); ++i) {
        const auto key = contentKey(items.at(i));
        if (seen.contains(key)) {
            duplicates.insert(i);
        } else {
            seen.insert(key);
        }
    }
    return duplicates;
}

QSet<int> importPossibleDuplicates(const QVector<ImportItem>& items, const QVector<CatalogRecord>& records)
{
    QSet<int> duplicates;
    for (int i = 0; i < items.size(); ++i) {
        const auto& item = items.at(i);
        if (std::any_of(records.cbegin(), records.cend(),
                        [&item](const CatalogRecord& record) { return samePlace(item, record); })) {
            duplicates.insert(i);
        }
    }
    return duplicates;
}

std::optional<QSet<int>> importSavedDuplicates(const CatalogStore& store,
                                               const QDir& payloadDirectory,
                                               const QSharedPointer<const CompositeKey>& key,
                                               const QVector<ImportItem>& items)
{
    if (!key || !store.usesKey(*key)) {
        return std::nullopt;
    }
    // Copies: reading the shared vault runs a nested event loop, in which the app can lock and clear the store.
    const auto records = store.records();
    const auto vault = store.sharedVault();
    QHash<QUuid, QString> values;
    const auto wipeValues = qScopeGuard([&values] {
        for (auto& value : values) {
            value.fill(QChar());
        }
    });
    if (!vault.generation.isNull()) {
        auto read = readSharedPasswords(payloadDirectory, vault, key);
        if (!read) {
            return std::nullopt;
        }
        values = std::move(*read);
    }
    // Only a value that can be read here counts: anything else is imported rather than assumed to be the same.
    const auto stored = [&values](const CatalogRecord& record) -> const QString* {
        const auto found = values.constFind(payloadForRecord(record).entryId);
        return record.hasPayload && record.payloadShared && found != values.constEnd() ? &*found : nullptr;
    };
    const auto holds = [&stored](const CatalogRecord& record, const QString& value) {
        if (!record.hasPayload) {
            return value.isEmpty();
        }
        const auto* found = stored(record);
        return found && *found == value;
    };
    const auto saved = [&records, &holds](const auto& matches, const QString& value) {
        return std::any_of(records.cbegin(), records.cend(), [&](const CatalogRecord& record) {
            return matches(record) && holds(record, value);
        });
    };
    const auto savedNote = [&saved](const QString& name, const QString& text) {
        return saved([&name](const CatalogRecord& record) {
            return record.type == TypeName::SecureNote && !record.isAccount && record.name == name.left(MaxName);
        }, text);
    };

    QSet<int> duplicates;
    for (int i = 0; i < items.size(); ++i) {
        const auto& item = items.at(i);
        if (item.secureNote) {
            if (savedNote(item.name, item.secret)) {
                duplicates.insert(i);
            }
            continue;
        }
        const auto notes = recordNotes(item);
        const auto full = fullNotes(item);
        if ((full.size() > MaxNotes && !savedNote(notesTitle(item), full))
            || (!item.secret.isEmpty() && !savedNote(hiddenTitle(item), item.secret))) {
            continue;
        }
        if (item.card) {
            if (std::any_of(records.cbegin(), records.cend(), [&](const CatalogRecord& record) {
                    const auto* value = samePlace(item, record) && record.notes == notes ? stored(record) : nullptr;
                    return value && cardHolds(*value, item);
                })) {
                duplicates.insert(i);
            }
            continue;
        }
        for (const auto& login : records) {
            if (!samePlace(item, login) || login.notes != notes || !holds(login, item.password)) {
                continue;
            }
            if (item.totp.isEmpty() || saved([&login](const CatalogRecord& record) {
                    return record.linkedId == login.id && record.type == TypeName::OtpSeed;
                }, item.totp)) {
                duplicates.insert(i);
                break;
            }
        }
    }
    return duplicates;
}

ImportSummary summarizeImport(const QVector<ImportItem>& items)
{
    ImportSummary summary;
    for (const auto& item : items) {
        if (item.secureNote) {
            ++summary.notes;
        } else if (item.card) {
            ++summary.cards;
        } else {
            ++summary.logins;
            summary.seeds += item.totp.isEmpty() ? 0 : 1;
        }
    }
    return summary;
}

QString importSummaryText(const ImportSummary& summary)
{
    return message("Logins: %1. Payment cards: %2. Secure notes: %3. 2FA seeds: %4.")
        .arg(summary.logins)
        .arg(summary.cards)
        .arg(summary.notes)
        .arg(summary.seeds);
}

bool commitImport(CatalogStore& store,
                  const QDir& payloadDirectory,
                  const QSharedPointer<const CompositeKey>& key,
                  const QVector<ImportItem>& items,
                  QString& error)
{
    if (!key || !store.usesKey(*key)) {
        error = message("Enter the catalog password of the unlocked vault.");
        return false;
    }
    QVector<CatalogRecord> records;
    QVector<std::pair<QUuid, QString>> values;
    const auto wipeValues = qScopeGuard([&values] {
        for (auto& value : values) {
            value.second.fill(QChar());
        }
    });

    const auto add = [&records, &values](CatalogRecord record, const QString& value) {
        record.id = QUuid::createUuid();
        record.name = record.name.left(MaxName);
        record.protection = QStringLiteral("Standard");
        if (!value.isEmpty()) {
            record.hasPayload = true;
            record.payloadShared = true;
            values.append({payloadForRecord(record.id).entryId, value});
        }
        records.append(record);
        return record.id;
    };
    // Secure notes are filed under one project, since a developer secret needs a tag.
    const auto addNote = [&add](const QString& name, const QString& text) {
        CatalogRecord record;
        record.name = name;
        record.type = TypeName::SecureNote;
        record.projects = {message("Imported")};
        add(record, text);
    };

    for (const auto& item : items) {
        if (item.secureNote) {
            addNote(item.name, item.secret);
            continue;
        }
        const auto notes = fullNotes(item);
        if (notes.size() > MaxNotes) {
            addNote(notesTitle(item), notes);
        }
        if (item.card) {
            CatalogRecord card;
            card.name = item.name.left(MaxName);
            card.type = TypeName::PaymentCard;
            card.notes = recordNotes(item);
            card.expires = item.expires;
            const auto fields = cardFields(item);
            QString value;
            if (!mergePayment(card, {}, fields, value, error)) {
                return false;
            }
            add(card, value);
            if (!item.secret.isEmpty()) {
                addNote(hiddenTitle(item), item.secret);
            }
            continue;
        }
        CatalogRecord login;
        login.name = item.name;
        login.type = TypeName::Password;
        login.isAccount = true;
        login.consoleUrl = item.url;
        login.username = item.username.left(MaxUsername);
        login.notes = recordNotes(item);
        const auto accountId = add(login, item.password);
        if (!item.totp.isEmpty()) {
            CatalogRecord seed;
            seed.name = message("%1 2FA seed").arg(item.name.left(MaxName - 9));
            seed.type = TypeName::OtpSeed;
            seed.linkedId = accountId;
            seed.consoleUrl = item.url;
            add(seed, item.totp);
        }
        if (!item.secret.isEmpty()) {
            addNote(hiddenTitle(item), item.secret);
        }
    }
    if (records.isEmpty()) {
        error = message("There is nothing to import.");
        return false;
    }

    if (values.isEmpty()) {
        return store.addRecords(records, error);
    }
    const auto staged = stageSharedPasswords(payloadDirectory, store.sharedVault(), values, key);
    if (!staged) {
        error = message("Could not write the shared vault.");
        return false;
    }
    // Writing it reads the vault first, during which the window can lock while the store stays open for the browser.
    if (store.isSealed()) {
        discardSharedVault(payloadDirectory, staged->generation);
        error = message("The vault was locked during the import. Nothing was imported.");
        return false;
    }
    // Catalog second: it publishes the staged generation, or discards it on failure.
    return store.addRecords(records, error, &*staged);
}
} // namespace ProjectVault
