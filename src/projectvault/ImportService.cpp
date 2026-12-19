/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ImportService.h"
#include "PayloadStore.h"
#include "keys/CompositeKey.h"

#include <QCoreApplication>
#include <QScopeGuard>
#include <QUrl>

#include <utility>

namespace ProjectVault
{
namespace
{
// The record dialog's limits: a longer value would be cut the next time the record is edited.
constexpr int MaxName = 100;
constexpr int MaxUsername = 200;
constexpr int MaxNotes = 4000;

const auto SecureNote = QStringLiteral("Secure note");

QString message(const char* text)
{
    return QCoreApplication::translate("Import", text);
}

QString duplicateKey(bool note, const QString& name, const QString& url, const QString& username)
{
    if (note) {
        return QStringLiteral("note\n") + name.left(MaxName).toCaseFolded();
    }
    auto site = QUrl(url).host().toCaseFolded();
    if (site.startsWith(QStringLiteral("www."))) {
        site.remove(0, 4);
    }
    if (site.isEmpty()) {
        site = name.left(MaxName).toCaseFolded();
    }
    return QStringLiteral("login\n") + site + QLatin1Char('\n') + username.left(MaxUsername).toCaseFolded();
}
} // namespace

QSet<int> importDuplicates(const QVector<ImportItem>& items, const QVector<CatalogRecord>& records)
{
    QSet<QString> seen;
    for (const auto& record : records) {
        if (record.isAccount) {
            seen.insert(duplicateKey(false, record.name, record.consoleUrl, record.username));
        } else if (record.type == SecureNote) {
            seen.insert(duplicateKey(true, record.name, {}, {}));
        }
    }
    QSet<int> duplicates;
    for (int i = 0; i < items.size(); ++i) {
        const auto& item = items.at(i);
        const auto key = duplicateKey(item.secureNote, item.name, item.url, item.username);
        if (seen.contains(key)) {
            duplicates.insert(i);
        } else {
            seen.insert(key);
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
        } else {
            ++summary.logins;
            summary.seeds += item.totp.isEmpty() ? 0 : 1;
        }
    }
    return summary;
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
        record.type = SecureNote;
        record.projects = {message("Imported")};
        add(record, text);
    };

    for (const auto& item : items) {
        if (item.secureNote) {
            addNote(item.name, item.secret);
            continue;
        }
        CatalogRecord login;
        login.name = item.name;
        login.type = QStringLiteral("Password");
        login.isAccount = true;
        login.consoleUrl = item.url;
        login.username = item.username.left(MaxUsername);
        auto notes = item.notes;
        // Nothing is cut silently: what the record cannot hold goes to the notes, or to a secure note.
        if (item.username.size() > MaxUsername) {
            notes.prepend(message("Full username: %1").arg(item.username) + QLatin1Char('\n'));
        }
        if (item.name.size() > MaxName) {
            notes.prepend(message("Full name: %1").arg(item.name) + QLatin1Char('\n'));
        }
        if (notes.size() > MaxNotes) {
            const auto title = message("%1 notes").arg(item.name.left(MaxName - 6));
            addNote(title, notes);
            notes = message("The full notes are in the secure note \"%1\".").arg(title);
        }
        login.notes = notes;
        const auto accountId = add(login, item.password);
        if (!item.totp.isEmpty()) {
            CatalogRecord seed;
            seed.name = message("%1 2FA seed").arg(item.name.left(MaxName - 9));
            seed.type = QStringLiteral("OTP seed");
            seed.linkedId = accountId;
            seed.consoleUrl = item.url;
            add(seed, item.totp);
        }
        if (!item.secret.isEmpty()) {
            addNote(message("%1 hidden fields").arg(item.name.left(MaxName - 14)), item.secret);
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
    // Catalog second: it publishes the staged generation, or discards it on failure.
    return store.addRecords(records, error, &*staged);
}
} // namespace ProjectVault
