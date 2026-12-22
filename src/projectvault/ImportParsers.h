/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_IMPORTPARSERS_H
#define PROJECTVAULT_IMPORTPARSERS_H

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QVector>

namespace ProjectVault
{
// Readers for other password managers' unencrypted exports. They work on bytes already in memory, write
// nothing and log nothing. The input is untrusted: anything oversized or malformed yields an error and no items.
enum class ImportFormat
{
    BrowserCsv, // Google Password Manager, Chrome, Edge
    BitwardenJson,
    BitwardenCsv,
    LastPassCsv,
    OnePasswordCsv,
    GenericCsv
};

constexpr qsizetype MaxImportBytes = 10 * 1024 * 1024;
constexpr int MaxImportItems = 5000;

struct ImportItem
{
    QString name;
    // Either empty or an address the catalog accepts; any other link is kept in `notes`.
    QString url;
    QString username;
    QString password;
    QString totp;
    QString notes;
    // Stored like a value, never as record notes: a secure note's text, a login's hidden custom fields, or a card's
    // notes and custom fields.
    QString secret;
    bool secureNote = false;
    // A payment card, always with a number: a card without one becomes a secure note.
    bool card = false;
    QString cardholder;
    QString cardNumber;
    QString cardCode;
    // The last valid month as "yyyy-MM", or empty. Catalog metadata, not a secret.
    QString expires;
};

// Column numbers of a generic CSV file; -1 means the file has no such column.
struct ImportMapping
{
    int name = -1;
    int url = -1;
    int username = -1;
    int password = -1;
    int totp = -1;
    int notes = -1;
};

struct ImportResult
{
    QVector<ImportItem> items;
    // Entries of a kind Vaultwerk cannot hold yet (identities, SSH keys).
    int unsupported = 0;
    // Entries with nothing to save.
    int dropped = 0;
    // Left out of logins that are imported themselves: their passkeys and their earlier passwords.
    int passkeys = 0;
    int oldPasswords = 0;
    // Left out of imported and dropped entries: values that are not of the kind the format has there.
    int unreadable = 0;
    QString error;
};

// `mapping` is read for GenericCsv only.
ImportResult parseImport(ImportFormat format, const QByteArray& data, const ImportMapping& mapping = {});
// The first row of a CSV file, for column mapping. Empty with `error` set when the file cannot be read.
QStringList importCsvHeaders(const QByteArray& data, QString& error);
// Overwrites the text held by the items, then empties the list.
void wipeImport(QVector<ImportItem>& items);
} // namespace ProjectVault

#endif
