/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_IMPORTSERVICE_H
#define PROJECTVAULT_IMPORTSERVICE_H

#include "CatalogStore.h"
#include "ImportParsers.h"

#include <QSet>
#include <QSharedPointer>

#include <optional>

class CompositeKey;

namespace ProjectVault
{
struct ImportSummary
{
    int logins = 0;
    int cards = 0;
    int notes = 0;
    int seeds = 0;
};

// Positions of items that repeat an earlier item of the same file in everything that would be saved: identity (site
// and username; the name too when there is no site), password, TOTP seed, card fields, hidden fields and notes.
QSet<int> importDuplicates(const QVector<ImportItem>& items);
// Positions of items that may already be saved: the same site and username, a card of the same name, last four digits
// and expiry, or a secure note of the same name. Needs no password, so it cannot tell whether the content matches.
QSet<int> importPossibleDuplicates(const QVector<ImportItem>& items, const QVector<CatalogRecord>& records);
// Positions of items whose whole content is already in the vault. Reads the shared vault once; nullopt when it cannot.
std::optional<QSet<int>> importSavedDuplicates(const CatalogStore& store,
                                               const QDir& payloadDirectory,
                                               const QSharedPointer<const CompositeKey>& key,
                                               const QVector<ImportItem>& items);
ImportSummary summarizeImport(const QVector<ImportItem>& items);
// The summary as one line for the user, the same in the preview and in the result.
QString importSummaryText(const ImportSummary& summary);
// Saves every item in the Standard tier with one shared-vault generation and one catalog write: all or nothing.
// `key` must be the catalog's own key.
bool commitImport(CatalogStore& store,
                  const QDir& payloadDirectory,
                  const QSharedPointer<const CompositeKey>& key,
                  const QVector<ImportItem>& items,
                  QString& error);
} // namespace ProjectVault

#endif
