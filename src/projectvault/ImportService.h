/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_IMPORTSERVICE_H
#define PROJECTVAULT_IMPORTSERVICE_H

#include "CatalogStore.h"
#include "ImportParsers.h"

#include <QSet>
#include <QSharedPointer>

class CompositeKey;

namespace ProjectVault
{
struct ImportSummary
{
    int logins = 0;
    int notes = 0;
    int seeds = 0;
};

// Positions of items that repeat a saved record, or an earlier item of the same file: the same site and
// username for a login, the same name for a secure note.
QSet<int> importDuplicates(const QVector<ImportItem>& items, const QVector<CatalogRecord>& records);
ImportSummary summarizeImport(const QVector<ImportItem>& items);
// Saves every item in the Standard tier with one shared-vault generation and one catalog write: all or nothing.
// `key` must be the catalog's own key.
bool commitImport(CatalogStore& store,
                  const QDir& payloadDirectory,
                  const QSharedPointer<const CompositeKey>& key,
                  const QVector<ImportItem>& items,
                  QString& error);
} // namespace ProjectVault

#endif
