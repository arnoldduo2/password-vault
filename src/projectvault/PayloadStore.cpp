/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "PayloadStore.h"

#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "format/KeePass2Reader.h"
#include "keys/CompositeKey.h"

#include <QDir>

namespace ProjectVault
{
std::optional<QString> readPayloadPassword(const QDir& directory,
                                           const PayloadReference& reference,
                                           const QSharedPointer<const CompositeKey>& key)
{
    if (reference.vaultId.isNull() || reference.entryId.isNull() || !key || key->isEmpty()) {
        return std::nullopt;
    }

    const auto filename = reference.vaultId.toString(QUuid::WithoutBraces) + QStringLiteral(".kdbx");
    Database payload;
    KeePass2Reader reader;
    if (!reader.readDatabase(directory.filePath(filename), key, &payload)) {
        return std::nullopt;
    }

    const auto* root = payload.rootGroup();
    if (!root || root->uuid() != reference.vaultId) {
        return std::nullopt;
    }

    const auto* entry = root->findEntryByUuid(reference.entryId);
    if (!entry) {
        return std::nullopt;
    }

    return entry->password();
}
} // namespace ProjectVault
