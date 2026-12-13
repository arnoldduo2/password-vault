/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_PAYLOADSTORE_H
#define PROJECTVAULT_PAYLOADSTORE_H

#include <QSharedPointer>
#include <QString>
#include <QUuid>

#include <optional>

class CompositeKey;
class QDir;

namespace ProjectVault
{
struct PayloadReference
{
    QUuid vaultId;
    QUuid entryId;
};

// This boundary performs KDBX unlock and reads one field. The caller still
// owns UI approval, display expiry, and disposal of the returned string.
[[nodiscard]] std::optional<QString> readPayloadPassword(const QDir& directory,
                                                         const PayloadReference& reference,
                                                         const QSharedPointer<const CompositeKey>& key);
} // namespace ProjectVault

#endif
