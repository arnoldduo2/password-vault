/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_PAYLOADSTORE_H
#define PROJECTVAULT_PAYLOADSTORE_H

#include "CatalogStore.h"

#include <QSharedPointer>
#include <QByteArray>
#include <QHash>
#include <QString>
#include <QUuid>
#include <QVector>

#include <optional>
#include <utility>

class CompositeKey;
class QDir;

namespace ProjectVault
{
struct PayloadReference
{
    QUuid vaultId;
    QUuid entryId;
};

// A login's earlier password and the ISO date it was replaced. The caller wipes the values.
struct PreviousValue
{
    QString value;
    QString until;
};

// How many earlier passwords an entry keeps, newest first.
constexpr int MaxPrevious = 5;

PayloadReference payloadForRecord(const QUuid& recordId);
PayloadReference payloadForRecord(const CatalogRecord& record);
QString payloadPath(const QDir& directory, const PayloadReference& reference);
bool verifyPayload(const QDir& directory,
                   const PayloadReference& reference,
                   const QSharedPointer<const CompositeKey>& key,
                   QByteArray* verifiedDigest = nullptr);
// With `keepPrevious`, the value replaced joins the entry's previous passwords; without it they stay as they are.
// `replaced` is the payload that a new file (replace = false) takes the place of, opened with the same key.
bool writePayloadPassword(const QDir& directory,
                          const PayloadReference& reference,
                          const QSharedPointer<const CompositeKey>& key,
                          const QString& value,
                          bool replace,
                          bool keepPrevious = false,
                          const PayloadReference& replaced = {});
bool writePayloadFile(const QDir& directory,
                      const PayloadReference& reference,
                      const QSharedPointer<const CompositeKey>& key,
                      const QByteArray& bytes,
                      bool replace);
std::optional<QByteArray> readPayloadFile(const QDir& directory,
                                        const PayloadReference& reference,
                                        const QSharedPointer<const CompositeKey>& key,
                                        const QByteArray& expectedDigest = {});
std::optional<bool> payloadIsFile(const QDir& directory,
                                 const PayloadReference& reference,
                                 const QSharedPointer<const CompositeKey>& key);

// This boundary performs KDBX unlock and reads one field. The caller still
// owns UI approval, display expiry, and disposal of the returned string.
[[nodiscard]] std::optional<QString> readPayloadPassword(const QDir& directory,
                                                         const PayloadReference& reference,
                                                         const QSharedPointer<const CompositeKey>& key,
                                                         const QByteArray& expectedDigest = {});
// Newest first, empty when none were kept; nullopt when the entry cannot be read or holds a file.
[[nodiscard]] std::optional<QVector<PreviousValue>> readPayloadPrevious(const QDir& directory,
                                                                        const PayloadReference& reference,
                                                                        const QSharedPointer<const CompositeKey>& key,
                                                                        const QByteArray& expectedDigest);

// Shared Standard-tier vault. One KDBX per generation (standard-<generation>.kdbx) keyed with the
// catalog password; the root group UUID is the generation and each record is one entry whose UUID
// comes from payloadForRecord(). Reads require the catalog-recorded digest of the encrypted file.
// Writes never modify the live generation: they stage a new generation and return its reference.
QString sharedVaultPath(const QDir& directory, const QUuid& generation);
bool validSharedVaultName(const QString& filename);
bool verifySharedEntry(const QDir& directory,
                       const SharedVaultReference& vault,
                       const QUuid& entryId,
                       const QSharedPointer<const CompositeKey>& key);
// The text of every text entry, with one read of the shared vault; nullopt when it cannot be read. The caller wipes
// the values.
[[nodiscard]] std::optional<QHash<QUuid, QString>> readSharedPasswords(const QDir& directory,
                                                                       const SharedVaultReference& vault,
                                                                       const QSharedPointer<const CompositeKey>& key);
[[nodiscard]] std::optional<QString> readSharedPassword(const QDir& directory,
                                                        const SharedVaultReference& vault,
                                                        const QUuid& entryId,
                                                        const QSharedPointer<const CompositeKey>& key);
// As readPayloadPrevious().
[[nodiscard]] std::optional<QVector<PreviousValue>> readSharedPrevious(const QDir& directory,
                                                                       const SharedVaultReference& vault,
                                                                       const QUuid& entryId,
                                                                       const QSharedPointer<const CompositeKey>& key);
std::optional<QByteArray> readSharedFile(const QDir& directory,
                                         const SharedVaultReference& vault,
                                         const QUuid& entryId,
                                         const QSharedPointer<const CompositeKey>& key);
std::optional<bool> sharedEntryIsFile(const QDir& directory,
                                      const SharedVaultReference& vault,
                                      const QUuid& entryId,
                                      const QSharedPointer<const CompositeKey>& key);
// Security audit, the one approved bulk read: opens the live generation once and returns the groups (two or more)
// of record ids whose text values are equal. Each value is reduced to HMAC-SHA-256 under a fresh random per-run
// key; every plaintext copy this function makes, every MAC and the key are overwritten before it returns, and only
// record ids leave it. File entries and missing entries are skipped. nullopt when the vault cannot be opened.
[[nodiscard]] std::optional<QVector<QVector<QUuid>>> sharedReuseGroups(const QDir& directory,
                                                                      const SharedVaultReference& vault,
                                                                      const QVector<QUuid>& recordIds,
                                                                      const QSharedPointer<const CompositeKey>& key);
// vault may be empty (no generation yet) only when creating the first entry. keepPrevious: see writePayloadPassword().
std::optional<SharedVaultReference> stageSharedPassword(const QDir& directory,
                                                        const SharedVaultReference& vault,
                                                        const QUuid& entryId,
                                                        const QSharedPointer<const CompositeKey>& key,
                                                        const QString& value,
                                                        bool replace,
                                                        bool keepPrevious = false);
std::optional<SharedVaultReference> stageSharedFile(const QDir& directory,
                                                    const SharedVaultReference& vault,
                                                    const QUuid& entryId,
                                                    const QSharedPointer<const CompositeKey>& key,
                                                    const QByteArray& bytes,
                                                    bool replace);
// Adds several new text entries in one new generation (an import). No entry may exist yet, and no value may be empty.
std::optional<SharedVaultReference> stageSharedPasswords(const QDir& directory,
                                                         const SharedVaultReference& vault,
                                                         const QVector<std::pair<QUuid, QString>>& entries,
                                                         const QSharedPointer<const CompositeKey>& key);
std::optional<SharedVaultReference> stageSharedRemoval(const QDir& directory,
                                                       const SharedVaultReference& vault,
                                                       const QUuid& entryId,
                                                       const QSharedPointer<const CompositeKey>& key);
// Removes several entries in one new generation (a record and its linked records). Every entry must exist.
std::optional<SharedVaultReference> stageSharedRemovals(const QDir& directory,
                                                        const SharedVaultReference& vault,
                                                        const QVector<QUuid>& entryIds,
                                                        const QSharedPointer<const CompositeKey>& key);
std::optional<SharedVaultReference> rekeySharedVault(const QDir& directory,
                                                     const SharedVaultReference& vault,
                                                     const QSharedPointer<const CompositeKey>& oldKey,
                                                     const QSharedPointer<const CompositeKey>& newKey);
// Removes one staged or superseded generation file.
void discardSharedVault(const QDir& directory, const QUuid& generation);
// Removes every shared generation file other than the live one (interrupted or superseded writes).
void removeStaleSharedVaults(const QDir& directory, const QUuid& live);
} // namespace ProjectVault

#endif
