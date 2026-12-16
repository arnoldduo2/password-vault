/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_PAYLOADSTORE_H
#define PROJECTVAULT_PAYLOADSTORE_H

#include <QSharedPointer>
#include <QByteArray>
#include <QString>
#include <QUuid>

#include <optional>

class CompositeKey;
class QDir;

namespace ProjectVault
{
struct CatalogRecord;
struct PayloadReference
{
    QUuid vaultId;
    QUuid entryId;
};

PayloadReference payloadForRecord(const QUuid& recordId);
PayloadReference payloadForRecord(const CatalogRecord& record);
QString payloadPath(const QDir& directory, const PayloadReference& reference);
bool verifyPayload(const QDir& directory,
                   const PayloadReference& reference,
                   const QSharedPointer<const CompositeKey>& key,
                   QByteArray* verifiedDigest = nullptr);
bool writePayloadPassword(const QDir& directory,
                          const PayloadReference& reference,
                          const QSharedPointer<const CompositeKey>& key,
                          const QString& value,
                          bool replace);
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
} // namespace ProjectVault

#endif
