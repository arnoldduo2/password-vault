/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_AUTHENTICATOR_H
#define PROJECTVAULT_AUTHENTICATOR_H

#include <QString>
#include <QVector>

namespace ProjectVault
{
class CatalogStore;

// A one-time code computed for display or copy. Codes are never persisted.
struct OtpCode
{
    QString code;
    qint64 validFrom = 0;
    qint64 validUntil = 0;
};

class Authenticator
{
public:
    static QString newSeed();
    static QString newRecoveryCode();
    static bool matchesCode(const QString& seed, const QString& code, qint64 now);
    static bool enroll(CatalogStore& store,
                       const QString& seed,
                       const QString& recoveryCode,
                       const QString& previousRecoveryCode,
                       const QString& code,
                       qint64 now,
                       QString& error);
    static bool approve(CatalogStore& store, const QString& code, qint64 now, QString& error);
    // The recovery code from enrollment, which stands in for a lost phone.
    static bool matchesRecoveryCode(const CatalogStore& store, const QString& recoveryCode);
    // Computes TOTP codes for a stored website seed (raw base32 or an otpauth://totp/ URI) covering
    // [now, now + windowSeconds]. Returns an empty list when the seed is not a usable TOTP secret.
    static QVector<OtpCode> websiteCodes(const QString& seedOrUri, qint64 now, qint64 windowSeconds = 0);
};
} // namespace ProjectVault

#endif
