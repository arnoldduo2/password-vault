/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_AUTHENTICATOR_H
#define PROJECTVAULT_AUTHENTICATOR_H

#include <QString>

namespace ProjectVault
{
class CatalogStore;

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
};
} // namespace ProjectVault

#endif
