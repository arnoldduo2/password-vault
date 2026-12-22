/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_AUDITENGINE_H
#define PROJECTVAULT_AUDITENGINE_H

#include "CatalogStore.h"

#include <QDate>
#include <QUuid>
#include <QVector>

namespace ProjectVault
{
enum class FindingKind
{
    RotationOverdue,
    RotationSoon,
    Reused,
    NoTwoFactor,
    CardExpired,
    CardExpiresSoon
};

// `days` is days past due for RotationOverdue, days remaining for RotationSoon, days since the last valid day for
// CardExpired, days until it for CardExpiresSoon, and 0 otherwise.
// `others` lists, for a Reused finding only, the other records that share the value (ids only, never a value).
struct Finding
{
    QUuid record;
    FindingKind kind = FindingKind::Reused;
    int days = 0;
    QVector<QUuid> others = {};
};

// Rotation due date: rotated + rotationDays when an interval is set and `rotated` is a valid ISO date,
// otherwise the legacy `due` date when valid, otherwise an invalid QDate.
QDate nextDue(const CatalogRecord& record);

// Findings for every record. Rotation applies to developer secrets only; NoTwoFactor applies to accounts
// without an OTP seed linked to them; a payment card is checked for its expiry month only, other payment items for
// nothing. Each group of two or more record ids yields one Reused finding per id, payment items left out.
// reusedGroups come only from an approved "Run audit" (in memory, never stored); empty means "not checked".
QVector<Finding> auditRecords(const QVector<CatalogRecord>& records, const QDate& today,
                              const QVector<QVector<QUuid>>& reusedGroups = {});

// Percentage of records with no finding, rounded to the nearest integer; 100 when there are no records.
// Never 100 while any finding exists (a single finding among many records caps at 99).
int healthScore(const QVector<CatalogRecord>& records, const QVector<Finding>& findings);
} // namespace ProjectVault

#endif
