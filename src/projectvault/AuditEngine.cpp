/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "AuditEngine.h"

#include <QHash>
#include <QSet>
#include <QString>

#include <algorithm>

namespace ProjectVault
{
namespace
{
// A rotation falling due within this many days (inclusive) is reported as soon.
const int SoonWindowDays = 14;

QDate isoDate(const QString& value)
{
    return QDate::fromString(value, Qt::ISODate);
}

bool isOtpSeed(const CatalogRecord& record)
{
    return record.type.compare(QStringLiteral("OTP seed"), Qt::CaseInsensitive) == 0;
}
} // namespace

QDate nextDue(const CatalogRecord& record)
{
    if (record.rotationDays > 0) {
        // Same fallback as the inspector header: `rotated`, else the newest history entry.
        QDate rotated = isoDate(record.rotated);
        if (!rotated.isValid() && !record.history.isEmpty()) {
            rotated = isoDate(record.history.first());
        }
        if (rotated.isValid()) {
            return rotated.addDays(record.rotationDays);
        }
    }
    return isoDate(record.due);
}

QVector<Finding> auditRecords(const QVector<CatalogRecord>& records, const QDate& today,
                              const QVector<QVector<QUuid>>& reusedGroups)
{
    QVector<Finding> findings;

    for (const CatalogRecord& record : records) {
        if (record.isAccount) {
            const bool hasOtpSeed = std::any_of(records.cbegin(), records.cend(), [&record](const CatalogRecord& other) {
                // A seed record without a stored value is not working 2FA.
                return isOtpSeed(other) && other.linkedId == record.id && other.hasPayload;
            });
            if (!hasOtpSeed) {
                findings.append({record.id, FindingKind::NoTwoFactor, 0});
            }
            continue;
        }

        const QDate due = nextDue(record);
        if (!due.isValid()) {
            continue;
        }
        const int remaining = static_cast<int>(today.daysTo(due));
        if (remaining <= 0) {
            findings.append({record.id, FindingKind::RotationOverdue, -remaining});
        } else if (remaining <= SoonWindowDays) {
            findings.append({record.id, FindingKind::RotationSoon, remaining});
        }
    }

    // A record reused across several groups still gets a single Reused finding, naming every other record once.
    QVector<QUuid> order;
    QHash<QUuid, QVector<QUuid>> others;
    for (const QVector<QUuid>& group : reusedGroups) {
        QVector<QUuid> unique;
        for (const QUuid& id : group) {
            if (!id.isNull() && !unique.contains(id)) {
                unique.append(id);
            }
        }
        if (unique.size() < 2) {
            continue;
        }
        for (const QUuid& id : unique) {
            if (!others.contains(id)) {
                order.append(id);
            }
            auto& names = others[id];
            for (const QUuid& other : unique) {
                if (other != id && !names.contains(other)) {
                    names.append(other);
                }
            }
        }
    }
    for (const QUuid& id : order) {
        findings.append({id, FindingKind::Reused, 0, others.value(id)});
    }

    return findings;
}

int healthScore(const QVector<CatalogRecord>& records, const QVector<Finding>& findings)
{
    if (records.isEmpty()) {
        return 100;
    }

    QSet<QUuid> flagged;
    for (const Finding& finding : findings) {
        flagged.insert(finding.record);
    }

    int clean = 0;
    for (const CatalogRecord& record : records) {
        if (!flagged.contains(record.id)) {
            ++clean;
        }
    }
    const int score = qRound(100.0 * clean / records.size());
    // Rounding must not hide a finding: 100 is reserved for a catalog with none.
    return (!findings.isEmpty() && score > 99) ? 99 : score;
}
} // namespace ProjectVault
