/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/AuditEngine.h"

#include <QDate>
#include <QStringList>
#include <QUuid>

#include <cstdlib>

using namespace ProjectVault;

namespace
{
void require(bool condition, const char* context)
{
    if (!condition) {
        qCritical("Audit regression: %s", context);
        std::exit(1);
    }
}

const QDate Today(2026, 12, 18);

CatalogRecord secret(const QString& name, int rotationDays, const QString& rotated, const QString& due = QString())
{
    CatalogRecord record;
    record.id = QUuid::createUuid();
    record.name = name;
    record.type = QStringLiteral("API key");
    record.rotationDays = rotationDays;
    record.rotated = rotated;
    record.due = due;
    return record;
}

CatalogRecord account(const QString& name)
{
    CatalogRecord record;
    record.id = QUuid::createUuid();
    record.name = name;
    record.type = QStringLiteral("Password");
    record.isAccount = true;
    return record;
}

CatalogRecord otpSeed(const QUuid& linkedId)
{
    CatalogRecord record;
    record.id = QUuid::createUuid();
    record.name = QStringLiteral("OTP");
    record.type = QStringLiteral("OTP seed");
    record.linkedId = linkedId;
    record.hasPayload = true;
    return record;
}

QString isoDaysFromToday(int offset)
{
    return Today.addDays(offset).toString(Qt::ISODate);
}

int countKind(const QVector<Finding>& findings, FindingKind kind)
{
    int count = 0;
    for (const auto& finding : findings) {
        if (finding.kind == kind) {
            ++count;
        }
    }
    return count;
}
} // namespace

int main()
{
    // nextDue: rotated + rotationDays wins; legacy due is the fallback; otherwise invalid.
    {
        require(nextDue(secret(QStringLiteral("a"), 90, isoDaysFromToday(-10))) == Today.addDays(80), "rotated plus days");
        require(nextDue(secret(QStringLiteral("b"), 0, isoDaysFromToday(-10), isoDaysFromToday(5))) == Today.addDays(5),
                "legacy due used when no rotation interval");
        require(nextDue(secret(QStringLiteral("c"), 0, isoDaysFromToday(-10))).isValid() == false,
                "no interval and no legacy due is invalid");
        require(nextDue(secret(QStringLiteral("d"), 30, QStringLiteral("not a date"), isoDaysFromToday(7)))
                    == Today.addDays(7),
                "invalid rotated falls back to legacy due");
        {
            // No `rotated`: the newest history entry is the rotation date, as in the inspector header.
            auto record = secret(QStringLiteral("e"), 30, QString());
            record.history = {isoDaysFromToday(-4), isoDaysFromToday(-60)};
            require(nextDue(record) == Today.addDays(26), "history.first() used when rotated is empty");
            record.rotated = isoDaysFromToday(-10);
            require(nextDue(record) == Today.addDays(20), "rotated wins over history");
        }
    }

    // Due today is overdue with zero days past due.
    {
        const auto findings = auditRecords({secret(QStringLiteral("today"), 90, isoDaysFromToday(-90))}, Today);
        require(findings.size() == 1, "due today yields one finding");
        require(findings[0].kind == FindingKind::RotationOverdue, "due today = overdue");
        require(findings[0].days == 0, "overdue days counts days past due");
    }

    // Overdue by several days reports days past due.
    {
        const auto findings = auditRecords({secret(QStringLiteral("late"), 90, isoDaysFromToday(-93))}, Today);
        require(findings.size() == 1 && findings[0].kind == FindingKind::RotationOverdue && findings[0].days == 3,
                "overdue by 3 days");
    }

    // 14 days ahead is soon, with days remaining.
    {
        const auto findings = auditRecords({secret(QStringLiteral("soon"), 90, isoDaysFromToday(-76))}, Today);
        require(findings.size() == 1, "14 days ahead yields one finding");
        require(findings[0].kind == FindingKind::RotationSoon, "14 days ahead = soon");
        require(findings[0].days == 14, "soon days = days remaining");
    }

    // 15 days ahead is not flagged.
    {
        const auto findings = auditRecords({secret(QStringLiteral("later"), 90, isoDaysFromToday(-75))}, Today);
        require(findings.isEmpty(), "15 days ahead = none");
    }

    // rotationDays 0 with no legacy due produces no rotation finding.
    {
        const auto findings = auditRecords({secret(QStringLiteral("never"), 0, isoDaysFromToday(-500))}, Today);
        require(findings.isEmpty(), "rotationDays 0 = none");
    }

    // Accounts are never subject to rotation findings.
    {
        CatalogRecord login = account(QStringLiteral("login"));
        login.rotationDays = 30;
        login.rotated = isoDaysFromToday(-60);
        const auto findings = auditRecords({login}, Today);
        require(countKind(findings, FindingKind::RotationOverdue) == 0 && countKind(findings, FindingKind::RotationSoon) == 0,
                "accounts skip rotation");
    }

    // Account without a linked OTP seed is NoTwoFactor; with one it is not.
    {
        const CatalogRecord lonely = account(QStringLiteral("lonely"));
        const auto findings = auditRecords({lonely}, Today);
        require(findings.size() == 1 && findings[0].kind == FindingKind::NoTwoFactor && findings[0].record == lonely.id,
                "account without OTP = NoTwoFactor");

        const CatalogRecord covered = account(QStringLiteral("covered"));
        const auto covered_findings = auditRecords({covered, otpSeed(covered.id)}, Today);
        require(countKind(covered_findings, FindingKind::NoTwoFactor) == 0, "account with linked OTP is clean");

        // A linked seed record with no stored value is not 2FA.
        const CatalogRecord empty = account(QStringLiteral("empty seed"));
        CatalogRecord emptySeed = otpSeed(empty.id);
        emptySeed.hasPayload = false;
        const auto empty_findings = auditRecords({empty, emptySeed}, Today);
        require(countKind(empty_findings, FindingKind::NoTwoFactor) == 1, "seed without a value = NoTwoFactor");
    }

    // Only accounts get NoTwoFactor: a plain secret without an OTP seed does not.
    {
        const auto findings = auditRecords({secret(QStringLiteral("plain"), 0, QString())}, Today);
        require(countKind(findings, FindingKind::NoTwoFactor) == 0, "secrets never NoTwoFactor");
    }

    // Reused group of 2 yields one Reused finding per record, days 0.
    {
        const CatalogRecord first = secret(QStringLiteral("first"), 0, QString());
        const CatalogRecord second = secret(QStringLiteral("second"), 0, QString());
        const QVector<QVector<QUuid>> groups{{first.id, second.id}};
        const auto findings = auditRecords({first, second}, Today, groups);
        require(countKind(findings, FindingKind::Reused) == 2, "reused group of 2 yields 2 findings");
        require(findings.size() == 2 && findings[0].days == 0 && findings[1].days == 0, "reused days 0");
        require(findings[0].others == QVector<QUuid>{second.id} && findings[1].others == QVector<QUuid>{first.id},
                "a Reused finding names the other records of its group");
    }

    // A group of one (or a duplicated id) is not reuse; a record in two groups gets one finding naming both others.
    {
        const CatalogRecord a = secret(QStringLiteral("a"), 0, QString());
        const CatalogRecord b = secret(QStringLiteral("b"), 0, QString());
        const CatalogRecord c = secret(QStringLiteral("c"), 0, QString());
        require(auditRecords({a}, Today, {{a.id}, {a.id, a.id}}).isEmpty(), "single-member group is not reuse");
        const auto findings = auditRecords({a, b, c}, Today, {{a.id, b.id}, {a.id, c.id}});
        require(countKind(findings, FindingKind::Reused) == 3, "three records reused");
        require(findings[0].record == a.id && findings[0].others == QVector<QUuid>({b.id, c.id}),
                "record in two groups names every other record once");
    }

    // Health score: 3 of 4 records without any finding = 75.
    {
        QVector<CatalogRecord> records;
        for (int i = 0; i < 4; ++i) {
            records.append(secret(QStringLiteral("r%1").arg(i), 0, QString()));
        }
        const QVector<Finding> findings{{records[0].id, FindingKind::Reused, 0}};
        require(healthScore(records, findings) == 75, "3 of 4 clean = 75");
        require(healthScore(records, {}) == 100, "no findings = 100");
        require(healthScore({}, {}) == 100, "empty = 100");

        // A record with several findings counts once.
        const QVector<Finding> multi{{records[0].id, FindingKind::Reused, 0},
                                     {records[0].id, FindingKind::RotationSoon, 3}};
        require(healthScore(records, multi) == 75, "several findings on one record count once");
    }

    // One finding among 200 records rounds to 100 but must report 99.
    {
        QVector<CatalogRecord> records;
        for (int i = 0; i < 200; ++i) {
            records.append(secret(QStringLiteral("r%1").arg(i), 0, QString()));
        }
        const QVector<Finding> findings{{records[0].id, FindingKind::Reused, 0}};
        require(healthScore(records, findings) == 99, "199 of 200 clean = 99, never 100 with a finding");
        require(healthScore(records, {}) == 100, "200 of 200 clean = 100");
    }
    return 0;
}
