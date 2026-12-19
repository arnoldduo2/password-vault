/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "SignInPolicy.h"

namespace ProjectVault
{
const char* factorName(Factor factor)
{
    switch (factor) {
    case Factor::Hello:
        return "hello";
    case Factor::Authenticator:
        return "authenticator";
    }
    return "";
}

const char* actionName(GatedAction action)
{
    switch (action) {
    case GatedAction::Unlock:
        return "unlock";
    case GatedAction::Reveal:
        return "reveal";
    case GatedAction::Export:
        return "export";
    }
    return "";
}

bool factorRequired(const QJsonObject& policy, GatedAction action, Factor factor, bool authenticatorEnrolled)
{
    const auto stored = policy.value(QLatin1String(actionName(action))).toObject().value(QLatin1String(factorName(factor)));
    if (stored.isBool()) {
        // A code cannot be asked for before an authenticator exists.
        return stored.toBool() && (factor != Factor::Authenticator || authenticatorEnrolled);
    }
    return factor == Factor::Authenticator && action != GatedAction::Unlock && authenticatorEnrolled;
}

QJsonObject withFactor(const QJsonObject& policy, GatedAction action, Factor factor, bool required)
{
    auto next = policy;
    auto row = next.value(QLatin1String(actionName(action))).toObject();
    row.insert(QLatin1String(factorName(factor)), required);
    next.insert(QLatin1String(actionName(action)), row);
    return next;
}

QJsonObject withoutFactor(QJsonObject policy, Factor factor)
{
    for (const auto action : AllGatedActions) {
        auto row = policy.value(QLatin1String(actionName(action))).toObject();
        if (!row.contains(QLatin1String(factorName(factor)))) {
            continue;
        }
        row.remove(QLatin1String(factorName(factor)));
        policy.insert(QLatin1String(actionName(action)), row);
    }
    return policy;
}

QSet<Factor> backupFactors(const QJsonObject& policy)
{
    const auto row = policy.value(QLatin1String(actionName(GatedAction::Export))).toObject();
    QSet<Factor> factors;
    for (const auto factor : AllFactors) {
        if (row.value(QLatin1String(factorName(factor))).toBool()) {
            factors.insert(factor);
        }
    }
    return factors;
}

QSet<Factor> strictestFactors(const QJsonObject& policy, bool authenticatorEnrolled)
{
    QSet<Factor> factors;
    for (const auto action : AllGatedActions) {
        for (const auto factor : AllFactors) {
            if (factorRequired(policy, action, factor, authenticatorEnrolled)) {
                factors.insert(factor);
            }
        }
    }
    return factors;
}
} // namespace ProjectVault
