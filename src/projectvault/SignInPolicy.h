/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_SIGNINPOLICY_H
#define PROJECTVAULT_SIGNINPOLICY_H

#include <QJsonObject>
#include <QSet>

namespace ProjectVault
{
// What an action asks for besides the master key, which is always required.
// A new factor (the spoken phrase) is one entry here, one in AllFactors, one column title on the Settings page
// and one check in ProjectVaultWidget::requireFactors.
enum class Factor
{
    Hello,
    Authenticator
};
inline constexpr Factor AllFactors[] = {Factor::Hello, Factor::Authenticator};

// The rows of the grid. Audit follows Reveal; saving a backup follows Export.
enum class GatedAction
{
    Unlock,
    Reveal,
    Export
};
inline constexpr GatedAction AllGatedActions[] = {GatedAction::Unlock, GatedAction::Reveal, GatedAction::Export};

// Stable names, used in the stored policy and in widget object names.
const char* factorName(Factor factor);
const char* actionName(GatedAction action);

// The policy holds only what the user saved; a missing entry is the behaviour from before the grid existed: an
// enrolled authenticator guards reveal and export, and nothing else is asked. Windows Hello on Unlock is not stored
// here: it is part of the encryption key.
bool factorRequired(const QJsonObject& policy, GatedAction action, Factor factor, bool authenticatorEnrolled);
QJsonObject withFactor(const QJsonObject& policy, GatedAction action, Factor factor, bool required);
QJsonObject withoutFactor(QJsonObject policy, Factor factor);
// Only the factors saved on the Export row: until a choice is saved, backups ask for the master key alone.
QSet<Factor> backupFactors(const QJsonObject& policy);
// Every factor ticked on any row: what changing the requirements asks for.
QSet<Factor> strictestFactors(const QJsonObject& policy, bool authenticatorEnrolled);
} // namespace ProjectVault

#endif
