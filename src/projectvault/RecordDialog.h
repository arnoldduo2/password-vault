/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_RECORDDIALOG_H
#define PROJECTVAULT_RECORDDIALOG_H

#include "CatalogStore.h"
#include "Navigation.h"

#include <QDate>
#include <QString>
#include <QStringList>

#include <optional>

class QWidget;

namespace ProjectVault
{
// What the add/edit dialog returns. `record` holds the metadata only; the secret material travels in
// `value` (typed, pasted or imported text), `otpSeed` (an account's optional 2FA seed) or `filePath` (a
// non-text file to store as a file). The caller stores them and then calls wipeDraft().
struct RecordDraft
{
    CatalogRecord record;
    QString value;
    QString otpSeed;
    QString filePath;
};

// Overwrites the draft's secret strings in place and clears them.
void wipeDraft(RecordDraft& draft);

// True when `text` parses as JSON. Otherwise false, with `line` set to the 1-based line of the first error.
bool validateJson(const QString& text, int& line);

// Records a value save on `today`: sets `rotated` and puts today first in `history` (newest first, at most 20,
// one entry per day).
void markRotated(CatalogRecord& record, const QDate& today);

// The account / developer secret dialog. `existing` is null for a new record, which is then preset from
// `context` (Logins opens the account form; a project, app or category presets its tag or type).
// `knownProjects` and `knownApps` fill the tag pickers; new names may be typed. `environments` fills the
// environment choices. In sample mode the value section is hidden. Returns nothing when cancelled.
// The value editor keeps no undo history and is cleared when the dialog closes; only the returned draft
// holds the secret.
std::optional<RecordDraft> editRecord(QWidget* parent,
                                      const CatalogRecord* existing,
                                      const NavSelection& context,
                                      const QStringList& knownProjects,
                                      const QStringList& knownApps,
                                      const QStringList& environments = {},
                                      bool sample = false);
} // namespace ProjectVault

#endif
