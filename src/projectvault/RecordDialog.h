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
    // The imported file's name, when the value or file came from "Import file". Stored with the value.
    QString originalName;
};

// How an imported file is kept: Text (one value for the editor, in `text`; the caller wipes it), File (stored
// byte-exact as a file) or Refused (`message` says why). Text needs a text extension (.json, .env, .pem ...),
// valid UTF-8 and no CR or NUL byte, since the editor turns CRLF into LF. A record that already holds a file
// takes only files; one that holds text takes only text. Limit 16 MiB.
struct ImportedFile
{
    enum class Kind
    {
        Text,
        File,
        Refused
    };
    Kind kind = Kind::Refused;
    QString text;
    QString message;
};
ImportedFile readImportFile(const QString& path, bool recordHoldsFile, bool recordHoldsText);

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
// holds the secret. `focusField` (an object name such as "recordValue" or "recordOtpSeed") picks the field that
// has focus when the dialog opens; the name field otherwise. With `codesFor` (an account, and no `existing`) the
// dialog creates that account's recovery codes: linked to it, with name, service and username filled in.
std::optional<RecordDraft> editRecord(QWidget* parent,
                                      const CatalogRecord* existing,
                                      const NavSelection& context,
                                      const QStringList& knownProjects,
                                      const QStringList& knownApps,
                                      const QStringList& environments = {},
                                      bool sample = false,
                                      const QString& focusField = {},
                                      const CatalogRecord* codesFor = nullptr);
} // namespace ProjectVault

#endif
