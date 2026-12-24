/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_RECORDDIALOG_H
#define PROJECTVAULT_RECORDDIALOG_H

#include "CatalogStore.h"
#include "Navigation.h"
#include "PaymentData.h"

#include <QDate>
#include <QString>
#include <QStringList>

#include <optional>

class QWidget;

namespace ProjectVault
{
// What the add/edit dialog returns. `record` holds the metadata only; the secret material travels in
// `value` (typed, pasted or imported text), `otpSeed` and `codes` (an account's new 2FA seed and recovery codes)
// or `filePath` (a non-text file to store as a file). The caller stores them and then calls wipeDraft().
struct RecordDraft
{
    CatalogRecord record;
    QString value;
    QString otpSeed;
    QString codes;
    QString filePath;
    // Existing records to link to this account; null when that choice was not made.
    QUuid seedToLink;
    QUuid codesToLink;
    // The imported file's name, when the value or file came from "Import file". Stored with the value.
    QString originalName;
    // What was typed or cleared in a payment item's fields. The controller merges it with the stored value.
    PaymentChange payment;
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

// A record offered in a picker. The label adds the username and tells records with the same name apart.
struct LinkOption
{
    QString label;
    QUuid id;
};
QVector<LinkOption> loginOptions(const QVector<CatalogRecord>& records);
// The seeds or recovery codes that do not belong to a login yet.
QVector<LinkOption> unlinkedOptions(const QVector<CatalogRecord>& records, LinkKind kind);
// The name given to a seed or recovery codes created for `login`.
QString linkedName(LinkKind kind, const CatalogRecord& login);
// True when a value typed for `login` cannot go into this linked seed: it opens with its own password or holds a file.
bool seedValueLocked(const CatalogRecord& seed);

// The account / developer secret dialog. `existing` is null for a new record, which is then preset from
// `context` (Logins opens the account form; a project, app or category presets its tag or type).
// `knownProjects` and `knownApps` fill the tag pickers; new names may be typed. `environments` fills the
// environment choices. In sample mode the value section is hidden. Returns nothing when cancelled.
// The value editor keeps no undo history and is cleared when the dialog closes; only the returned draft
// holds the secret. `focusField` (an object name such as "recordValue" or "recordOtpSeed") picks the field that
// has focus when the dialog opens; the name field otherwise. `records` are the catalog's records, offered as links:
// seeds and recovery codes for an account, logins for a seed or recovery codes. `linkItem` (an unlinked seed or
// recovery codes record) starts out chosen for a new account.
std::optional<RecordDraft> editRecord(QWidget* parent,
                                      const CatalogRecord* existing,
                                      const NavSelection& context,
                                      const QStringList& knownProjects,
                                      const QStringList& knownApps,
                                      const QStringList& environments = {},
                                      bool sample = false,
                                      const QString& focusField = {},
                                      const QVector<CatalogRecord>& records = {},
                                      const QUuid& linkItem = {});
} // namespace ProjectVault

#endif
