/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_UPDATEINSTALLER_H
#define PROJECTVAULT_UPDATEINSTALLER_H

#include "UpdateCore.h"

#include <QStringList>

#include <memory>

namespace ProjectVault
{
// A downloaded installer on disk, held open so it cannot be written, replaced or renamed between the check and
// the launch. Its bytes are checked against the signed manifest through that same handle.
class StagedInstaller
{
public:
    // Writes into a new directory under baseDirectory. Null and `error` set when anything does not match.
    static std::unique_ptr<StagedInstaller> create(const QByteArray& bytes,
                                                   const Update::Manifest& manifest,
                                                   const QString& baseDirectory,
                                                   QString& error);
    // Removes installers left by earlier updates. A file still in use stays.
    static void removeStale(const QString& baseDirectory);

    ~StagedInstaller();
    StagedInstaller(const StagedInstaller&) = delete;
    StagedInstaller& operator=(const StagedInstaller&) = delete;

    QString path() const;
    // Checks the file again, then starts it. The handle stays open until this object is destroyed.
    bool launch(QString& error, const QStringList& arguments = {}) const;

private:
    StagedInstaller(QString path, Update::Manifest manifest, void* handle);
    bool matches() const;

    QString m_path;
    Update::Manifest m_manifest;
    void* m_handle = nullptr;
};
} // namespace ProjectVault

#endif
