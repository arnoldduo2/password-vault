/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "UpdateInstaller.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QRandomGenerator>

#include <windows.h>

namespace ProjectVault
{
namespace
{
QString text(const char* source)
{
    return QCoreApplication::translate("Update", source);
}

const wchar_t* wide(const QString& value)
{
    return reinterpret_cast<const wchar_t*>(value.utf16());
}

// Where a handle really points, after every junction and link; empty when Windows cannot say.
QString finalPath(HANDLE handle)
{
    wchar_t buffer[32768];
    const auto length = GetFinalPathNameByHandleW(handle, buffer, 32768, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (length == 0 || length >= 32768) {
        return {};
    }
    auto path = QString::fromWCharArray(buffer, static_cast<int>(length));
    if (path.startsWith(QStringLiteral("\\\\?\\UNC\\"))) {
        return QStringLiteral("\\\\") + path.mid(8);
    }
    return path.startsWith(QStringLiteral("\\\\?\\")) ? path.mid(4) : path;
}

QString canonicalDirectory(const QString& directory)
{
    const auto handle = CreateFileW(wide(QDir::toNativeSeparators(directory)),
                                    0,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    nullptr,
                                    OPEN_EXISTING,
                                    FILE_FLAG_BACKUP_SEMANTICS,
                                    nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return {};
    }
    const auto path = finalPath(handle);
    CloseHandle(handle);
    return path;
}

bool writeNewFile(const QString& path, const QByteArray& bytes)
{
    const auto file = CreateFileW(wide(path), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    const bool ok = WriteFile(file, bytes.constData(), static_cast<DWORD>(bytes.size()), &written, nullptr)
                    && written == static_cast<DWORD>(bytes.size()) && FlushFileBuffers(file);
    CloseHandle(file);
    return ok;
}
} // namespace

std::unique_ptr<StagedInstaller> StagedInstaller::create(const QByteArray& bytes,
                                                         const Update::Manifest& manifest,
                                                         const QString& baseDirectory,
                                                         QString& error)
{
    if (!Update::matchesManifest(bytes, manifest) || manifest.installer != Update::installerName(manifest.version)) {
        error = text("The downloaded installer does not match the signed release.");
        return nullptr;
    }
    const QDir base(baseDirectory);
    const auto folder = QString::number(QRandomGenerator::system()->generate64(), 16);
    if (!QDir().mkpath(baseDirectory) || !base.mkdir(folder)) {
        error = text("Could not create a folder for the download.");
        return nullptr;
    }
    const auto path = QDir::toNativeSeparators(base.absoluteFilePath(folder + QLatin1Char('/') + manifest.installer));
    const auto discard = [&] {
        DeleteFileW(wide(path));
        base.rmdir(folder);
    };
    if (!writeNewFile(path, bytes)) {
        discard();
        error = text("Could not save the downloaded installer.");
        return nullptr;
    }
    auto staged = adopt(baseDirectory, folder, manifest, error);
    if (!staged) {
        discard();
    }
    return staged;
}

std::unique_ptr<StagedInstaller> StagedInstaller::adopt(const QString& baseDirectory,
                                                        const QString& folder,
                                                        const Update::Manifest& manifest,
                                                        QString& error)
{
    const auto base = canonicalDirectory(baseDirectory);
    const auto path = QDir::toNativeSeparators(
        QDir(baseDirectory).absoluteFilePath(folder + QLatin1Char('/') + manifest.installer));
    // Sharing only reading blocks writing, deleting and renaming for as long as the handle lives.
    const auto handle = CreateFileW(wide(path),
                                    GENERIC_READ,
                                    FILE_SHARE_READ,
                                    nullptr,
                                    OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                                    nullptr);
    if (base.isEmpty() || handle == INVALID_HANDLE_VALUE) {
        if (handle != INVALID_HANDLE_VALUE) {
            CloseHandle(handle);
        }
        error = text("Could not open the downloaded installer.");
        return nullptr;
    }
    // A folder swapped for a junction would let the path be pointed elsewhere after the check. The open file
    // must be exactly where it was put, and that resolved path is what gets launched.
    const auto resolved = finalPath(handle);
    const auto expected = QDir::toNativeSeparators(
        QDir(QDir::fromNativeSeparators(base)).filePath(folder + QLatin1Char('/') + manifest.installer));
    if (resolved.compare(expected, Qt::CaseInsensitive) != 0) {
        CloseHandle(handle);
        error = text("The download folder was redirected, so the installer was not used.");
        return nullptr;
    }
    std::unique_ptr<StagedInstaller> staged(new StagedInstaller(resolved, manifest, handle));
    // Read back through the guard: whatever happened between writing and opening is caught here.
    if (!staged->matches()) {
        error = text("The downloaded installer does not match the signed release.");
        return nullptr;
    }
    return staged;
}

void StagedInstaller::removeStale(const QString& baseDirectory)
{
    const QDir base(baseDirectory);
    const auto folders = base.entryList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks);
    for (const auto& name : folders) {
        QDir folder(base.absoluteFilePath(name));
        const auto files = folder.entryList({QStringLiteral("Vaultwerk-*-setup.exe")}, QDir::Files);
        for (const auto& file : files) {
            folder.remove(file);
        }
        base.rmdir(name);
    }
}

StagedInstaller::StagedInstaller(QString path, Update::Manifest manifest, void* handle)
    : m_path(std::move(path))
    , m_manifest(std::move(manifest))
    , m_handle(handle)
{
}

StagedInstaller::~StagedInstaller()
{
    CloseHandle(m_handle);
}

QString StagedInstaller::path() const
{
    return QDir::fromNativeSeparators(m_path);
}

bool StagedInstaller::matches() const
{
    BY_HANDLE_FILE_INFORMATION information{};
    LARGE_INTEGER start{};
    if (!GetFileInformationByHandle(m_handle, &information)
        || (information.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
        || !SetFilePointerEx(m_handle, start, nullptr, FILE_BEGIN)) {
        return false;
    }
    QCryptographicHash hash(QCryptographicHash::Sha256);
    QByteArray block(64 * 1024, Qt::Uninitialized);
    qint64 total = 0;
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(m_handle, block.data(), static_cast<DWORD>(block.size()), &read, nullptr)) {
            return false;
        }
        if (read == 0) {
            break;
        }
        total += read;
        hash.addData(QByteArrayView(block.constData(), read));
    }
    return total == m_manifest.size && hash.result() == m_manifest.sha256;
}

bool StagedInstaller::launch(QString& error, const QStringList& arguments) const
{
    if (!matches()) {
        error = text("The downloaded installer changed and was not started.");
        return false;
    }
    // Arguments are the program's own constants, never remote data.
    auto command = QLatin1Char('"') + m_path + QLatin1Char('"');
    for (const auto& argument : arguments) {
        command += QLatin1Char(' ') + argument;
    }
    auto buffer = command.toStdWString();
    const auto folder = m_path.left(m_path.lastIndexOf(QLatin1Char('\\')));
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(wide(m_path), buffer.data(), nullptr, nullptr, FALSE, 0, nullptr, wide(folder), &startup,
                        &process)) {
        error = text("Windows could not start the installer (error %1).").arg(GetLastError());
        return false;
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return true;
}
} // namespace ProjectVault
