/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

// vaultwerk-release: the owner's tool for the update signing key. It is not shipped with the application.
//   info
//   keygen --out <key file> --header <UpdatePublicKey.h> [--replace-key]
//   sign --key <key file> --installer <setup.exe> --notes <text file> --out <directory>
// The passphrase is only read from a console, with the echo off; it is never an argument, a variable of the
// environment or a pipe.
#include "UpdateCore.h"
#include "UpdatePublicKey.h"
#include "UpdateSigning.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QTextStream>

#include <windows.h>

using namespace ProjectVault;
using namespace ProjectVault::Update;

namespace
{
QTextStream out(stdout);
QTextStream err(stderr);

int fail(const QString& message)
{
    err << message << Qt::endl;
    return 1;
}

bool readPassphrase(const QString& prompt, QByteArray& passphrase)
{
    const auto input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    if (!GetConsoleMode(input, &mode)) {
        return false;
    }
    out << prompt << Qt::flush;
    SetConsoleMode(input, (mode & ~ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    wchar_t buffer[512] = {};
    DWORD read = 0;
    const bool ok = ReadConsoleW(input, buffer, 511, &read, nullptr);
    SetConsoleMode(input, mode);
    out << Qt::endl;
    while (read > 0 && (buffer[read - 1] == L'\r' || buffer[read - 1] == L'\n')) {
        --read;
    }
    auto text = QString::fromWCharArray(buffer, static_cast<int>(read));
    passphrase = text.toUtf8();
    text.fill(QChar(0));
    SecureZeroMemory(buffer, sizeof(buffer));
    return ok;
}

bool readFile(const QString& path, qint64 maxBytes, QByteArray& bytes)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > maxBytes) {
        return false;
    }
    bytes = file.readAll();
    return true;
}

bool writeFile(const QString& path, const QByteArray& bytes)
{
    QSaveFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(bytes) == bytes.size() && file.commit();
}

// The working tree a file would be in, or empty. A private key there is one "git add ." away from being public.
QString repositoryOf(const QString& path)
{
    auto folder = QFileInfo(path).absolutePath();
    for (;;) {
        if (QFileInfo::exists(folder + QStringLiteral("/.git"))) {
            return folder;
        }
        const auto parent = QFileInfo(folder).absolutePath();
        if (parent == folder) {
            return {};
        }
        folder = parent;
    }
}

int keygen(const QHash<QString, QString>& options, bool replace)
{
    const auto keyPath = options.value(QStringLiteral("--out"));
    const auto headerPath = options.value(QStringLiteral("--header"));
    if (keyPath.isEmpty() || headerPath.isEmpty()) {
        return fail(QStringLiteral("keygen needs --out <key file> and --header <UpdatePublicKey.h>."));
    }
    if (QFile::exists(keyPath)) {
        return fail(QStringLiteral("%1 already exists. It is never overwritten.").arg(keyPath));
    }
    const auto keyRepository = repositoryOf(keyPath);
    if (!keyRepository.isEmpty() && keyRepository.compare(repositoryOf(headerPath), Qt::CaseInsensitive) == 0) {
        return fail(QStringLiteral("Keep the private key outside the Vaultwerk repository."));
    }
    QByteArray header;
    if (!readFile(headerPath, 64 * 1024, header)) {
        return fail(QStringLiteral("Cannot read %1.").arg(headerPath));
    }
    if (!header.contains("UpdatePublicKeyHex[] = \"\";") && !replace) {
        return fail(QStringLiteral("A public key is already set. Replacing it strands every installed copy; "
                                   "pass --replace-key if you mean it."));
    }
    QByteArray passphrase;
    QByteArray again;
    if (!readPassphrase(QStringLiteral("New passphrase (at least %1 characters): ").arg(MinPassphraseChars), passphrase)
        || !readPassphrase(QStringLiteral("Type it again: "), again)) {
        return fail(QStringLiteral("Run this in a console window; the passphrase cannot be piped in."));
    }
    if (passphrase != again) {
        return fail(QStringLiteral("The passphrases differ."));
    }
    QString error;
    const auto key = generateSigningKey(passphrase, error);
    passphrase.fill('\0');
    again.fill('\0');
    if (!key) {
        return fail(error);
    }
    // Some people keep their home folder in Git, and then every default place is inside it. An ignore file beside
    // the key keeps "git add" from picking it up; an existing one is left alone.
    if (!keyRepository.isEmpty()) {
        const auto folder = QFileInfo(keyPath).absolutePath();
        const auto ignore = folder + QStringLiteral("/.gitignore");
        const bool added = !QFile::exists(ignore) && QDir().mkpath(folder) && writeFile(ignore, "*.vwkey\n");
        err << "Note: " << QDir::toNativeSeparators(keyPath) << " is inside the Git repository at "
            << QDir::toNativeSeparators(keyRepository) << ". "
            << (added ? "A .gitignore for *.vwkey was written beside the key."
                      : "Check that it ignores *.vwkey.")
            << " Never commit the key." << Qt::endl;
    }
    if (!QDir().mkpath(QFileInfo(keyPath).absolutePath()) || !writeFile(keyPath, key->encryptedPem)) {
        return fail(QStringLiteral("Could not write %1.").arg(keyPath));
    }
    if (!writeFile(headerPath, publicKeyHeader(key->publicKey))) {
        return fail(QStringLiteral("Could not write %1. Delete the new key file and try again.").arg(headerPath));
    }
    out << "Private key (encrypted): " << QDir::toNativeSeparators(keyPath) << Qt::endl;
    out << "Public key: " << key->publicKey.toHex() << Qt::endl;
    out << "Written into " << QDir::toNativeSeparators(headerPath) << Qt::endl;
    out << "Now: back up the key file and passphrase, rebuild, and commit the header." << Qt::endl;
    return 0;
}

int sign(const QHash<QString, QString>& options)
{
    const auto keyPath = options.value(QStringLiteral("--key"));
    const auto installerPath = options.value(QStringLiteral("--installer"));
    const auto notesPath = options.value(QStringLiteral("--notes"));
    const auto outPath = options.value(QStringLiteral("--out"));
    if (keyPath.isEmpty() || installerPath.isEmpty() || notesPath.isEmpty() || outPath.isEmpty()) {
        return fail(QStringLiteral("sign needs --key, --installer, --notes and --out."));
    }
    const auto publicKey = QByteArray::fromHex(UpdatePublicKeyHex);
    if (publicKey.size() != PublicKeyBytes) {
        return fail(QStringLiteral("No public key is compiled in. Run keygen, rebuild, then sign."));
    }
    // The version is the one this build carries, so a manifest can never promise a version the app does not report.
    const auto version = QStringLiteral(VAULTWERK_VERSION);
    if (QFileInfo(installerPath).fileName() != installerName(version)) {
        return fail(QStringLiteral("This build is %1: expected %2.").arg(version, installerName(version)));
    }
    QByteArray installer;
    if (!readFile(installerPath, MaxInstallerBytes, installer) || installer.isEmpty()) {
        return fail(QStringLiteral("Cannot read the installer, or it is over the size limit."));
    }
    QByteArray notes;
    if (!readFile(notesPath, MaxNotesChars, notes) || notes.isEmpty()) {
        return fail(QStringLiteral("Cannot read the release notes, or they are empty or too long."));
    }
    const Manifest manifest{version,
                            installerName(version),
                            installer.size(),
                            QCryptographicHash::hash(installer, QCryptographicHash::Sha256),
                            QString::fromUtf8(notes).trimmed()};
    const auto bytes = buildManifest(manifest);
    QByteArray encrypted;
    if (!readFile(keyPath, 64 * 1024, encrypted)) {
        return fail(QStringLiteral("Cannot read the key file."));
    }
    QByteArray passphrase;
    if (!readPassphrase(QStringLiteral("Passphrase for the signing key: "), passphrase)) {
        return fail(QStringLiteral("Run this in a console window; the passphrase cannot be piped in."));
    }
    QString error;
    const auto signature = signWithKey(encrypted, passphrase, bytes, error);
    passphrase.fill('\0');
    if (!signature) {
        return fail(error);
    }
    if (signature->publicKey != publicKey) {
        return fail(QStringLiteral("This key is not the one compiled into the app. Installed copies would refuse it."));
    }
    // The same check the application runs.
    if (!verifyRelease(bytes, signature->signature, publicKey, QStringLiteral("0.0.0"), error)) {
        return fail(error);
    }
    const QDir folder(outPath);
    if (!QDir().mkpath(outPath) || !writeFile(folder.filePath(ManifestName), bytes)
        || !writeFile(folder.filePath(SignatureName), signature->signature)) {
        return fail(QStringLiteral("Could not write the manifest."));
    }
    out << "Signed " << version << ": " << QDir::toNativeSeparators(folder.filePath(ManifestName)) << " and "
        << SignatureName << Qt::endl;
    return 0;
}
} // namespace

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    const auto arguments = application.arguments();
    const auto command = arguments.value(1);
    QHash<QString, QString> options;
    bool replace = false;
    for (int i = 2; i < arguments.size(); ++i) {
        if (arguments.at(i) == QStringLiteral("--replace-key")) {
            replace = true;
        } else if (i + 1 < arguments.size()) {
            options.insert(arguments.at(i), arguments.at(i + 1));
            ++i;
        } else {
            return fail(QStringLiteral("Missing value for %1.").arg(arguments.at(i)));
        }
    }
    if (command == QStringLiteral("info")) {
        out << "version " << VAULTWERK_VERSION << Qt::endl;
        out << "publickey " << UpdatePublicKeyHex << Qt::endl;
        return 0;
    }
    if (command == QStringLiteral("keygen")) {
        return keygen(options, replace);
    }
    if (command == QStringLiteral("sign")) {
        return sign(options);
    }
    return fail(QStringLiteral("Commands: info, keygen, sign. See docs/project-vault-release.md."));
}
