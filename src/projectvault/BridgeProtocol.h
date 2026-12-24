/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_BRIDGEPROTOCOL_H
#define PROJECTVAULT_BRIDGEPROTOCOL_H

#include <QByteArray>
#include <QJsonObject>
#include <QString>

#include <optional>

// What Vaultwerk and its browser helper (vaultwerk-bridge.exe) agree on. Qt Core only: the helper links nothing of the vault.
namespace ProjectVault
{
constexpr int BridgeVersion = 1;
constexpr quint32 MaxFrame = 65536;

// A message as a 4-byte little-endian length and UTF-8 JSON, the form browsers use too. Empty when over MaxFrame.
QByteArray frame(const QJsonObject& message);
// The answer to `request` that says why it was not done.
QJsonObject errorReply(const QJsonObject& request, const QString& code);
// Overwrites the password, the token, the 2FA code, and the number and security code of a card in a message, also in every
// copy that shares its data. Qt has no way to do this, so it relies on where a QJsonObject keeps its text
// (TestBridge::wipesSecrets).
void wipeSecrets(const QJsonObject& message);

// Takes the bytes of a stream as they come and gives back whole messages. It wipes the bytes it no longer needs.
class FrameReader
{
public:
    FrameReader() = default;
    // Copies share the buffer, and would keep it from being wiped.
    FrameReader(const FrameReader&) = delete;
    FrameReader& operator=(const FrameReader&) = delete;
    FrameReader(FrameReader&&) = default;
    FrameReader& operator=(FrameReader&&) = default;
    ~FrameReader();

    void feed(const QByteArray& bytes);
    std::optional<QJsonObject> next();
    // After anything that is not a JSON object of an allowed size nothing more is read: close the connection.
    bool failed() const;

private:
    // Wipes the buffer and goes on with `rest`.
    void keep(QByteArray rest);

    QByteArray m_buffer;
    bool m_failed = false;
};

// "vaultwerk-bridge-" and the user's SID; empty when Windows does not tell it.
QString bridgePipeName();

// The full path of a running program; empty when it can't be asked.
QString programPath(quint32 pid);
// Whether that process runs the program `fileName` from this program's own folder.
bool isNeighbour(quint32 pid, const QString& fileName);
} // namespace ProjectVault

#endif
