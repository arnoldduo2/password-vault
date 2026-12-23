/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "BridgeProtocol.h"

#include <QCoreApplication>
#include <QFileInfo>
#include <QJsonDocument>
#include <QtEndian>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>

namespace ProjectVault
{
namespace
{
constexpr qsizetype LengthSize = 4;
}

QByteArray frame(const QJsonObject& message)
{
    const auto body = QJsonDocument(message).toJson(QJsonDocument::Compact);
    if (body.size() > static_cast<qsizetype>(MaxFrame)) {
        return {};
    }
    QByteArray bytes(LengthSize, 0);
    qToLittleEndian(static_cast<quint32>(body.size()), bytes.data());
    return bytes + body;
}

QJsonObject errorReply(const QJsonObject& request, const QString& code)
{
    return {{QStringLiteral("v"), BridgeVersion},
            {QStringLiteral("id"), request.value(QStringLiteral("id"))},
            {QStringLiteral("ok"), false},
            {QStringLiteral("error"), code}};
}

void FrameReader::feed(const QByteArray& bytes)
{
    if (!m_failed) {
        m_buffer.append(bytes);
    }
}

std::optional<QJsonObject> FrameReader::next()
{
    if (m_failed || m_buffer.size() < LengthSize) {
        return std::nullopt;
    }
    const auto length = qFromLittleEndian<quint32>(m_buffer.constData());
    if (length <= MaxFrame) {
        if (m_buffer.size() < LengthSize + static_cast<qsizetype>(length)) {
            return std::nullopt;
        }
        QJsonParseError error;
        const auto document = QJsonDocument::fromJson(m_buffer.mid(LengthSize, length), &error);
        if (error.error == QJsonParseError::NoError && document.isObject()) {
            m_buffer.remove(0, LengthSize + static_cast<qsizetype>(length));
            return document.object();
        }
    }
    m_failed = true;
    m_buffer.clear();
    return std::nullopt;
}

bool FrameReader::failed() const
{
    return m_failed;
}

QString bridgePipeName()
{
    QString name;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        DWORD size = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &size);
        QByteArray buffer(static_cast<qsizetype>(size), 0);
        LPWSTR sid = nullptr;
        if (size > 0 && GetTokenInformation(token, TokenUser, buffer.data(), size, &size)
            && ConvertSidToStringSidW(reinterpret_cast<const TOKEN_USER*>(buffer.constData())->User.Sid, &sid)) {
            name = QStringLiteral("vaultwerk-bridge-") + QString::fromWCharArray(sid);
            LocalFree(sid);
        }
        CloseHandle(token);
    }
    return name;
}

QString programPath(quint32 pid)
{
    // The one right Vaultwerk leaves to other programs of the same user (see Bootstrap::createWindowsDACL).
    const HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        return {};
    }
    std::wstring path(32768, L'\0');
    auto size = static_cast<DWORD>(path.size());
    const bool known = QueryFullProcessImageNameW(process, 0, path.data(), &size);
    CloseHandle(process);
    return known ? QString::fromWCharArray(path.data(), static_cast<qsizetype>(size)) : QString();
}

bool isNeighbour(quint32 pid, const QString& fileName)
{
    const auto separator = QLatin1Char('\\');
    const auto theirs = programPath(pid);
    // Both from the same Windows call, so links and short names are spelled the same way.
    const auto own = programPath(GetCurrentProcessId());
    return !theirs.isEmpty() && own.contains(separator)
           && theirs.compare(own.section(separator, 0, -2) + separator + fileName, Qt::CaseInsensitive) == 0;
}
} // namespace ProjectVault
