/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ProtectedClipboard.h"

#include <QUuid>
#include <windows.h>

#include <cstring>

namespace ProjectVault
{
namespace
{
const auto OwnerFormat = L"Vaultwerk.CredentialOwner";

class ClipboardScope
{
public:
    explicit ClipboardScope(quintptr window)
        : opened(OpenClipboard(reinterpret_cast<HWND>(window)) != FALSE)
    {
    }
    ~ClipboardScope()
    {
        if (opened) {
            CloseClipboard();
        }
    }
    ClipboardScope(const ClipboardScope&) = delete;
    ClipboardScope& operator=(const ClipboardScope&) = delete;
    const bool opened;
};

bool setData(UINT format, const void* data, SIZE_T size)
{
    auto memory = GlobalAlloc(GMEM_MOVEABLE, size);
    if (!memory) {
        return false;
    }
    auto* destination = GlobalLock(memory);
    if (destination) {
        std::memcpy(destination, data, size);
        GlobalUnlock(memory);
        if (SetClipboardData(format, memory)) {
            return true;
        }
    }
    GlobalFree(memory);
    return false;
}
} // namespace

bool ProtectedClipboard::publish(quintptr window, const QString& value)
{
    if (value.isEmpty() || value.contains(QChar())) {
        return false;
    }
    const auto monitor = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
    const auto history = RegisterClipboardFormatW(L"CanIncludeInClipboardHistory");
    const auto cloud = RegisterClipboardFormatW(L"CanUploadToCloudClipboard");
    const auto owner = RegisterClipboardFormatW(OwnerFormat);
    ClipboardScope clipboard(window);
    if (!clipboard.opened || !monitor || !history || !cloud || !owner || !EmptyClipboard()) {
        return false;
    }
    const auto token = QUuid::createUuid().toRfc4122();
    const DWORD exclude = 0;
    // The secret is the last format published. A failed exclusion never exposes the text.
    if (!setData(monitor, &exclude, sizeof(exclude)) || !setData(history, &exclude, sizeof(exclude))
        || !setData(cloud, &exclude, sizeof(exclude)) || !setData(owner, token.constData(), token.size())
        || !setData(CF_UNICODETEXT, value.utf16(), (value.size() + 1) * sizeof(char16_t))) {
        EmptyClipboard();
        return false;
    }
    m_token = token;
    return true;
}

bool ProtectedClipboard::revoke(quintptr window)
{
    if (m_token.isEmpty()) {
        return true;
    }
    ClipboardScope clipboard(window);
    if (!clipboard.opened) {
        return false;
    }
    const auto format = RegisterClipboardFormatW(OwnerFormat);
    if (GetClipboardOwner() == reinterpret_cast<HWND>(window) && format) {
        const auto memory = GetClipboardData(format);
        if (memory && GlobalSize(memory) >= static_cast<SIZE_T>(m_token.size())) {
            const auto* token = GlobalLock(memory);
            if (!token) {
                return false;
            }
            const bool ours = std::memcmp(token, m_token.constData(), m_token.size()) == 0;
            GlobalUnlock(memory);
            if (ours && !EmptyClipboard()) {
                return false;
            }
        }
    }
    m_token.clear();
    return true;
}
} // namespace ProjectVault
