/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/ProtectedClipboard.h"

#include <QUuid>
#include <windows.h>

#include <cstdio>
#include <cstring>

int main()
{
    const auto name = QStringLiteral("vaultwerk-test-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
    auto station = CreateWindowStationW(reinterpret_cast<LPCWSTR>(name.utf16()), CWF_CREATE_ONLY, GENERIC_ALL, nullptr);
    const auto namedError = station ? ERROR_SUCCESS : GetLastError();
    if (!station && namedError == ERROR_ACCESS_DENIED) {
        // Windows only lets administrators name a station. The create-only
        // flag also prevents using an existing station with the default name.
        station = CreateWindowStationW(nullptr, CWF_CREATE_ONLY, GENERIC_ALL, nullptr);
    }
    if (!station) {
        std::printf("Could not create a private clipboard station (Win32 error %lu, named attempt %lu).\n",
                    GetLastError(), namedError);
        return 77;
    }
    USEROBJECTFLAGS flags{};
    if (!GetUserObjectInformationW(station, UOI_FLAGS, &flags, sizeof(flags), nullptr) || (flags.dwFlags & WSF_VISIBLE)) {
        std::puts("Could not verify that the test station is non-interactive.");
        CloseWindowStation(station);
        return 77;
    }
    if (!SetProcessWindowStation(station)) {
        std::printf("Could not switch to the private clipboard station (Win32 error %lu).\n", GetLastError());
        CloseWindowStation(station);
        return 77;
    }
    const auto desktop = CreateDesktopW(L"vaultwerk-test", nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    if (!desktop || !SetThreadDesktop(desktop)) {
        std::printf("Private Windows clipboard desktop is unavailable (Win32 error %lu).\n", GetLastError());
        return 77;
    }
    const auto first = CreateWindowExW(0, L"STATIC", L"first", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, nullptr, nullptr);
    const auto second = CreateWindowExW(0, L"STATIC", L"second", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, nullptr, nullptr);
    if (!first || !second) {
        std::puts("Could not open private clipboard windows.");
        return 77;
    }
    ProjectVault::ProtectedClipboard clipboard;
    const auto firstId = reinterpret_cast<quintptr>(first);
    const auto text = QStringLiteral("synthetic clipboard value");
    if (!clipboard.publish(firstId, text) || !OpenClipboard(first)) {
        return 1;
    }
    const auto history = RegisterClipboardFormatW(L"CanIncludeInClipboardHistory");
    const auto cloud = RegisterClipboardFormatW(L"CanUploadToCloudClipboard");
    const auto monitor = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
    for (const auto format : {history, cloud, monitor}) {
        const auto handle = GetClipboardData(format);
        const auto* value = handle ? static_cast<DWORD*>(GlobalLock(handle)) : nullptr;
        if (!value || GlobalSize(handle) < sizeof(DWORD) || *value != 0) {
            CloseClipboard();
            return 2;
        }
        GlobalUnlock(handle);
    }
    CloseClipboard();
    if (!clipboard.revoke(firstId) || IsClipboardFormatAvailable(CF_UNICODETEXT)) {
        return 3;
    }
    if (!clipboard.publish(firstId, text) || !OpenClipboard(second) || !EmptyClipboard()) {
        return 4;
    }
    const auto size = (text.size() + 1) * sizeof(wchar_t);
    auto replacement = GlobalAlloc(GMEM_MOVEABLE, size);
    auto* value = replacement ? GlobalLock(replacement) : nullptr;
    if (!value) {
        CloseClipboard();
        return 5;
    }
    std::memcpy(value, text.utf16(), size);
    GlobalUnlock(replacement);
    if (!SetClipboardData(CF_UNICODETEXT, replacement)) {
        GlobalFree(replacement);
        CloseClipboard();
        return 6;
    }
    CloseClipboard();
    if (!clipboard.revoke(firstId) || !IsClipboardFormatAvailable(CF_UNICODETEXT) || GetClipboardOwner() != second) {
        return 7;
    }
    return 0;
}
