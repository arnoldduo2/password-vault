/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "DeviceProtection.h"

#include <windows.h>
#include <dpapi.h>

namespace ProjectVault
{
QByteArray protectDeviceData(QByteArray& plaintext)
{
    if (plaintext.isEmpty() || plaintext.size() > 65536) {
        return {};
    }
    DATA_BLOB input{static_cast<DWORD>(plaintext.size()), reinterpret_cast<BYTE*>(plaintext.data())};
    DATA_BLOB output{};
    if (!CryptProtectData(&input, L"Vaultwerk", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        return {};
    }
    const QByteArray protectedData(reinterpret_cast<const char*>(output.pbData), output.cbData);
    LocalFree(output.pbData);
    return protectedData;
}

QByteArray unprotectDeviceData(QByteArray ciphertext)
{
    if (ciphertext.isEmpty() || ciphertext.size() > 131072) {
        return {};
    }
    DATA_BLOB input{static_cast<DWORD>(ciphertext.size()), reinterpret_cast<BYTE*>(ciphertext.data())};
    DATA_BLOB output{};
    if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        return {};
    }
    const QByteArray plaintext(reinterpret_cast<const char*>(output.pbData), output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return plaintext;
}
} // namespace ProjectVault
