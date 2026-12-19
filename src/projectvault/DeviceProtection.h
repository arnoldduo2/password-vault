/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_DEVICEPROTECTION_H
#define PROJECTVAULT_DEVICEPROTECTION_H

#include <QByteArray>

namespace ProjectVault
{
QByteArray protectDeviceData(QByteArray& plaintext);
QByteArray unprotectDeviceData(QByteArray ciphertext);
} // namespace ProjectVault

#endif
