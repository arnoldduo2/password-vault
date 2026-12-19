/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_PROTECTEDCLIPBOARD_H
#define PROJECTVAULT_PROTECTEDCLIPBOARD_H

#include <QByteArray>
#include <QString>

namespace ProjectVault
{
class ProtectedClipboard
{
public:
    bool publish(quintptr window, const QString& value);
    bool revoke(quintptr window);

private:
    QByteArray m_token;
};
} // namespace ProjectVault

#endif
