/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_VAULTICONS_H
#define PROJECTVAULT_VAULTICONS_H

#include <QColor>
#include <QIcon>
#include <QPixmap>
#include <QString>

namespace ProjectVault
{
enum class NavIcon
{
    Vault,
    Services,
    Audit,
    Projects,
    ProjectItem,
    Settings,
    ThemeSun,
    ThemeMoon,
    Lock,
    CollapseLeft,
    ExpandRight,
    ChevronDown,
    ChevronRight
};

QPixmap renderVaultLogo(int size, bool dark);
QIcon renderNavIcon(NavIcon kind, const QColor& color, int size = 18);
QPixmap renderQrCode(const QString& payload, int pixelSize = 188);
} // namespace ProjectVault

#endif
