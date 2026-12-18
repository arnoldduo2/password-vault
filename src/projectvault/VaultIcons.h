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
    ChevronRight,
    Overview,
    AllItems,
    Login,
    ApiKey,
    SshCert,
    EnvBundle,
    RecoveryCodes,
    SecureNote,
    App,
    KeyGenerator,
    Search,
    Plus,
    Avatar,
    Edit,
    Copy,
    Eye,
    EyeOff,
    Terminal
};

// Icon colours for each theme. Kept here so that no other source file carries colour literals.
enum class IconTone
{
    Muted,    // on-surface-variant
    Accent,   // primary
    OnAccent  // text/icon on a primary fill
};

QColor iconColor(IconTone tone, bool dark);

QPixmap renderVaultLogo(int size, bool dark);
QIcon renderNavIcon(NavIcon kind, const QColor& color, int size = 18);
QPixmap renderQrCode(const QString& payload, int pixelSize = 188);
} // namespace ProjectVault

#endif
