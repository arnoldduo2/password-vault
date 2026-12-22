/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_VAULTICONS_H
#define PROJECTVAULT_VAULTICONS_H

#include "NavIcon.h"

#include <QColor>
#include <QIcon>
#include <QPixmap>
#include <QString>

namespace ProjectVault
{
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
