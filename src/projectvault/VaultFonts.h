/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_VAULTFONTS_H
#define PROJECTVAULT_VAULTFONTS_H

#include <QStringList>

namespace ProjectVault
{
// Registers the bundled Space Grotesk, Geist and Geist Mono files (Qt resources under
// :/vaultwerk/fonts/) with QFontDatabase. Runs once per process; later calls return the same result.
// Call it after QApplication exists and before the stylesheet is applied. Returns the families that
// were registered; a missing or unreadable file is skipped silently and the stylesheet's fallbacks
// (Segoe UI, Cascadia Mono) take over.
QStringList loadBundledFonts();

// Registers each font file in `paths` and returns the distinct families added. Missing or invalid
// files are skipped. Used by loadBundledFonts() and by tests.
QStringList loadFontFiles(const QStringList& paths);
} // namespace ProjectVault

#endif
