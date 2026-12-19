/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "VaultFonts.h"

#include <QFile>
#include <QFontDatabase>

// Q_INIT_RESOURCE must not be used inside a namespace.
static void initFontResources()
{
    Q_INIT_RESOURCE(vaultwerk_fonts);
}

namespace ProjectVault
{
QStringList loadFontFiles(const QStringList& paths)
{
    QStringList families;
    for (const auto& path : paths) {
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly)) {
            continue;
        }
        const int id = QFontDatabase::addApplicationFontFromData(file.readAll());
        if (id < 0) {
            continue;
        }
        for (const auto& family : QFontDatabase::applicationFontFamilies(id)) {
            if (!families.contains(family)) {
                families.append(family);
            }
        }
    }
    return families;
}

QStringList loadBundledFonts()
{
    static const QStringList registered = [] {
        initFontResources();
        const QString prefix = QStringLiteral(":/vaultwerk/fonts/");
        QStringList paths;
        for (const auto* name : {"SpaceGrotesk-Regular", "SpaceGrotesk-Medium", "SpaceGrotesk-Bold",
                                 "Geist-Regular", "Geist-Medium", "Geist-SemiBold", "Geist-Bold",
                                 "GeistMono-Regular", "GeistMono-Medium", "GeistMono-SemiBold"}) {
            paths.append(prefix + QString::fromLatin1(name) + QStringLiteral(".ttf"));
        }
        return loadFontFiles(paths);
    }();
    return registered;
}
} // namespace ProjectVault
