/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "EnvLine.h"

namespace ProjectVault
{
namespace
{
bool needsQuoting(const QString& value)
{
    for (const auto ch : value) {
        if (ch.isSpace() || ch == QLatin1Char('#') || ch == QLatin1Char('"') || ch == QLatin1Char('\'')
            || ch == QLatin1Char('\\')) {
            return true;
        }
    }
    return false;
}
} // namespace

QString envLine(const QString& name, const QString& value)
{
    QString line;
    line.reserve(name.size() + value.size() * 2 + 4);
    line.append(name);
    line.append(QLatin1Char('='));
    if (!needsQuoting(value)) {
        line.append(value);
        return line;
    }
    line.append(QLatin1Char('"'));
    for (const auto ch : value) {
        if (ch == QLatin1Char('\\') || ch == QLatin1Char('"')) {
            line.append(QLatin1Char('\\'));
            line.append(ch);
        } else if (ch == QLatin1Char('\n')) {
            line.append(QStringLiteral("\\n"));
        } else if (ch == QLatin1Char('\r')) {
            line.append(QStringLiteral("\\r"));
        } else {
            line.append(ch);
        }
    }
    line.append(QLatin1Char('"'));
    return line;
}
} // namespace ProjectVault
