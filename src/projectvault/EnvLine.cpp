/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "EnvLine.h"

namespace ProjectVault
{
namespace
{
bool bareSafe(QChar ch)
{
    const auto c = ch.unicode();
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
           || QString::fromLatin1("_./:@%+,-").contains(ch);
}

bool needsQuoting(const QString& value)
{
    for (const auto ch : value) {
        if (!bareSafe(ch)) {
            return true;
        }
    }
    return false;
}
} // namespace

bool validEnvName(const QString& name)
{
    if (name.isEmpty()) {
        return false;
    }
    for (int i = 0; i < name.size(); ++i) {
        const auto c = name.at(i).unicode();
        const bool letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
        if (!letter && !(i > 0 && c >= '0' && c <= '9')) {
            return false;
        }
    }
    return true;
}

bool canCopyAsEnv(const QString& variable, const QString& type)
{
    return validEnvName(variable) && type.compare(QLatin1String("OTP seed"), Qt::CaseInsensitive) != 0
           && type.compare(QLatin1String("Env file"), Qt::CaseInsensitive) != 0
           && type.compare(QLatin1String("Config (JSON)"), Qt::CaseInsensitive) != 0;
}

QString envLine(const QString& name, const QString& value)
{
    if (!validEnvName(name)) {
        return {};
    }
    QString line;
    line.reserve(name.size() + value.size() * 2 + 4);
    line.append(name);
    line.append(QLatin1Char('='));
    if (!needsQuoting(value)) {
        line.append(value);
    } else if (!value.contains(QLatin1Char('\''))) {
        line.append(QLatin1Char('\''));
        line.append(value);
        line.append(QLatin1Char('\''));
    } else {
        line.append(QLatin1Char('"'));
        for (const auto ch : value) {
            if (ch == QLatin1Char('\\') || ch == QLatin1Char('"') || ch == QLatin1Char('$') || ch == QLatin1Char('`')) {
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
    }
    return line;
}
} // namespace ProjectVault
