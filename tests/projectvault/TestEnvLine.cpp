/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/EnvLine.h"

#include <cstdlib>

using ProjectVault::envLine;

namespace
{
void expect(const QString& name, const QString& value, const QString& expected)
{
    const auto actual = envLine(name, value);
    if (actual != expected) {
        qCritical("envLine(%s, %s): expected %s, got %s",
                  qPrintable(name),
                  qPrintable(value),
                  qPrintable(expected),
                  qPrintable(actual));
        std::exit(1);
    }
}
} // namespace

int main()
{
    expect(QStringLiteral("API_KEY"), QStringLiteral("abc123XYZ-_.=/+"), QStringLiteral("API_KEY=abc123XYZ-_.=/+"));
    expect(QStringLiteral("EMPTY"), QString(), QStringLiteral("EMPTY="));
    expect(QStringLiteral("A"), QStringLiteral("two words"), QStringLiteral("A=\"two words\""));
    expect(QStringLiteral("A"), QStringLiteral("tab\there"), QStringLiteral("A=\"tab\there\""));
    expect(QStringLiteral("A"), QStringLiteral("pre#post"), QStringLiteral("A=\"pre#post\""));
    expect(QStringLiteral("A"), QStringLiteral("say \"hi\""), QStringLiteral("A=\"say \\\"hi\\\"\""));
    expect(QStringLiteral("A"), QStringLiteral("it's"), QStringLiteral("A=\"it's\""));
    expect(QStringLiteral("A"), QStringLiteral("back\\slash"), QStringLiteral("A=\"back\\\\slash\""));
    expect(QStringLiteral("A"), QStringLiteral("line1\nline2"), QStringLiteral("A=\"line1\\nline2\""));
    expect(QStringLiteral("A"), QStringLiteral("a\r\nb"), QStringLiteral("A=\"a\\r\\nb\""));
    return 0;
}
