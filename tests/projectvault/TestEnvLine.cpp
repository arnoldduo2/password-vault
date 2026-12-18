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
    const auto N = QStringLiteral("A");
    expect(QStringLiteral("API_KEY"), QStringLiteral("abc123XYZ-_./:@%+,"), QStringLiteral("API_KEY=abc123XYZ-_./:@%+,"));
    expect(QStringLiteral("EMPTY"), QString(), QStringLiteral("EMPTY="));
    // Single-quoted verbatim: spaces, #, double quote, backslash, newline, tab; no escaping.
    expect(N, QStringLiteral("two words"), QStringLiteral("A='two words'"));
    expect(N, QStringLiteral("pre#post"), QStringLiteral("A='pre#post'"));
    expect(N, QStringLiteral("say \"hi\""), QStringLiteral("A='say \"hi\"'"));
    expect(N, QStringLiteral("a\\nb"), QStringLiteral("A='a\\nb'"));
    expect(N, QStringLiteral("line1\nline2"), QStringLiteral("A='line1\nline2'"));
    expect(N, QStringLiteral("tab\there"), QStringLiteral("A='tab\there'"));
    // '=' is not in the bare set, so it is quoted.
    expect(N, QStringLiteral("a=b"), QStringLiteral("A='a=b'"));
    // $ and a leading backtick are never bare (compose would interpolate them).
    expect(N, QStringLiteral("pa$$word"), QStringLiteral("A='pa$$word'"));
    expect(N, QStringLiteral("`cmd`"), QStringLiteral("A='`cmd`'"));
    // Documented behaviour: a backslash or ${...} is single-quoted verbatim (compose keeps it literal).
    expect(N, QStringLiteral("C:\\x"), QStringLiteral("A='C:\\x'"));
    expect(N, QStringLiteral("${HOME}"), QStringLiteral("A='${HOME}'"));
    // A single quote forces double quotes with \ " $ ` newline and CR escaped.
    expect(N, QStringLiteral("it's"), QStringLiteral("A=\"it's\""));
    expect(N, QStringLiteral("it's \"x\""), QStringLiteral("A=\"it's \\\"x\\\"\""));
    expect(N, QStringLiteral("it's $HOME `x` \\"), QStringLiteral("A=\"it's \\$HOME \\`x\\` \\\\\""));
    expect(N, QStringLiteral("it's\r\nb"), QStringLiteral("A=\"it's\\r\\nb\""));
    // Names must be [A-Za-z_][A-Za-z0-9_]*; anything else yields an empty line.
    expect(QStringLiteral("_ok9"), QStringLiteral("v"), QStringLiteral("_ok9=v"));
    for (const auto& bad : {QStringLiteral("has space"), QStringLiteral("A=B"), QStringLiteral("A#B"), QStringLiteral("A\"B"),
                            QStringLiteral("X=1\nEVIL"), QStringLiteral("9LIVES"), QString()}) {
        expect(bad, QStringLiteral("v"), QString());
        if (ProjectVault::validEnvName(bad)) {
            qCritical("validEnvName accepted %s", qPrintable(bad));
            return 1;
        }
    }
    if (ProjectVault::canCopyAsEnv(N, QStringLiteral("OTP seed")) || ProjectVault::canCopyAsEnv(N, QStringLiteral("Env file"))
        || ProjectVault::canCopyAsEnv(N, QStringLiteral("Config (JSON)")) || !ProjectVault::canCopyAsEnv(N, QStringLiteral("API key"))) {
        qCritical("canCopyAsEnv type rules are wrong");
        return 1;
    }
    return 0;
}
