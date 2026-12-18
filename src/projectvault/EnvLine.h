/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_ENVLINE_H
#define PROJECTVAULT_ENVLINE_H

#include <QString>

namespace ProjectVault
{
// A .env variable name: ^[A-Za-z_][A-Za-z0-9_]*$.
bool validEnvName(const QString& name);

// Whether "Copy as .env" applies: a valid variable name and a single-value type. Env files, JSON configs and
// one-time-code seeds are not a `NAME=value` pair.
bool canCopyAsEnv(const QString& variable, const QString& type);

// `NAME=value` for a .env file, or an empty string when `name` is not a valid variable name (so a crafted
// name such as "X=1\nEVIL" can never inject a second line).
//
// Target parser: docker compose `env_file`. The value is written:
//  - bare, when it is empty or only [A-Za-z0-9_./:@%+,-];
//  - single-quoted verbatim, when it contains no single quote (no escaping inside; newlines are allowed);
//  - otherwise double-quoted, escaping \ " $ ` and writing newline and carriage return as \n and \r.
// Any `$` or leading backtick therefore forces quoting, so compose does not interpolate it.
// Known caveats elsewhere: python-dotenv interpolates ${NAME} and decodes \\ even inside single quotes, and
// Node's dotenv does not unescape \\ or \" inside double quotes. Use compose when exact bytes matter.
// The result is built in one buffer (no intermediate copies of the value); the caller wipes it after use.
QString envLine(const QString& name, const QString& value);
} // namespace ProjectVault

#endif
