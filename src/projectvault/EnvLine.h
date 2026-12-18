/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_ENVLINE_H
#define PROJECTVAULT_ENVLINE_H

#include <QString>

namespace ProjectVault
{
// `NAME=value` for a .env file. The value is written bare unless it needs quoting; it is wrapped in
// double quotes when it contains whitespace, '#', a single or double quote, a backslash or a line break.
// Inside the quotes `\`, `"`, newline and carriage return are written as `\\`, `\"`, `\n` and `\r`.
// The result is built in one buffer (no intermediate copies of the value); the caller wipes it after use.
QString envLine(const QString& name, const QString& value);
} // namespace ProjectVault

#endif
