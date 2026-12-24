/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_SITEMATCH_H
#define PROJECTVAULT_SITEMATCH_H

#include <QString>

#include <optional>

namespace ProjectVault
{
struct Site
{
    // In the ASCII form (xn--), lower case, without a trailing dot.
    QString host;
    int port = 443;
    // The part someone registered, such as example.co.uk; empty for an IP address or a public suffix.
    QString domain;
};
// https only; nothing for any other address.
std::optional<Site> parseSite(const QString& url);

enum class SiteMatch
{
    None,
    SameDomain,
    SameHost
};
// Whether a login stored for one address may be offered on a page at another.
SiteMatch matchSite(const QString& stored, const QString& current);
} // namespace ProjectVault

#endif
