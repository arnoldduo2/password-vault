/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "SiteMatch.h"

#include <QHostAddress>
#include <QNetworkCookie>
#include <QNetworkCookieJar>
#include <QStringList>
#include <QUrl>

namespace ProjectVault
{
namespace
{
// Whether Qt's copy of the public suffix list has `name`: a cookie jar refuses a cookie for such a domain.
bool refusedAsSuffix(const QString& name)
{
    QNetworkCookie cookie(QByteArrayLiteral("a"), QByteArrayLiteral("a"));
    cookie.setDomain(name);
    QUrl page;
    page.setScheme(QStringLiteral("https"));
    // Below the name, because a cookie for exactly the page's own host is always accepted.
    page.setHost(QStringLiteral("a.") + name);
    return !QNetworkCookieJar().setCookiesFromUrl({cookie}, page);
}

bool isPublicSuffix(const QString& name)
{
    // The list may hold an international name in either form.
    return !name.contains(QLatin1Char('.')) || refusedAsSuffix(name)
           || refusedAsSuffix(QUrl::fromAce(name.toLatin1(), QUrl::IgnoreIDNWhitelist));
}

QString registeredDomain(const QString& host)
{
    if (!QHostAddress(host).isNull()) {
        return {};
    }
    // The longest suffix counts: co.uk before uk.
    const auto labels = host.split(QLatin1Char('.'));
    for (qsizetype i = 0; i < labels.size(); ++i) {
        if (isPublicSuffix(labels.mid(i).join(QLatin1Char('.')))) {
            return i == 0 ? QString() : labels.mid(i - 1).join(QLatin1Char('.'));
        }
    }
    return {};
}
} // namespace

std::optional<Site> parseSite(const QString& address)
{
    const QUrl url(address, QUrl::StrictMode);
    if (!url.isValid() || url.scheme() != QStringLiteral("https") || !url.userInfo().isEmpty()) {
        return std::nullopt;
    }
    Site site;
    site.host = url.host(QUrl::FullyEncoded).toLower();
    if (site.host.endsWith(QLatin1Char('.'))) {
        site.host.chop(1);
    }
    if (site.host.isEmpty()) {
        return std::nullopt;
    }
    site.port = url.port(443);
    site.domain = registeredDomain(site.host);
    return site;
}

SiteMatch matchSite(const QString& stored, const QString& current)
{
    const auto one = parseSite(stored);
    const auto other = parseSite(current);
    if (!one || !other || one->port != other->port) {
        return SiteMatch::None;
    }
    if (one->host == other->host) {
        return SiteMatch::SameHost;
    }
    return !one->domain.isEmpty() && one->domain == other->domain ? SiteMatch::SameDomain : SiteMatch::None;
}
} // namespace ProjectVault
