/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/SiteMatch.h"

#include <QTest>

using namespace ProjectVault;

class TestSiteMatch : public QObject
{
    Q_OBJECT

private slots:
    void matches_data();
    void matches();
    void parses_data();
    void parses();
};

void TestSiteMatch::matches_data()
{
    QTest::addColumn<QString>("stored");
    QTest::addColumn<QString>("current");
    QTest::addColumn<int>("result");
    const auto row = [](const char* stored, const char* current, SiteMatch result) {
        QTest::addRow("%s on %s", stored, current)
            << QString::fromUtf8(stored) << QString::fromUtf8(current) << static_cast<int>(result);
    };
    row("https://example.com/login", "https://example.com", SiteMatch::SameHost);
    row("https://example.com", "https://www.example.com", SiteMatch::SameDomain);
    row("https://a.example.co.uk", "https://b.example.co.uk", SiteMatch::SameDomain);
    row("https://a.co.uk", "https://b.co.uk", SiteMatch::None);
    row("https://alice.github.io", "https://bob.github.io", SiteMatch::None);
    row("https://example.com", "https://example.com.evil.net", SiteMatch::None);
    row("https://example.com", "http://example.com", SiteMatch::None);
    row("https://example.com", "https://example.com:8443", SiteMatch::None);
    row("https://10.0.0.1", "https://10.0.0.2", SiteMatch::None);
    row("https://EXAMPLE.com.", "https://example.com", SiteMatch::SameHost);
    row("https://xn--e1afmkfd.com", "https://\xd0\xbf\xd1\x80\xd0\xb8\xd0\xbc\xd0\xb5\xd1\x80.com", SiteMatch::SameHost);

    // The same rules from other sides.
    row("http://example.com", "https://example.com", SiteMatch::None);
    row("https://example.com:443", "https://example.com", SiteMatch::SameHost);
    row("https://a.example.com:8443", "https://b.example.com:8443", SiteMatch::SameDomain);
    row("https://10.0.0.1", "https://10.0.0.1", SiteMatch::SameHost);
    row("https://[::1]", "https://[::2]", SiteMatch::None);
    row("https://notexample.com", "https://example.com", SiteMatch::None);
    row("https://co.uk", "https://a.co.uk", SiteMatch::None);
    row("https://github.io", "https://alice.github.io", SiteMatch::None);
    // A public suffix with an international name, in both spellings.
    row("https://a.xn--55qx5d.cn", "https://b.xn--55qx5d.cn", SiteMatch::None);
    row("https://a.\xe5\x85\xac\xe5\x8f\xb8.cn", "https://b.xn--55qx5d.cn", SiteMatch::None);
    row("https://localhost","https://other", SiteMatch::None);
    row("https://example.com@evil.net", "https://example.com", SiteMatch::None);
    row("example.com", "https://example.com", SiteMatch::None);
    row("", "", SiteMatch::None);
    row("https://", "https://", SiteMatch::None);
}

void TestSiteMatch::matches()
{
    QFETCH(QString, stored);
    QFETCH(QString, current);
    QFETCH(int, result);
    QCOMPARE(static_cast<int>(matchSite(stored, current)), result);
}

void TestSiteMatch::parses_data()
{
    QTest::addColumn<QString>("url");
    QTest::addColumn<QString>("host");
    QTest::addColumn<int>("port");
    QTest::addColumn<QString>("domain");
    QTest::newRow("sub-domain") << "https://login.Example.co.uk:8443/path" << "login.example.co.uk" << 8443 << "example.co.uk";
    QTest::newRow("registered domain") << "https://example.com" << "example.com" << 443 << "example.com";
    QTest::newRow("private suffix") << "https://a.b.github.io" << "a.b.github.io" << 443 << "b.github.io";
    QTest::newRow("public suffix") << "https://co.uk" << "co.uk" << 443 << "";
    QTest::newRow("one label") << "https://router" << "router" << 443 << "";
    QTest::newRow("IPv4") << "https://192.168.1.1" << "192.168.1.1" << 443 << "";
}

void TestSiteMatch::parses()
{
    QFETCH(QString, url);
    const auto site = parseSite(url);
    QVERIFY(site);
    QTEST(site->host, "host");
    QTEST(site->port, "port");
    QTEST(site->domain, "domain");
}

QTEST_GUILESS_MAIN(TestSiteMatch)
#include "TestSiteMatch.moc"
