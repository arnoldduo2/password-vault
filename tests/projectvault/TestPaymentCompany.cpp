/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/PaymentCompany.h"
#include "projectvault/SiteMatch.h"

#include <QTest>

using namespace ProjectVault;

class TestPaymentCompany : public QObject
{
    Q_OBJECT

private slots:
    void tellsWhoseFrameItIs_data();
    void tellsWhoseFrameItIs();
    void knowsRegisteredDomainsOnly();
    void comparesParties();
};

void TestPaymentCompany::tellsWhoseFrameItIs_data()
{
    QTest::addColumn<QString>("shop");
    QTest::addColumn<QString>("frame");
    // -1 for nothing.
    QTest::addColumn<int>("result");
    const auto row = [](const char* shop, const char* frame, std::optional<Payee> result) {
        QTest::addRow("%s in %s", frame, shop)
            << QString::fromLatin1(shop) << QString::fromLatin1(frame) << (result ? static_cast<int>(*result) : -1);
    };
    row("https://shop.example", "https://shop.example", Payee::Shop);
    row("https://www.shop.co.uk", "https://pay.shop.co.uk", Payee::Shop);
    row("https://one.co.uk", "https://two.co.uk", Payee::Unknown);
    row("https://shop.example", "https://js.stripe.com", Payee::Known);
    row("https://shop.example", "https://js.stripe.com.evil.example", Payee::Unknown);
    row("https://shop.example", "https://js.str1pe.com", Payee::Unknown);
    row("https://10.0.0.1", "https://10.0.0.2", Payee::Unknown);
    row("https://shop.example", "http://js.stripe.com", std::nullopt);

    row("https://shop.example", "https://notstripe.com", Payee::Unknown);
    row("https://shop.example", "https://com", Payee::Unknown);
    row("https://10.0.0.1", "https://10.0.0.1", Payee::Shop);
    // Another port can be another program.
    row("https://shop.example", "https://shop.example:8443", Payee::Unknown);
    row("https://shop.example", "https://js.stripe.com:8443", Payee::Unknown);
    // A shop of the company itself.
    row("https://www.paypal.com", "https://www.paypal.com", Payee::Shop);
    row("http://shop.example", "https://js.stripe.com", std::nullopt);
    row("https://shop.example", "null", std::nullopt);
    row("", "", std::nullopt);
    // Two shops of one hosting company are not one party.
    row("https://alice.github.io", "https://bob.github.io", Payee::Unknown);
}

void TestPaymentCompany::tellsWhoseFrameItIs()
{
    QFETCH(QString, shop);
    QFETCH(QString, frame);
    const auto payee = payeeOf(shop, frame);
    QTEST(payee ? static_cast<int>(*payee) : -1, "result");
}

void TestPaymentCompany::knowsRegisteredDomainsOnly()
{
    QVERIFY(!knownPaymentDomains().isEmpty());
    for (const auto& domain : knownPaymentDomains()) {
        const auto site = parseSite(QStringLiteral("https://") + domain);
        QVERIFY2(site && site->domain == domain, qPrintable(domain));
        QCOMPARE(payeeOf(QStringLiteral("https://shop.example"), QStringLiteral("https://fields.") + domain),
                 std::optional(Payee::Known));
    }
}

void TestPaymentCompany::comparesParties()
{
    const auto same = [](const char* one, const char* other) {
        return isSameParty(QString::fromLatin1(one), QString::fromLatin1(other));
    };
    QVERIFY(same("https://js.stripe.com", "https://m.stripe.com"));
    QVERIFY(same("https://shop.example", "https://www.shop.example"));
    QVERIFY(same("https://10.0.0.1", "https://10.0.0.1"));
    QVERIFY(!same("https://10.0.0.1", "https://10.0.0.2"));
    QVERIFY(!same("https://js.stripe.com", "https://js.stripe.com.evil.example"));
    // Known companies are still different companies.
    QVERIFY(!same("https://js.stripe.com", "https://www.paypal.com"));
    QVERIFY(!same("https://js.stripe.com", "http://js.stripe.com"));
    QVERIFY(!same("", ""));
}

QTEST_GUILESS_MAIN(TestPaymentCompany)
#include "TestPaymentCompany.moc"
