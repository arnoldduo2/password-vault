/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "PaymentCompany.h"
#include "SiteMatch.h"

namespace ProjectVault
{
namespace
{
constexpr int HttpsPort = 443;
} // namespace

const QStringList& knownPaymentDomains()
{
    // Each taken from the company's own documentation on 2026-12-24. Shopify is missing: it does not say where its card
    // fields come from. Never add one from memory, and only a domain that nobody else can put pages on.
    static const QStringList domains{
        // Stripe: https://docs.stripe.com/security/guide (frame-src for Stripe.js)
        QStringLiteral("stripe.com"),
        // Adyen: https://github.com/Adyen/adyen-web, core/Environment/constants.ts and SecuredFields/lib/CSF/extensions/
        // handleConfig.ts (iframeSrc)
        QStringLiteral("adyen.com"),
        // Braintree: https://braintree.github.io/braintree-web/current/ (frame-src)
        QStringLiteral("braintreegateway.com"),
        // PayPal: https://developer.paypal.com/sdk/js/v5/best-practices (frame-src) and
        // https://developer.paypal.com/expanded/card-fields
        QStringLiteral("paypal.com"),
        // Square: https://developer.squareup.com/docs/web-payments/content-security-policy (frame-src)
        QStringLiteral("squarecdn.com"),
        // Checkout.com: https://www.checkout.com/docs/payments/accept-payments/accept-a-payment-on-your-website/
        // get-started-with-flow (frame-src)
        QStringLiteral("checkout.com"),
        // Worldline: https://docs.direct.worldline-solutions.com/en/integration/basic-integration-methods/
        // hosted-tokenization-page
        QStringLiteral("worldline-solutions.com")};
    return domains;
}

bool isSameParty(const QString& one, const QString& other)
{
    // The rule for logins: the registered domains are compared as a whole, never by the end of an address.
    return matchSite(one, other) != SiteMatch::None;
}

std::optional<Payee> payeeOf(const QString& shop, const QString& frame)
{
    const auto site = parseSite(frame);
    if (!site || !parseSite(shop)) {
        return std::nullopt;
    }
    if (isSameParty(shop, frame)) {
        return Payee::Shop;
    }
    return site->port == HttpsPort && knownPaymentDomains().contains(site->domain) ? Payee::Known : Payee::Unknown;
}
} // namespace ProjectVault
