/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_PAYMENTCOMPANY_H
#define PROJECTVAULT_PAYMENTCOMPANY_H

#include <QString>
#include <QStringList>

#include <optional>

namespace ProjectVault
{
// Whose frame the card fields of a checkout page are in.
enum class Payee
{
    Shop,
    // A payment company of the list in PaymentCompany.cpp.
    Known,
    Unknown
};

// Whether two https origins belong together: the same registered domain, or the same host where there is none. On
// different ports they don't.
bool isSameParty(const QString& one, const QString& other);
// Nothing when either is not an https address.
std::optional<Payee> payeeOf(const QString& shop, const QString& frame);
// The registered domains of the known companies.
const QStringList& knownPaymentDomains();
} // namespace ProjectVault

#endif
