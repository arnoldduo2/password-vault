/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_PAYMENTDATA_H
#define PROJECTVAULT_PAYMENTDATA_H

#include "CatalogStore.h"

#include <QJsonObject>
#include <QMap>
#include <QString>
#include <QStringList>
#include <QVector>

namespace ProjectVault
{
// How a field is tidied on save and grouped on screen.
enum class PaymentFormat
{
    Plain,
    CardNumber,
    Iban,
    Words
};

struct PaymentField
{
    // The key in the stored JSON: never translated or renamed.
    QString id;
    // In the QObject translation context.
    const char* label;
    // Hidden while typing. Every field is encrypted, whatever this says.
    bool maskTyping = false;
    // One of the main fields: an item needs at least one of them.
    bool main = false;
    PaymentFormat format = PaymentFormat::Plain;
};

// The encrypted fields of a payment type in display order; empty for any other type.
const QVector<PaymentField>& paymentFields(const QString& type);

// The decrypted fields of one item. Move-only, so there is one copy, and it is overwritten when released.
struct PaymentData
{
    PaymentData() = default;
    ~PaymentData();
    PaymentData(PaymentData&& other) noexcept;
    PaymentData& operator=(PaymentData&& other) noexcept;
    Q_DISABLE_COPY(PaymentData)
    void wipe();

    // By field id. An empty field is left out.
    QMap<QString, QString> values;
    // What this build does not know, kept so that an edit does not drop it.
    QJsonObject extra;
    QJsonObject extraFields;
};

// What the form asks to change. A field in neither list keeps its stored value.
struct PaymentChange
{
    PaymentChange() = default;
    ~PaymentChange();
    PaymentChange(PaymentChange&& other) noexcept;
    PaymentChange& operator=(PaymentChange&& other) noexcept;
    Q_DISABLE_COPY(PaymentChange)
    void wipe();
    bool isEmpty() const;

    QMap<QString, QString> values;
    QStringList cleared;
};

enum class PaymentRead
{
    Ok,
    Damaged,
    // Written by a newer version of the app.
    Newer
};
// On anything but Ok, `data` is empty and the stored value must be left alone.
PaymentRead readPayment(const QString& type, const QString& json, PaymentData& data);
// Why a stored value could not be read, for the user; never quotes the value.
QString paymentReadError(PaymentRead result);
// The caller wipes the result.
QString writePayment(const PaymentData& data);

// Applies `change` to the stored value (empty for a new item) and gives the new value and the matching
// record.lastFour together, so that they are saved together. On failure nothing is changed.
bool mergePayment(CatalogRecord& record,
                  const QString& stored,
                  const PaymentChange& change,
                  QString& value,
                  QString& error);

// The value as stored: a card number and an IBAN without spaces, a phrase with single spaces.
QString cleanPaymentValue(PaymentFormat format, const QString& value);
// The value as shown: a card number and an IBAN in groups. Copy uses the stored value.
QString groupPaymentValue(PaymentFormat format, const QString& value);
// The last four characters of a card's number, or of a bank account's number (or its IBAN). Empty when the
// number is under eight characters long: four of them would then give away more than half of it. Empty too when a
// card's number holds anything but digits.
QString paymentLastFour(const QString& type, const QMap<QString, QString>& values);

// 12 to 19 digits and nothing else, of which the last is the right check digit.
bool looksLikeCardNumber(const QString& number);
// Why the item can't be saved, or empty.
QString paymentProblem(const QString& type, const QMap<QString, QString>& values);
// Likely typing mistakes, which don't stop the save. They never quote the value.
QStringList paymentWarnings(const QString& type, const QMap<QString, QString>& values);

// "MM/YY" or "MM/YYYY" as typed, to the stored "yyyy-MM"; empty when it is not a month.
QString parseExpiry(const QString& typed);
// The stored month as "MM/YYYY".
QString displayExpiry(const QString& stored);
} // namespace ProjectVault

#endif
