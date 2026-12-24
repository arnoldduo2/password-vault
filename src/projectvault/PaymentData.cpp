/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "PaymentData.h"
#include "ItemTypes.h"

#include <QCoreApplication>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>

#include <algorithm>
#include <utility>

namespace ProjectVault
{
namespace
{
constexpr int FormatVersion = 1;
constexpr int MinimumForLastFour = 8;
const auto VersionKey = QStringLiteral("version");
const auto FieldsKey = QStringLiteral("fields");
const auto Number = QStringLiteral("number");
const auto AccountNumber = QStringLiteral("accountNumber");
const auto IbanId = QStringLiteral("iban");
const auto Phrase = QStringLiteral("phrase");

QString message(const char* text)
{
    return QCoreApplication::translate("PaymentData", text);
}

void wipeValues(QMap<QString, QString>& values)
{
    for (auto& value : values) {
        value.fill(QChar());
    }
    values.clear();
}

bool allDigits(const QString& text)
{
    return !text.isEmpty() && std::all_of(text.cbegin(), text.cend(), [](QChar c) {
        return c >= QLatin1Char('0') && c <= QLatin1Char('9');
    });
}

QString withoutSeparators(const QString& text)
{
    QString compact;
    compact.reserve(text.size());
    for (const auto c : text) {
        if (!c.isSpace() && c != QLatin1Char('-')) {
            compact.append(c);
        }
    }
    return compact;
}

// The check digit every payment card number ends with.
bool passesLuhn(const QString& digits)
{
    int sum = 0;
    bool twice = false;
    for (auto it = digits.crbegin(); it != digits.crend(); ++it) {
        int digit = it->unicode() - u'0';
        if (twice) {
            digit = digit > 4 ? digit * 2 - 9 : digit * 2;
        }
        sum += digit;
        twice = !twice;
    }
    return sum % 10 == 0;
}

bool looksLikeCardNumber(const QString& number)
{
    return allDigits(number) && number.size() >= 12 && number.size() <= 19 && passesLuhn(number);
}
} // namespace

const QVector<PaymentField>& paymentFields(const QString& type)
{
    static const QVector<PaymentField> card{
        {QStringLiteral("cardholder"), QT_TRANSLATE_NOOP("QObject", "Cardholder")},
        {Number, QT_TRANSLATE_NOOP("QObject", "Card number"), true, true, PaymentFormat::CardNumber},
        {QStringLiteral("cvv"), QT_TRANSLATE_NOOP("QObject", "Security code (CVV)"), true},
        {QStringLiteral("pin"), QT_TRANSLATE_NOOP("QObject", "PIN"), true}};
    static const QVector<PaymentField> bank{
        {QStringLiteral("holder"), QT_TRANSLATE_NOOP("QObject", "Account holder")},
        {AccountNumber, QT_TRANSLATE_NOOP("QObject", "Account number"), true, true},
        {IbanId, QT_TRANSLATE_NOOP("QObject", "IBAN"), true, true, PaymentFormat::Iban},
        {QStringLiteral("bic"), QT_TRANSLATE_NOOP("QObject", "SWIFT/BIC")},
        {QStringLiteral("branch"), QT_TRANSLATE_NOOP("QObject", "Branch or routing code")},
        {QStringLiteral("pin"), QT_TRANSLATE_NOOP("QObject", "PIN"), true}};
    static const QVector<PaymentField> wallet{
        {QStringLiteral("contact"), QT_TRANSLATE_NOOP("QObject", "Phone or email"), false, true},
        {AccountNumber, QT_TRANSLATE_NOOP("QObject", "Account or merchant number"), true, true},
        {QStringLiteral("pin"), QT_TRANSLATE_NOOP("QObject", "PIN"), true},
        {QStringLiteral("password"), QT_TRANSLATE_NOOP("QObject", "Password"), true}};
    static const QVector<PaymentField> crypto{
        {QStringLiteral("address"), QT_TRANSLATE_NOOP("QObject", "Public address"), false, true},
        {Phrase, QT_TRANSLATE_NOOP("QObject", "Recovery phrase"), true, true, PaymentFormat::Words},
        {QStringLiteral("privateKey"), QT_TRANSLATE_NOOP("QObject", "Private key"), true, true},
        {QStringLiteral("passphrase"), QT_TRANSLATE_NOOP("QObject", "Extra passphrase"), true},
        {QStringLiteral("pin"), QT_TRANSLATE_NOOP("QObject", "PIN"), true}};
    static const QVector<PaymentField> none;
    const auto& name = itemType(type).name;
    return name == TypeName::PaymentCard    ? card
           : name == TypeName::BankAccount  ? bank
           : name == TypeName::OnlineWallet ? wallet
           : name == TypeName::CryptoWallet ? crypto
                                            : none;
}

PaymentData::~PaymentData()
{
    wipe();
}

PaymentData::PaymentData(PaymentData&& other) noexcept
    : values(std::exchange(other.values, {}))
    , extra(std::exchange(other.extra, {}))
    , extraFields(std::exchange(other.extraFields, {}))
{
}

PaymentData& PaymentData::operator=(PaymentData&& other) noexcept
{
    if (this != &other) {
        wipe();
        values = std::exchange(other.values, {});
        extra = std::exchange(other.extra, {});
        extraFields = std::exchange(other.extraFields, {});
    }
    return *this;
}

void PaymentData::wipe()
{
    wipeValues(values);
    // Qt gives no way to overwrite a QJsonObject; these are only released.
    extra = {};
    extraFields = {};
}

PaymentChange::~PaymentChange()
{
    wipe();
}

PaymentChange::PaymentChange(PaymentChange&& other) noexcept
    : values(std::exchange(other.values, {}))
    , cleared(std::exchange(other.cleared, {}))
{
}

PaymentChange& PaymentChange::operator=(PaymentChange&& other) noexcept
{
    if (this != &other) {
        wipe();
        values = std::exchange(other.values, {});
        cleared = std::exchange(other.cleared, {});
    }
    return *this;
}

void PaymentChange::wipe()
{
    wipeValues(values);
    cleared.clear();
}

bool PaymentChange::isEmpty() const
{
    return values.isEmpty() && cleared.isEmpty();
}

PaymentRead readPayment(const QString& type, const QString& json, PaymentData& data)
{
    data.wipe();
    const auto& fields = paymentFields(type);
    auto bytes = json.toUtf8();
    // Qt gives no way to overwrite the parsed document. It lives only until this function returns.
    const auto document = QJsonDocument::fromJson(bytes);
    bytes.fill(0);
    auto root = document.object();
    const auto version = root.take(VersionKey);
    if (fields.isEmpty() || !version.isDouble() || version.toInt() < 1) {
        return PaymentRead::Damaged;
    }
    if (version.toInt() > FormatVersion) {
        return PaymentRead::Newer;
    }
    const auto stored = root.take(FieldsKey);
    if (!stored.isObject()) {
        return PaymentRead::Damaged;
    }
    auto others = stored.toObject();
    for (const auto& field : fields) {
        const auto value = others.take(field.id);
        if (value.isUndefined()) {
            continue;
        }
        if (!value.isString()) {
            data.wipe();
            return PaymentRead::Damaged;
        }
        if (auto text = value.toString(); !text.isEmpty()) {
            data.values.insert(field.id, std::move(text));
        }
    }
    data.extra = root;
    data.extraFields = others;
    return PaymentRead::Ok;
}

QString paymentReadError(PaymentRead result)
{
    switch (result) {
    case PaymentRead::Ok:
        return {};
    case PaymentRead::Newer:
        return message("This item was saved by a newer version of Vaultwerk. Update the app to open or change it.");
    case PaymentRead::Damaged:
        break;
    }
    return message("The stored payment details are damaged. They were left as they are; restore a backup to recover them.");
}

QString writePayment(const PaymentData& data)
{
    // As in readPayment, the QJsonObject copies can only be released, not overwritten.
    auto fields = data.extraFields;
    for (auto it = data.values.cbegin(); it != data.values.cend(); ++it) {
        if (!it.value().isEmpty()) {
            fields.insert(it.key(), it.value());
        }
    }
    auto root = data.extra;
    root.insert(VersionKey, FormatVersion);
    root.insert(FieldsKey, fields);
    auto bytes = QJsonDocument(root).toJson(QJsonDocument::Compact);
    auto json = QString::fromUtf8(bytes);
    bytes.fill(0);
    return json;
}

bool mergePayment(CatalogRecord& record,
                  const QString& stored,
                  const PaymentChange& change,
                  QString& value,
                  QString& error)
{
    PaymentData data;
    if (!stored.isEmpty()) {
        if (const auto result = readPayment(record.type, stored, data); result != PaymentRead::Ok) {
            error = paymentReadError(result);
            return false;
        }
    }
    const auto drop = [&data](const QString& id) {
        if (const auto found = data.values.find(id); found != data.values.end()) {
            found->fill(QChar());
            data.values.erase(found);
        }
    };
    for (const auto& id : change.cleared) {
        drop(id);
    }
    for (const auto& field : paymentFields(record.type)) {
        const auto typed = change.values.constFind(field.id);
        if (typed == change.values.cend()) {
            continue;
        }
        if (auto cleaned = cleanPaymentValue(field.format, *typed); !cleaned.isEmpty()) {
            drop(field.id);
            data.values.insert(field.id, std::move(cleaned));
        }
    }
    error = paymentProblem(record.type, data.values);
    if (!error.isEmpty()) {
        return false;
    }
    value = writePayment(data);
    record.lastFour = paymentLastFour(record.type, data.values);
    return true;
}

QString cleanPaymentValue(PaymentFormat format, const QString& value)
{
    switch (format) {
    case PaymentFormat::CardNumber: {
        auto compact = withoutSeparators(value);
        if (allDigits(compact)) {
            return compact;
        }
        compact.fill(QChar());
        return value.trimmed();
    }
    case PaymentFormat::Iban:
        return withoutSeparators(value).toUpper();
    case PaymentFormat::Words:
        return value.simplified();
    case PaymentFormat::Plain:
        break;
    }
    return value.trimmed();
}

QString groupPaymentValue(PaymentFormat format, const QString& value)
{
    const bool card = format == PaymentFormat::CardNumber && allDigits(value);
    if (!card && format != PaymentFormat::Iban) {
        return value;
    }
    // American Express prints 4-6-5, the others groups of four.
    const bool amex = card && value.size() == 15
                      && (value.startsWith(QStringLiteral("34")) || value.startsWith(QStringLiteral("37")));
    QString grouped;
    grouped.reserve(value.size() * 5 / 4 + 1);
    for (qsizetype i = 0; i < value.size(); ++i) {
        if (i > 0 && (amex ? i == 4 || i == 10 : i % 4 == 0)) {
            grouped.append(QLatin1Char(' '));
        }
        grouped.append(value[i]);
    }
    return grouped;
}

QString paymentLastFour(const QString& type, const QMap<QString, QString>& values)
{
    const auto& name = itemType(type).name;
    const QStringList sources = name == TypeName::PaymentCard   ? QStringList{Number}
                                : name == TypeName::BankAccount ? QStringList{AccountNumber, IbanId}
                                                                : QStringList{};
    for (const auto& id : sources) {
        if (name == TypeName::PaymentCard) {
            // Anything but digits is no card number: its last characters may be another secret, such as a PIN.
            auto cleaned = cleanPaymentValue(PaymentFormat::CardNumber, values.value(id));
            const bool digits = allDigits(cleaned);
            cleaned.fill(QChar());
            if (!digits) {
                continue;
            }
        }
        QString plain;
        for (const auto c : values.value(id).toUpper()) {
            if ((c >= QLatin1Char('0') && c <= QLatin1Char('9')) || (c >= QLatin1Char('A') && c <= QLatin1Char('Z'))) {
                plain.append(c);
            }
        }
        const auto tail = plain.size() >= MinimumForLastFour ? plain.right(4) : QString();
        plain.fill(QChar());
        if (!tail.isEmpty()) {
            return tail;
        }
    }
    return {};
}

QString paymentProblem(const QString& type, const QMap<QString, QString>& values)
{
    const auto& fields = paymentFields(type);
    if (std::any_of(fields.cbegin(), fields.cend(), [&values](const PaymentField& field) {
            return field.main && !values.value(field.id).trimmed().isEmpty();
        })) {
        return {};
    }
    const auto& name = itemType(type).name;
    return name == TypeName::PaymentCard    ? message("Enter the card number.")
           : name == TypeName::BankAccount  ? message("Enter the account number or the IBAN.")
           : name == TypeName::OnlineWallet ? message("Enter the phone, email or account number.")
           : name == TypeName::CryptoWallet ? message("Enter the public address, recovery phrase or private key.")
                                            : message("This item type holds no payment details.");
}

QStringList paymentWarnings(const QString& type, const QMap<QString, QString>& values)
{
    QStringList warnings;
    for (const auto& field : paymentFields(type)) {
        auto value = cleanPaymentValue(field.format, values.value(field.id));
        if (value.isEmpty()) {
            continue;
        }
        if (field.format == PaymentFormat::CardNumber && !looksLikeCardNumber(value)) {
            warnings.append(message("This card number does not pass its check digit. Look for a typing mistake."));
        }
        if (field.format == PaymentFormat::Words) {
            // The lengths BIP 39 defines.
            static const QSet<qsizetype> usual{12, 15, 18, 21, 24};
            const auto words = value.count(QLatin1Char(' ')) + 1;
            if (!usual.contains(words)) {
                warnings.append(message("This recovery phrase has %1 words. Most have 12, 15, 18, 21 or 24.").arg(words));
            }
        }
        value.fill(QChar());
    }
    return warnings;
}

QString parseExpiry(const QString& typed)
{
    static const QRegularExpression pattern(QStringLiteral("^\\s*(0?[1-9]|1[0-2])\\s*[/-]\\s*(?:20)?([0-9]{2})\\s*$"));
    const auto match = pattern.match(typed);
    return match.hasMatch() ? QStringLiteral("20%1-%2").arg(match.captured(2), match.captured(1).rightJustified(2, QLatin1Char('0')))
                            : QString();
}

QString displayExpiry(const QString& stored)
{
    return stored.size() == 7 ? stored.right(2) + QLatin1Char('/') + stored.left(4) : QString();
}
} // namespace ProjectVault
