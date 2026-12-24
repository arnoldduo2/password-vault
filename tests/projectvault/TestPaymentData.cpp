/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/ItemTypes.h"
#include "projectvault/PaymentData.h"

#include <cstdlib>

using namespace ProjectVault;

namespace
{
void require(bool condition, const char* context)
{
    if (!condition) {
        qCritical("Payment regression: %s", context);
        std::exit(1);
    }
}

const auto CardNumber = QStringLiteral("4111 1111 1111 1111");

CatalogRecord item(const QString& type)
{
    CatalogRecord record;
    record.name = QStringLiteral("Test item");
    record.type = type;
    return record;
}

PaymentChange change(const QMap<QString, QString>& values, const QStringList& cleared = {})
{
    PaymentChange result;
    result.values = values;
    result.cleared = cleared;
    return result;
}

// Saves `values` as a new item and reads them back.
QString saveNew(CatalogRecord& record, const QMap<QString, QString>& values)
{
    QString value;
    QString error;
    require(mergePayment(record, {}, change(values), value, error) && error.isEmpty(), "save a new item");
    return value;
}
} // namespace

int main()
{
    // Every field of every type survives a round trip.
    for (const auto& type : itemTypes()) {
        require(paymentFields(type.name).isEmpty() != type.payment, "only payment types have fields");
        if (!type.payment) {
            continue;
        }
        QMap<QString, QString> values;
        for (const auto& field : paymentFields(type.name)) {
            values.insert(field.id, QStringLiteral("dummy \"%1\" \u00e9").arg(field.id));
        }
        auto record = item(type.name);
        PaymentData data;
        require(readPayment(type.name, saveNew(record, values), data) == PaymentRead::Ok, "read a saved item");
        for (const auto& field : paymentFields(type.name)) {
            require(data.values.value(field.id) == cleanPaymentValue(field.format, values.value(field.id)), "field round trip");
        }
        data.wipe();
        require(data.values.isEmpty(), "wipe empties the fields");
        // A main field is required, whichever one it is.
        for (const auto& field : paymentFields(type.name)) {
            require(paymentProblem(type.name, {{field.id, QStringLiteral("x")}}).isEmpty() == field.main, "main field");
        }
        require(!paymentProblem(type.name, {}).isEmpty(), "an empty item is refused");
    }

    // Damaged and newer values are told apart, and are never overwritten by an edit.
    {
        PaymentData data;
        const auto card = TypeName::PaymentCard;
        for (const auto& bad : {"", "not json", "[]", "{}", "{\"version\":1}", "{\"version\":\"1\",\"fields\":{}}",
                                "{\"version\":0,\"fields\":{}}", "{\"version\":1,\"fields\":[]}",
                                "{\"version\":1,\"fields\":{\"number\":\"4111111111111111\",\"pin\":1234}}"}) {
            require(readPayment(card, QString::fromLatin1(bad), data) == PaymentRead::Damaged && data.values.isEmpty(),
                    "a damaged value is refused");
        }
        require(readPayment(TypeName::ApiKey, QStringLiteral("{\"version\":1,\"fields\":{}}"), data) == PaymentRead::Damaged,
                "another type has no fields");
        const auto newer = QStringLiteral("{\"version\":2,\"fields\":{\"number\":\"4111111111111111\"}}");
        require(readPayment(card, newer, data) == PaymentRead::Newer, "a newer format is refused");
        for (const auto& stored : {newer, QStringLiteral("{\"version\":1,\"fields\":[\"secret-text\"]}")}) {
            auto record = item(card);
            record.lastFour = QStringLiteral("1111");
            QString value;
            QString error;
            require(!mergePayment(record, stored, change({{QStringLiteral("number"), CardNumber}}), value, error)
                        && value.isEmpty() && record.lastFour == QStringLiteral("1111") && !error.isEmpty()
                        && !error.contains(QStringLiteral("secret-text")),
                    "an unreadable value stops the edit without quoting it");
        }
    }

    // Blank keeps, clearing is explicit, and what this build does not know stays.
    {
        auto record = item(TypeName::PaymentCard);
        const auto stored = QStringLiteral("{\"version\":1,\"issuer\":{\"a\":[1,true]},\"fields\":{\"number\":\"4111111111111111\","
                                           "\"cvv\":\"123\",\"pin\":\"9876\",\"loyalty\":\"dummy-77\"}}");
        QString value;
        QString error;
        require(mergePayment(record, stored,
                             change({{QStringLiteral("pin"), QStringLiteral("4321")}, {QStringLiteral("cardholder"), QStringLiteral("  ")}},
                                    {QStringLiteral("cvv")}),
                             value, error),
                "edit a card");
        PaymentData data;
        require(readPayment(record.type, value, data) == PaymentRead::Ok
                    && data.values.value(QStringLiteral("number")) == QStringLiteral("4111111111111111")
                    && data.values.value(QStringLiteral("pin")) == QStringLiteral("4321")
                    && !data.values.contains(QStringLiteral("cvv")) && !data.values.contains(QStringLiteral("cardholder")),
                "blank keeps and clear removes");
        require(value.contains(QStringLiteral("\"loyalty\":\"dummy-77\"")) && value.contains(QStringLiteral("\"issuer\":{\"a\":[1,true]}")),
                "unknown fields are kept");
        require(record.lastFour == QStringLiteral("1111"), "the last four follow the stored number");
        // The only main field can't be cleared.
        require(!mergePayment(record, stored, change({}, {QStringLiteral("number")}), value, error) && !error.isEmpty(),
                "the card number can't be cleared");
        // Clearing the account number leaves the IBAN, and the last four follow it.
        auto bank = item(TypeName::BankAccount);
        const auto both = saveNew(bank, {{QStringLiteral("accountNumber"), QStringLiteral("12345678")},
                                         {QStringLiteral("iban"), QStringLiteral("gb82 west 1234 5698 7654 32")}});
        require(bank.lastFour == QStringLiteral("5678"), "last four of an account number");
        require(mergePayment(bank, both, change({}, {QStringLiteral("accountNumber")}), value, error)
                    && bank.lastFour == QStringLiteral("5432"),
                "last four of an IBAN");
    }

    // The last four never give away more than half of a number.
    {
        const auto lastFour = [](const QString& type, const char* id, const QString& number) {
            return paymentLastFour(type, {{QLatin1String(id), number}});
        };
        require(lastFour(TypeName::PaymentCard, "number", CardNumber) == QStringLiteral("1111"), "last four of a card");
        for (const auto& mixed : {"4111 1111 1111 1111 pin 9876", "4111x11111111111", "abandon abandon", "4111/1111/1111/1111"}) {
            require(lastFour(TypeName::PaymentCard, "number", QLatin1String(mixed)).isEmpty(), "a card number is digits only");
        }
        require(lastFour(TypeName::BankAccount, "accountNumber", QStringLiteral("1234567")).isEmpty(), "seven digits are too short");
        require(lastFour(TypeName::BankAccount, "accountNumber", QStringLiteral("12 34-567")).isEmpty(),
                "separators do not count");
        require(lastFour(TypeName::BankAccount, "accountNumber", QStringLiteral("12345678")) == QStringLiteral("5678"),
                "eight digits are enough");
        require(lastFour(TypeName::OnlineWallet, "accountNumber", QStringLiteral("0123456789")).isEmpty()
                    && lastFour(TypeName::CryptoWallet, "address", QStringLiteral("bc1qexampleexample")).isEmpty(),
                "wallets have no last four");
    }

    // Warnings do not block, and never quote the value.
    {
        const auto cardWarnings = [](const QString& number) {
            return paymentWarnings(TypeName::PaymentCard, {{QStringLiteral("number"), number}});
        };
        require(cardWarnings(CardNumber).isEmpty() && cardWarnings(QStringLiteral("378282246310005")).isEmpty()
                    && cardWarnings({}).isEmpty(),
                "valid card numbers pass");
        for (const auto& wrong : {"4111 1111 1111 1112", "4111", "4111x11111111111", "00000000000000000000"}) {
            const auto warnings = cardWarnings(QLatin1String(wrong));
            require(warnings.size() == 1 && !warnings.first().contains(QLatin1String(wrong)), "a mistyped card number is noticed");
        }
        const auto phraseWarnings = [](int words) {
            return paymentWarnings(TypeName::CryptoWallet,
                                   {{QStringLiteral("phrase"), QStringLiteral(" abandon \n").repeated(words)}});
        };
        for (const int words : {12, 15, 18, 21, 24}) {
            require(phraseWarnings(words).isEmpty(), "a usual phrase length passes");
        }
        for (const int words : {1, 11, 13, 25}) {
            require(phraseWarnings(words).size() == 1, "an unusual phrase length is noticed");
        }
    }

    // Grouping is for display; what is stored and copied has none.
    {
        require(cleanPaymentValue(PaymentFormat::CardNumber, QStringLiteral(" 4111-1111 1111-1111 ")) == QStringLiteral("4111111111111111"),
                "a card number is stored as plain digits");
        require(groupPaymentValue(PaymentFormat::CardNumber, QStringLiteral("4111111111111111")) == CardNumber, "groups of four");
        require(groupPaymentValue(PaymentFormat::CardNumber, QStringLiteral("378282246310005")) == QStringLiteral("3782 822463 10005"),
                "American Express groups");
        require(groupPaymentValue(PaymentFormat::Iban, QStringLiteral("GB82WEST12345698765432")) == QStringLiteral("GB82 WEST 1234 5698 7654 32"),
                "IBAN groups");
        require(groupPaymentValue(PaymentFormat::Plain, QStringLiteral("12345678")) == QStringLiteral("12345678"), "others are not grouped");
    }

    // The expiry is a month and a year, nothing else.
    {
        for (const auto& typed : {"9/27", "09/27", "09/2027", " 09 / 27 ", "09-2027"}) {
            require(parseExpiry(QLatin1String(typed)) == QStringLiteral("2027-09"), "a month is read");
        }
        for (const auto& typed : {"", "13/27", "00/27", "0927", "01/09/27", "09/1927", "9"}) {
            require(parseExpiry(QLatin1String(typed)).isEmpty(), "anything else is refused");
        }
        require(displayExpiry(QStringLiteral("2027-09")) == QStringLiteral("09/2027") && displayExpiry({}).isEmpty(), "show a month");
    }
    return 0;
}
