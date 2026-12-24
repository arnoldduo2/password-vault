/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "ImportParsers.h"
#include "CatalogStore.h"
#include "PaymentData.h"
#include "format/CsvParser.h"

#include <QBuffer>
#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QStringDecoder>
#include <QUrl>

#include <algorithm>
#include <cmath>
#include <optional>

namespace ProjectVault
{
namespace
{
constexpr int MaxUrlLength = 2048;

QString message(const char* text)
{
    return QCoreApplication::translate("Import", text);
}

ImportResult failure(const QString& error)
{
    ImportResult result;
    result.error = error;
    return result;
}

// Empty when the bytes are acceptable text; nothing else about the content is assumed.
QString textError(const QByteArray& data)
{
    if (data.size() > MaxImportBytes) {
        return message("The file is larger than 10 MB.");
    }
    if (data.isEmpty()) {
        return message("The file is empty.");
    }
    QStringDecoder decoder(QStringDecoder::Utf8);
    QString text = decoder(data);
    const bool valid = !decoder.hasError() && !data.contains('\0');
    text.fill(QChar());
    return valid ? QString() : message("The file is not UTF-8 text. Export it again as a UTF-8 CSV or JSON file.");
}

std::optional<CsvTable> readCsv(const QByteArray& data, QString& error)
{
    error = textError(data);
    if (!error.isEmpty()) {
        return std::nullopt;
    }
    QByteArray copy = data;
    QBuffer buffer(&copy);
    CsvParser parser;
    // The core parser skips comment lines, but in an export a leading '#' is data: use a noncharacter.
    parser.setComment(QChar(0xFFFF));
    if (!parser.parse(&buffer)) {
        error = message("The CSV file is damaged (check for an unmatched quote).");
        return std::nullopt;
    }
    auto table = parser.getCsvTable();
    if (table.isEmpty()) {
        error = message("The file is empty.");
        return std::nullopt;
    }
    if (table.size() > MaxImportItems + 1) {
        error = message("The file has more than 5000 rows. Split it and import the parts.");
        return std::nullopt;
    }
    // A row with more cells than the header would put values under the wrong column.
    qsizetype width = table.first().size();
    while (width > 0 && table.first().at(width - 1).trimmed().isEmpty()) {
        --width;
    }
    for (const auto& row : std::as_const(table)) {
        for (qsizetype i = width; i < row.size(); ++i) {
            if (!row.at(i).isEmpty()) {
                error = message("The CSV file is damaged: a row has more columns than the header.");
                return std::nullopt;
            }
        }
    }
    table.first().resize(width);
    return table;
}

void appendLine(QString& text, const QString& line)
{
    if (line.isEmpty()) {
        return;
    }
    if (!text.isEmpty()) {
        text += QLatin1Char('\n');
    }
    text += line;
}

// The first usable address becomes the item's console URL, without sign-in information, query or fragment.
// Every other link is written to the notes, so none is lost.
void addLink(ImportItem& item, QString link)
{
    link = link.trimmed();
    if (link.isEmpty()) {
        return;
    }
    static const QRegularExpression bare(QStringLiteral("^[A-Za-z0-9.-]+\\.[A-Za-z]{2,}(:[0-9]+)?([/?#].*)?$"));
    QUrl url(bare.match(link).hasMatch() ? QStringLiteral("https://") + link : link, QUrl::TolerantMode);
    if (url.scheme() == QStringLiteral("https")) {
        url.setUserInfo(QString());
        url.setQuery(QString());
        url.setFragment(QString());
        const auto cleaned = url.toString(QUrl::FullyEncoded);
        if (cleaned.size() <= MaxUrlLength && validConsoleUrl(cleaned)) {
            if (item.url.isEmpty()) {
                item.url = cleaned;
            } else if (item.url != cleaned) {
                appendLine(item.notes, message("Link: %1").arg(cleaned));
            }
            return;
        }
    }
    static const QRegularExpression signIn(QStringLiteral("^([A-Za-z][A-Za-z0-9+.-]*://)[^/?#]*@"));
    link.replace(signIn, QStringLiteral("\\1"));
    appendLine(item.notes, message("Link: %1").arg(link));
}

// Names the item, turns a text-only entry into a secure note and drops entries that hold nothing.
void addItem(ImportResult& result, ImportItem item, const QStringList& links, bool secureNote)
{
    static const QRegularExpression list(QStringLiteral(",(?=[A-Za-z][A-Za-z0-9+.-]*://)"));
    QString host;
    bool linked = false;
    for (const auto& link : links) {
        for (const auto& part : link.split(list)) {
            const auto address = part.trimmed();
            if (address.isEmpty()) {
                continue;
            }
            linked = true;
            if (host.isEmpty()) {
                host = QUrl(address.contains(QStringLiteral("://")) ? address : QStringLiteral("https://") + address)
                           .host();
            }
            addLink(item, address);
        }
    }
    item.name = item.name.trimmed();
    item.username = item.username.trimmed();
    item.totp = item.totp.trimmed();
    const bool signIn = !item.username.isEmpty() || !item.password.isEmpty() || !item.totp.isEmpty();
    const bool text = !item.notes.isEmpty() || !item.secret.isEmpty();
    item.secureNote = secureNote || (!item.card && !signIn && !linked && text);
    if (item.secureNote) {
        QString body = item.notes;
        appendLine(body, item.secret);
        item.secret = body;
        item.notes.clear();
    } else if (!item.card && !signIn && !linked && !text) {
        ++result.dropped;
        return;
    }
    if (item.name.isEmpty()) {
        item.name = !host.isEmpty()            ? host
                    : !item.username.isEmpty() ? item.username
                                               : message("Imported item");
    }
    result.items.append(std::move(item));
}

int column(const CsvRow& header, const char* name)
{
    for (int i = 0; i < header.size(); ++i) {
        if (header.at(i).trimmed().compare(QLatin1String(name), Qt::CaseInsensitive) == 0) {
            return i;
        }
    }
    return -1;
}

QString cell(const CsvRow& row, int index)
{
    return index >= 0 && index < row.size() ? row.at(index) : QString();
}

ImportResult parseCsv(ImportFormat format, const QByteArray& data, const ImportMapping& mapping)
{
    ImportResult result;
    const auto table = readCsv(data, result.error);
    if (!table) {
        return result;
    }
    const auto& header = table->first();
    ImportMapping columns;
    int type = -1;
    int fields = -1;
    bool recognised = false;
    switch (format) {
    case ImportFormat::BrowserCsv:
        columns = {column(header, "name"), column(header, "url"), column(header, "username"),
                   column(header, "password"), -1, column(header, "note")};
        recognised = columns.url >= 0 && columns.username >= 0 && columns.password >= 0;
        break;
    case ImportFormat::BitwardenCsv:
        columns = {column(header, "name"), column(header, "login_uri"), column(header, "login_username"),
                   column(header, "login_password"), column(header, "login_totp"), column(header, "notes")};
        type = column(header, "type");
        fields = column(header, "fields");
        recognised = type >= 0 && columns.name >= 0 && columns.username >= 0 && columns.password >= 0;
        break;
    case ImportFormat::LastPassCsv:
        columns = {column(header, "name"), column(header, "url"), column(header, "username"),
                   column(header, "password"), column(header, "totp"), column(header, "extra")};
        recognised = columns.name >= 0 && columns.url >= 0 && columns.password >= 0 && columns.notes >= 0;
        break;
    case ImportFormat::OnePasswordCsv:
        columns = {column(header, "title"), column(header, "url"), column(header, "username"),
                   column(header, "password"), column(header, "otpauth"), column(header, "notes")};
        if (columns.url < 0) {
            columns.url = column(header, "website");
        }
        recognised = columns.name >= 0 && columns.username >= 0 && columns.password >= 0;
        break;
    case ImportFormat::GenericCsv: {
        columns = mapping;
        const int chosen[] = {mapping.name, mapping.url, mapping.username, mapping.password, mapping.totp, mapping.notes};
        recognised = (mapping.password >= 0 || mapping.notes >= 0)
                     && std::all_of(std::begin(chosen), std::end(chosen),
                                    [&header](int index) { return index < header.size(); });
        break;
    }
    case ImportFormat::BitwardenJson:
        break;
    }
    if (!recognised) {
        return failure(format == ImportFormat::GenericCsv
                           ? message("Choose the columns that hold the password or the notes.")
                           : message("The columns do not match this source. Check the source, or use Other CSV."));
    }
    for (int i = 1; i < table->size(); ++i) {
        const auto& row = table->at(i);
        ImportItem item;
        item.name = cell(row, columns.name);
        item.username = cell(row, columns.username);
        item.password = cell(row, columns.password);
        item.totp = cell(row, columns.totp);
        item.notes = cell(row, columns.notes);
        // Bitwarden's CSV does not say which custom fields were hidden, so all are stored as a value.
        item.secret = cell(row, fields);
        auto link = cell(row, columns.url);
        bool note = cell(row, type).compare(QStringLiteral("note"), Qt::CaseInsensitive) == 0;
        if (format == ImportFormat::LastPassCsv && link == QStringLiteral("http://sn")) {
            link.clear();
            note = true;
        }
        addItem(result, std::move(item), {link}, note);
    }
    return result;
}

// Bitwarden leaves an empty value out or writes null. Anything else of the wrong kind cannot be taken over, and is
// counted in `unreadable` so that nobody deletes the file believing it was imported in full.
bool absent(const QJsonValue& value)
{
    return value.isNull() || value.isUndefined();
}

QString jsonText(const QJsonValue& value, int& unreadable)
{
    if (!value.isString() && !absent(value)) {
        ++unreadable;
    }
    return value.toString();
}

QJsonObject jsonObject(const QJsonValue& value, int& unreadable)
{
    if (!value.isObject() && !absent(value)) {
        ++unreadable;
    }
    return value.toObject();
}

QJsonArray jsonArray(const QJsonValue& value, int& unreadable)
{
    if (!value.isArray() && !absent(value)) {
        ++unreadable;
    }
    return value.toArray();
}

// Card details are text; a whole number that JSON holds exactly is accepted as well.
QString cardText(const QJsonValue& value, int& unreadable)
{
    constexpr double MaxExact = 9007199254740991.0;
    if (const auto number = value.toDouble(-1); value.isDouble() && number >= 0 && number <= MaxExact
                                                && std::floor(number) == number) {
        return QString::number(value.toInteger());
    }
    return jsonText(value, unreadable);
}

// Nothing the card holds is lost: a brand has no field of its own and is no bank, so it goes to the notes, and a card
// without a number, which a payment item needs, becomes a secure note.
void readCard(ImportItem& item, const QJsonObject& card, int& unreadable)
{
    const auto text = [&card, &unreadable](const char* name) {
        return cardText(card.value(QLatin1String(name)), unreadable).trimmed();
    };
    if (const auto brand = text("brand"); !brand.isEmpty()) {
        appendLine(item.notes, message("Brand: %1").arg(brand));
    }
    const auto month = text("expMonth");
    const auto year = text("expYear");
    const auto expiry = month + QLatin1Char('/') + year;
    item.expires = parseExpiry(expiry);
    if (item.expires.isEmpty() && !(month.isEmpty() && year.isEmpty())) {
        // Longer than a month can be: it may be anything, so it is stored as a value.
        appendLine(expiry.size() > 7 ? item.secret : item.notes, message("Expiry in the export: %1").arg(expiry));
    }
    item.cardholder = text("cardholderName");
    item.cardNumber = cleanPaymentValue(PaymentFormat::CardNumber, text("number"));
    item.cardCode = text("code");
    item.card = !item.cardNumber.isEmpty();
    if (item.card) {
        return;
    }
    if (!item.cardholder.isEmpty()) {
        appendLine(item.secret, message("Cardholder: %1").arg(item.cardholder));
    }
    if (!item.cardCode.isEmpty()) {
        appendLine(item.secret, message("Security code (CVV): %1").arg(item.cardCode));
    }
    if (!item.expires.isEmpty()) {
        appendLine(item.secret, message("Expires: %1").arg(displayExpiry(item.expires)));
    }
    for (auto* text : {&item.cardholder, &item.cardCode, &item.expires}) {
        text->fill(QChar());
        text->clear();
    }
}

// Read here rather than through the core BitwardenReader, which opens a path itself (no size limit on what it
// reads) and drops the item type.
ImportResult parseBitwardenJson(const QByteArray& data)
{
    const auto error = textError(data);
    if (!error.isEmpty()) {
        return failure(error);
    }
    QJsonParseError parse{};
    const auto root = QJsonDocument::fromJson(data, &parse).object();
    if (parse.error != QJsonParseError::NoError) {
        return failure(message("The JSON file is damaged."));
    }
    if (root.value(QStringLiteral("encrypted")).toBool()) {
        return failure(message("This export is encrypted. In Bitwarden, export again as unencrypted .json."));
    }
    if (!root.value(QStringLiteral("items")).isArray()) {
        return failure(message("This is not a Bitwarden JSON export."));
    }
    const auto items = root.value(QStringLiteral("items")).toArray();
    if (items.size() > MaxImportItems) {
        return failure(message("The file has more than 5000 items."));
    }
    ImportResult result;
    for (const auto& value : items) {
        if (!value.isObject()) {
            return failure(message("This is not a Bitwarden JSON export."));
        }
        const auto object = value.toObject();
        const int type = object.value(QStringLiteral("type")).toInt();
        if (type != 1 && type != 2 && type != 3) {
            ++result.unsupported;
            continue;
        }
        ImportItem item;
        QStringList links;
        auto& unreadable = result.unreadable;
        const auto text = [&unreadable](const QJsonObject& from, const char* name) {
            return jsonText(from.value(QLatin1String(name)), unreadable);
        };
        item.name = text(object, "name");
        // A payment card shows only its last four, bank and expiry without a prompt, so its notes and every custom
        // field are stored like a value.
        const bool card = type == 3;
        (card ? item.secret : item.notes) = text(object, "notes");
        for (const auto& fieldValue : jsonArray(object.value(QStringLiteral("fields")), unreadable)) {
            const auto field = jsonObject(fieldValue, unreadable);
            const auto name = text(field, "name");
            if (const auto content = text(field, "value"); !content.isEmpty()) {
                appendLine(card || field.value(QStringLiteral("type")).toInt() == 1 ? item.secret : item.notes,
                           QStringLiteral("%1: %2").arg(name, content));
            }
        }
        if (type == 1) {
            const auto login = jsonObject(object.value(QStringLiteral("login")), unreadable);
            item.username = text(login, "username");
            item.password = text(login, "password");
            item.totp = text(login, "totp");
            for (const auto& uri : jsonArray(login.value(QStringLiteral("uris")), unreadable)) {
                links.append(text(jsonObject(uri, unreadable), "uri"));
            }
            if (const auto passkeys = jsonArray(login.value(QStringLiteral("fido2Credentials")), unreadable).size();
                passkeys > 0) {
                result.passkeys += static_cast<int>(passkeys);
                appendLine(item.notes, message("The passkey of this login was not imported."));
            }
        } else if (card) {
            readCard(item, jsonObject(object.value(QStringLiteral("card")), unreadable), unreadable);
        }
        result.oldPasswords +=
            static_cast<int>(jsonArray(object.value(QStringLiteral("passwordHistory")), unreadable).size());
        addItem(result, std::move(item), links, type == 2);
    }
    return result;
}
} // namespace

ImportResult parseImport(ImportFormat format, const QByteArray& data, const ImportMapping& mapping)
{
    auto result = format == ImportFormat::BitwardenJson ? parseBitwardenJson(data) : parseCsv(format, data, mapping);
    if (result.error.isEmpty() && result.items.isEmpty()) {
        result.error = message("There is nothing in this file that can be imported.");
    }
    return result;
}

QStringList importCsvHeaders(const QByteArray& data, QString& error)
{
    const auto table = readCsv(data, error);
    return table ? QStringList(table->first()) : QStringList();
}

void wipeImport(QVector<ImportItem>& items)
{
    for (auto& item : items) {
        for (auto* text : {&item.username, &item.password, &item.totp, &item.notes, &item.secret, &item.cardholder,
                           &item.cardNumber, &item.cardCode}) {
            text->fill(QChar());
        }
    }
    items.clear();
}
} // namespace ProjectVault
