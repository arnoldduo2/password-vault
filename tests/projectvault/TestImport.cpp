/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

// Every fixture here is made up.

#include "projectvault/CatalogStore.h"
#include "projectvault/ImportParsers.h"
#include "projectvault/ImportService.h"
#include "projectvault/ItemTypes.h"
#include "projectvault/PayloadStore.h"
#include "projectvault/PaymentData.h"
#include "crypto/Crypto.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QTemporaryDir>

#include <algorithm>
#include <cstdlib>

using namespace ProjectVault;

namespace
{
void require(bool condition, const char* context)
{
    if (!condition) {
        qCritical("Import regression: %s", context);
        std::exit(1);
    }
}

QString s(const char* text)
{
    return QString::fromUtf8(text);
}

void rejected(ImportFormat format, const QByteArray& data, const char* context, const ImportMapping& mapping = {})
{
    const auto result = parseImport(format, data, mapping);
    require(!result.error.isEmpty() && result.items.isEmpty(), context);
}

void testBrowserCsv()
{
    const auto result = parseImport(
        ImportFormat::BrowserCsv,
        "\xEF\xBB\xBFname,url,username,password,note\r\n"
        "Example,https://example.test/login?next=a#top,ada@example.test,\"pa,ss \"\"one\"\"\",\"line one\r\nline two\"\r\n"
        ",http://plain.example.test/,bob,pw-two,\r\n"
        "Phone app,android://AbC==@com.example.app/,cleo,pw-three,\r\n"
        "#hash,example.test/path,#dana,#pw,\r\n"
        "Empty row,,,,\r\n");
    require(result.error.isEmpty() && result.items.size() == 4, "browser rows");
    require(result.dropped == 1, "a row with nothing to save is counted");
    const auto& first = result.items[0];
    require(first.name == s("Example") && first.url == s("https://example.test/login"), "query and fragment dropped");
    require(first.username == s("ada@example.test") && first.password == s("pa,ss \"one\""), "quoted values");
    require(first.notes == s("line one\nline two") && !first.secureNote, "multi-line note");
    const auto& plain = result.items[1];
    require(plain.name == s("plain.example.test") && plain.url.isEmpty(), "name from the host; http is not a console URL");
    require(plain.notes.contains(s("http://plain.example.test/")), "http link kept in notes");
    require(result.items[2].url.isEmpty() && result.items[2].notes.contains(s("android://")), "android link kept in notes");
    require(!result.items[2].notes.contains(s("AbC==")), "link sign-in information dropped");
    require(result.items[3].name == s("#hash") && result.items[3].url == s("https://example.test/path")
                && result.items[3].password == s("#pw"),
            "a leading # is data, and a bare address becomes https");

    rejected(ImportFormat::BrowserCsv, "name,website\nx,y\n", "wrong headers");
    rejected(ImportFormat::BrowserCsv, "name,url,username,password\nx,y,z,\"open\n", "unterminated quote");
    rejected(ImportFormat::BrowserCsv, "name,url,username,password\nx,y,z,p,extra\n", "too many columns");
    rejected(ImportFormat::BrowserCsv, "name,url,username,password\nx,y,z,\"a\"b\n", "text after a quote");
    rejected(ImportFormat::BrowserCsv, QByteArray(), "empty file");
    rejected(ImportFormat::BrowserCsv, "name,url,username,password\n", "header only");
    rejected(ImportFormat::BrowserCsv, QByteArray("name,url,username,password\nx,y,z,a\0b\n", 36), "NUL byte");
    rejected(ImportFormat::BrowserCsv, "name,url,username,password\nx,y,z,\xff\xfe\n", "not UTF-8");
    rejected(ImportFormat::BrowserCsv,
             "name,url,username,password\n" + QByteArray(MaxImportBytes, 'a'),
             "oversized file");
    rejected(ImportFormat::BrowserCsv,
             "name,url,username,password\n" + QByteArray("n,u,x,p\n").repeated(MaxImportItems + 1),
             "too many rows");

    QElapsedTimer timer;
    timer.start();
    const auto large = parseImport(
        ImportFormat::BrowserCsv,
        "name,url,username,password\n"
            + QByteArray("Example site,https://example.test/login,someone@example.test,a-made-up-password\n")
                  .repeated(MaxImportItems));
    require(large.items.size() == MaxImportItems, "largest accepted file");
    require(timer.elapsed() < 20000, "largest accepted file parses in reasonable time");
}

void testBitwardenJson()
{
    const auto result = parseImport(ImportFormat::BitwardenJson, R"({
  "encrypted": false,
  "folders": [],
  "items": [
    {"type": 1, "name": "Forge", "notes": "work",
     "fields": [{"name": "team", "value": "blue", "type": 0}, {"name": "pin", "value": "0042", "type": 1}],
     "login": {"uris": [{"uri": "https://forge.example.test/in?x=1"}, {"uri": "androidapp://com.example.forge"}],
               "username": "ada", "password": "pw-forge", "totp": "JBSWY3DPEHPK3PXP"}},
    {"type": 2, "name": "Door", "notes": "the code is 1234", "secureNote": {"type": 0}},
    {"type": 3, "name": "Card", "card": {"number": "4111111111111111"}},
    {"type": 4, "name": "Me", "identity": {"firstName": "A"}}
  ]
})");
    require(result.error.isEmpty() && result.items.size() == 3 && result.unsupported == 1 && result.passkeys == 0,
            "bitwarden items");
    const auto& login = result.items[0];
    require(login.url == s("https://forge.example.test/in") && login.password == s("pw-forge")
                && login.totp == s("JBSWY3DPEHPK3PXP"),
            "bitwarden login");
    require(login.notes.contains(s("work")) && login.notes.contains(s("team: blue"))
                && login.notes.contains(s("androidapp://com.example.forge")),
            "bitwarden notes, fields and extra links");
    require(login.secret == s("pin: 0042") && !login.notes.contains(s("0042")), "hidden field stays out of the notes");
    require(result.items[1].secureNote && result.items[1].secret == s("the code is 1234")
                && result.items[1].notes.isEmpty(),
            "bitwarden secure note");

    rejected(ImportFormat::BitwardenJson, R"({"encrypted": true, "items": []})", "encrypted export");
    rejected(ImportFormat::BitwardenJson, R"({"items": [{"type": 1, "name": "x")", "truncated JSON");
    rejected(ImportFormat::BitwardenJson, "[1,2]", "not an object");
    rejected(ImportFormat::BitwardenJson, R"({"items": "none"})", "items is not a list");
    rejected(ImportFormat::BitwardenJson, QByteArray(100000, '['), "deeply nested JSON");
    rejected(ImportFormat::BitwardenJson, R"({"items": []})", "no items");
}

void testBitwardenCards()
{
    const auto result = parseImport(ImportFormat::BitwardenJson, R"({"items": [
    {"type": 3, "name": "Everyday", "notes": "for travel",
     "fields": [{"name": "limit", "value": "low", "type": 0}, {"name": "pin", "value": "0042", "type": 1}],
     "card": {"cardholderName": " Test Person ", "brand": "Visa", "number": "4111 1111 1111 1111",
              "expMonth": "9", "expYear": "2027", "code": "123"}},
    {"type": 3, "name": "Numbers", "card": {"number": "5555555555554444", "expMonth": 12, "expYear": 2030, "code": 456}},
    {"type": 3, "name": "Bad month", "card": {"number": "4111111111111111", "expMonth": "13", "expYear": "2027"}},
    {"type": 3, "name": "Only a year", "card": {"number": "4111111111111111", "expMonth": null, "expYear": "2027"}},
    {"type": 3, "name": "Odd month", "card": {"number": "4111111111111111", "expMonth": "code 987", "expYear": "1"}},
    {"type": 3, "name": "No number", "notes": "blue one",
     "card": {"cardholderName": "Test Person", "brand": "Visa", "expMonth": "1", "expYear": "2028", "code": "321"}},
    {"type": 3, "name": "Nothing", "card": {"cardholderName": null, "number": null}},
    {"type": 3, "name": "Not an object", "card": 7},
    {"type": 3, "name": "", "card": {"number": "4111111111111111"}},
    {"type": 5, "name": "SSH", "sshKey": {}}
  ]})");
    require(result.error.isEmpty() && result.items.size() == 7 && result.dropped == 2 && result.unsupported == 1,
            "partial cards never stop the import");
    const auto& card = result.items[0];
    require(card.card && !card.secureNote && card.cardNumber == s("4111111111111111")
                && card.cardholder == s("Test Person") && card.cardCode == s("123") && card.expires == s("2027-09"),
            "card fields");
    require(card.notes == s("Brand: Visa") && card.secret == s("for travel\nlimit: low\npin: 0042"),
            "a card's notes and every custom field are encrypted; the brand is not taken for a bank");
    require(result.unreadable == 1, "a card that is not an object is counted");
    require(result.items[1].expires == s("2030-12") && result.items[1].cardCode == s("456"), "numbers instead of text");
    require(result.items[2].card && result.items[2].expires.isEmpty()
                && result.items[2].notes == s("Expiry in the export: 13/2027"),
            "an impossible month is kept as text");
    require(result.items[3].expires.isEmpty() && result.items[3].notes == s("Expiry in the export: /2027"), "no month");
    require(result.items[4].notes.isEmpty() && result.items[4].secret == s("Expiry in the export: code 987/1"),
            "text that is no date is not put in the notes");
    const auto& note = result.items[5];
    require(note.secureNote && !note.card && note.notes.isEmpty() && note.cardCode.isEmpty()
                && note.secret
                       == s("Brand: Visa\nblue one\nCardholder: Test Person\nSecurity code (CVV): 321\nExpires: 01/2028"),
            "a card without a number becomes a secure note with everything in it");
    require(result.items[6].card && result.items[6].name == s("Imported item"), "a card without a name");
    for (const auto& item : result.items) {
        for (const auto* secret : {"4111", "5555", "Test Person", "123", "456", "321"}) {
            require(!item.notes.contains(s(secret)) && !item.name.contains(s(secret)) && !item.expires.contains(s(secret)),
                    "no encrypted field in the catalog text");
        }
    }
}

// Values of the wrong kind are left out, and each one is counted.
void testBitwardenUnreadable()
{
    const auto count = [](const char* item) {
        const auto result = parseImport(ImportFormat::BitwardenJson, "{\"items\": [" + QByteArray(item) + "]}");
        require(result.error.isEmpty() && result.items.size() == 1, "the rest of the entry is imported");
        return result.unreadable;
    };
    require(count(R"({"type": 1, "name": "A", "notes": null, "fields": null, "passwordHistory": null,
                     "login": {"username": "ada", "password": "pw", "totp": null, "uris": null}})") == 0,
            "empty values are not left out");
    require(count(R"({"type": 1, "name": "A", "login": {"username": "ada"},
                     "fields": [{"name": "a", "value": 42, "type": 0}, {"name": "b", "value": true, "type": 1},
                                {"name": "c", "value": ["x"], "type": 0}, 7, {"name": "d", "value": null, "type": 3},
                                {"name": "e", "value": "text", "type": 0}]})") == 4,
            "custom fields that are not text");
    require(count(R"({"type": 1, "name": "A", "notes": 5, "fields": {}, "passwordHistory": "x",
                     "login": {"username": "ada", "password": 12, "uris": [{"uri": 1}, "x"]}})") == 6,
            "other values of a login");
    require(count(R"({"type": 1, "name": "A", "notes": "kept", "login": "x"})") == 1, "a login that is not an object");
    require(count(R"({"type": 3, "name": "A", "card": {"number": "4111111111111111", "code": 12.5, "expMonth": 9,
                     "expYear": 2030, "brand": true, "cardholderName": -1}})") == 3,
            "fractional and negative numbers and a truth value in a card");
    require(count(R"({"type": 3, "name": "A", "card": {"number": 41111111111111111111, "code": "123"}})") == 1,
            "a number JSON cannot hold exactly");
    require(count(R"({"type": 3, "name": "A", "card": {"number": 4111111111111111, "code": 123}})") == 0,
            "whole numbers are read");
}

void testBitwardenSkipped()
{
    const auto result = parseImport(ImportFormat::BitwardenJson, R"({"items": [
    {"type": 1, "name": "Forge", "passwordHistory": [{"password": "old-one"}, {"password": "old-two"}],
     "login": {"username": "ada", "password": "pw-forge",
               "fido2Credentials": [{"keyValue": "made-up-passkey"}, {"keyValue": "made-up-second"}]}},
    {"type": 1, "name": "Plain", "login": {"username": "bob", "password": "pw", "fido2Credentials": []}}
  ]})");
    require(result.items.size() == 2 && result.passkeys == 2 && result.oldPasswords == 2, "passkeys and old passwords counted");
    require(result.items[0].username == s("ada") && result.items[0].password == s("pw-forge")
                && !result.items[0].notes.contains(s("made-up")) && !result.items[0].notes.contains(s("old-")),
            "the login itself is imported");
}

void testOtherCsv()
{
    auto result = parseImport(
        ImportFormat::BitwardenCsv,
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"
        ",,login,Forge,,pin: 0042,0,\"https://forge.example.test/,https://alt.example.test/\",ada,pw,JBSWY3DPEHPK3PXP\n"
        ",,note,Door,code 1234,,0,,,,\n");
    require(result.error.isEmpty() && result.items.size() == 2, "bitwarden csv rows");
    require(result.items[0].url == s("https://forge.example.test/")
                && result.items[0].notes.contains(s("https://alt.example.test/"))
                && result.items[0].secret == s("pin: 0042") && result.items[0].totp == s("JBSWY3DPEHPK3PXP"),
            "bitwarden csv login");
    require(result.items[1].secureNote && result.items[1].secret == s("code 1234"), "bitwarden csv note");

    result = parseImport(ImportFormat::LastPassCsv,
                         "url,username,password,totp,extra,name,grouping,fav\n"
                         "https://shop.example.test,ada,pw,JBSWY3DPEHPK3PXP,memo,Shop,,0\n"
                         "http://sn,,,,alarm 9876,Alarm,Home,0\n");
    require(result.error.isEmpty() && result.items.size() == 2, "lastpass rows");
    require(result.items[0].name == s("Shop") && result.items[0].notes == s("memo")
                && result.items[0].totp == s("JBSWY3DPEHPK3PXP"),
            "lastpass login");
    require(result.items[1].secureNote && result.items[1].secret == s("alarm 9876") && result.items[1].url.isEmpty()
                && result.items[1].notes.isEmpty(),
            "lastpass secure note");

    result = parseImport(ImportFormat::OnePasswordCsv,
                         "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n"
                         "Mail,mail.example.test,ada,pw,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP,false,false,,hi\n"
                         "Note,,,,,false,false,,only text\n");
    require(result.error.isEmpty() && result.items.size() == 2, "1password rows");
    require(result.items[0].url == s("https://mail.example.test") && result.items[0].totp.startsWith(s("otpauth://"))
                && result.items[0].notes == s("hi"),
            "1password login");
    require(result.items[1].secureNote && result.items[1].secret == s("only text"), "1password note");
    rejected(ImportFormat::LastPassCsv, "Title,Url,Username,Password\na,b,c,d\n", "lastpass headers");
    rejected(ImportFormat::OnePasswordCsv, "a,b\n1,2\n", "1password headers");

    const QByteArray generic = "Site;Who;Secret\n";
    QString error;
    require(importCsvHeaders("Site,Who,Secret\na,b,c\n", error) == QStringList({s("Site"), s("Who"), s("Secret")})
                && error.isEmpty(),
            "generic headers");
    require(importCsvHeaders("\"open\n", error).isEmpty() && !error.isEmpty(), "malformed headers");
    ImportMapping mapping;
    mapping.url = 0;
    mapping.username = 1;
    mapping.password = 2;
    result = parseImport(ImportFormat::GenericCsv, "Site,Who,Secret\nhttps://a.example.test,ada,pw\n", mapping);
    require(result.error.isEmpty() && result.items.size() == 1 && result.items[0].username == s("ada")
                && result.items[0].password == s("pw") && result.items[0].name == s("a.example.test"),
            "generic mapping");
    rejected(ImportFormat::GenericCsv, "Site,Who\na,b\n", "no column chosen");
    mapping.password = 7;
    rejected(ImportFormat::GenericCsv, "Site,Who\na,b\n", "column outside the file", mapping);
}

ImportItem login(const char* name, const char* url, const char* username, const char* password)
{
    ImportItem item;
    item.name = s(name);
    item.url = s(url);
    item.username = s(username);
    item.password = s(password);
    return item;
}

void testDuplicates()
{
    // Within one file only an exact repeat is left out: any difference in content is another entry.
    auto base = login("Forge", "https://forge.example.test", "bob", "2");
    auto otherSeed = base;
    otherSeed.totp = s("JBSWY3DPEHPK3PXP");
    auto otherSecret = base;
    otherSecret.secret = s("pin: 1");
    auto otherNotes = base;
    otherNotes.notes = s("spare");
    const QVector<ImportItem> items{base,
                                    login("Forge", "https://www.forge.example.test/x", "Bob", "2"),
                                    login("Forge", "https://forge.example.test", "bob", "3"),
                                    otherSeed,
                                    otherSecret,
                                    otherNotes,
                                    login("Forge", "https://else.example.test", "bob", "2")};
    require(importDuplicates(items) == QSet<int>({1}), "only identical entries repeat");

    // Without a site the name keeps entries apart, and a shared fallback name never joins different ones.
    ImportItem note;
    note.name = s("Imported item");
    note.secureNote = true;
    note.secret = s("first");
    auto otherNote = note;
    otherNote.secret = s("second");
    require(importDuplicates({note,
                              otherNote,
                              note,
                              login("Imported item", "", "", "a"),
                              login("Imported item", "", "", "b"),
                              login("Home", "", "u", "p"),
                              login("Office", "", "u", "p")})
                == QSet<int>({2}),
            "no dedupe by name alone");

    CatalogRecord saved;
    saved.name = s("Forge");
    saved.isAccount = true;
    saved.consoleUrl = s("https://forge.example.test/in");
    saved.username = s("Bob");
    require(importPossibleDuplicates(items, {saved}) == QSet<int>({0, 1, 2, 3, 4, 5}), "same site and username");
}

QSharedPointer<CompositeKey> keyFor(const QString& password)
{
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(password));
    return key;
}

QStringList payloadFiles(const CatalogStore& store)
{
    return store.payloadDirectory().entryList(QDir::Files, QDir::Name);
}

// Against the vault, an item is a duplicate only when everything it carries is already stored.
void testSavedDuplicates()
{
    QTemporaryDir directory;
    require(directory.isValid(), "temporary directory");
    const auto password = s("made-up master password");
    const auto key = keyFor(password);
    CatalogStore store(directory.filePath(s("catalog.kdbx")));
    QString error;
    require(store.open(password, true, error), "create");

    auto forge = login("Forge", "https://forge.example.test", "ada", "pw-forge");
    forge.totp = s("JBSWY3DPEHPK3PXP");
    forge.secret = s("pin: 0042");
    forge.notes = QString(5000, QLatin1Char('n'));
    ImportItem note;
    note.name = s("Door");
    note.secureNote = true;
    note.secret = s("the code is 1234");
    const auto empty = login("Empty password", "", "bob", "");
    const QVector<ImportItem> saved{forge, note, empty};
    require(importSavedDuplicates(store, store.payloadDirectory(), key, saved) == QSet<int>(), "empty vault");
    require(commitImport(store, store.payloadDirectory(), key, saved, error), "import");
    require(importSavedDuplicates(store, store.payloadDirectory(), key, saved) == QSet<int>({0, 1, 2}),
            "the same file again");

    auto changedPassword = forge;
    changedPassword.password = s("pw-new");
    auto changedSeed = forge;
    changedSeed.totp = s("GEZDGNBVGY3TQOJQ");
    auto changedSecret = forge;
    changedSecret.secret = s("pin: 9999");
    auto changedNotes = forge;
    changedNotes.notes[4999] = QLatin1Char('m');
    auto changedNote = note;
    changedNote.secret = s("the code is 9999");
    require(importSavedDuplicates(store,
                                  store.payloadDirectory(),
                                  key,
                                  {changedPassword, changedSeed, changedSecret, changedNotes, changedNote})
                == QSet<int>(),
            "different content is not a duplicate");
    require(!importSavedDuplicates(store, store.payloadDirectory(), keyFor(s("other")), saved), "wrong key");
}

ImportItem card(const char* name, const char* number, const char* expires)
{
    ImportItem item;
    item.card = true;
    item.name = s(name);
    item.cardNumber = s(number);
    item.cardholder = s("Test Person");
    item.cardCode = s("123");
    item.expires = s(expires);
    return item;
}

void testCards()
{
    QTemporaryDir directory;
    require(directory.isValid(), "temporary directory");
    const auto password = s("made-up master password");
    const auto key = keyFor(password);
    CatalogStore store(directory.filePath(s("catalog.kdbx")));
    QString error;
    require(store.open(password, true, error), "create");

    auto everyday = card("Everyday", "4111111111111111", "2027-09");
    everyday.notes = s("Brand: Visa");
    everyday.secret = s("for travel\npin: 0042");
    const auto bare = card("Everyday", "5555555555554444", "");
    auto otherCode = everyday;
    otherCode.cardCode = s("999");
    require(importDuplicates({everyday, bare, everyday, otherCode}) == QSet<int>({2}), "only an identical card repeats");
    const auto summary = summarizeImport({everyday, bare});
    require(summary.cards == 2 && summary.logins == 0 && summary.notes == 0, "cards are counted");

    require(importSavedDuplicates(store, store.payloadDirectory(), key, {everyday}) == QSet<int>(), "empty vault");
    require(commitImport(store, store.payloadDirectory(), key, {everyday, bare}, error), "import");
    const auto records = store.records();
    require(records.size() == 3, "two cards and the hidden fields");
    const auto& saved = records[0];
    require(isPayment(saved) && saved.type == TypeName::PaymentCard && !saved.isAccount && saved.name == s("Everyday")
                && saved.lastFour == s("1111") && saved.expires == s("2027-09") && saved.service.isEmpty()
                && saved.notes == s("Brand: Visa") && saved.protection == s("Standard") && saved.payloadShared,
            "card details in the catalog");
    const auto value = [&](const CatalogRecord& record) {
        return readSharedPassword(store.payloadDirectory(), store.sharedVault(), payloadForRecord(record).entryId, key)
            .value_or(QString());
    };
    PaymentData data;
    require(readPayment(saved.type, value(saved), data) == PaymentRead::Ok
                && data.values
                       == QMap<QString, QString>({{s("number"), s("4111111111111111")},
                                                  {s("cardholder"), s("Test Person")},
                                                  {s("cvv"), s("123")}}),
            "card fields in the encrypted value");
    require(records[1].type == TypeName::SecureNote && records[1].name == s("Everyday notes and fields")
                && records[1].notes.isEmpty() && value(records[1]) == s("for travel\npin: 0042"),
            "the card's own notes and fields are a secure note");
    require(records[2].lastFour == s("4444") && records[2].expires.isEmpty(), "second card");

    // Name, last four and expiry find a card that may be saved; it is skipped only when all it carries is stored.
    auto otherName = everyday;
    otherName.name = s("Travel");
    auto otherExpiry = everyday;
    otherExpiry.expires = s("2029-09");
    auto otherNumber = everyday;
    otherNumber.cardNumber = s("4242424242424242");
    auto sameTail = everyday;
    sameTail.cardNumber = s("5105105105101111");
    auto otherNotes = everyday;
    otherNotes.notes = s("Brand: Visa\nnew");
    auto otherSecret = everyday;
    otherSecret.secret = s("for work\npin: 0042");
    const QVector<ImportItem> items{everyday, otherName, otherExpiry, otherNumber, otherCode, sameTail, otherNotes, otherSecret};
    require(importPossibleDuplicates(items, records) == QSet<int>({0, 4, 5, 6, 7}), "name, last four and expiry");
    require(importSavedDuplicates(store, store.payloadDirectory(), key, items) == QSet<int>({0}),
            "different content is imported");
    auto less = everyday;
    less.cardCode.clear();
    require(importSavedDuplicates(store, store.payloadDirectory(), key, {less}) == QSet<int>({0}),
            "a card with fewer details than the saved one holds nothing new");

    // All or nothing: a refused item leaves the vault as it was.
    auto broken = card("Broken", "", "");
    const auto generation = store.sharedVault().generation;
    require(!commitImport(store, store.payloadDirectory(), key, {otherName, broken}, error) && !error.isEmpty()
                && store.records().size() == 3 && store.sharedVault().generation == generation,
            "one refused card refuses the import");
}

void testBatchSave()
{
    QTemporaryDir directory;
    require(directory.isValid(), "temporary directory");
    const auto path = directory.filePath(s("catalog.kdbx"));
    const auto password = s("made-up master password");
    const auto key = keyFor(password);
    CatalogStore store(path);
    QString error;
    require(store.open(password, true, error), "create");

    auto first = login("Forge", "https://forge.example.test", "ada", "pw-forge");
    first.totp = s("JBSWY3DPEHPK3PXP");
    first.secret = s("pin: 0042");
    first.notes = QString(5000, QLatin1Char('n'));
    ImportItem note;
    note.name = s("Door");
    note.secureNote = true;
    note.secret = s("the code is 1234");
    const auto second = login("Empty password", "", "bob", "");

    // A wrong key writes nothing.
    require(!commitImport(store, store.payloadDirectory(), keyFor(s("other")), {first}, error) && !error.isEmpty(),
            "wrong key");
    require(store.records().isEmpty() && payloadFiles(store).isEmpty(), "wrong key left nothing");

    require(commitImport(store, store.payloadDirectory(), key, {first, note, second}, error), "import");
    const auto records = store.records();
    const auto find = [&records](const QString& name) {
        const auto found = std::find_if(records.cbegin(), records.cend(),
                                        [&name](const CatalogRecord& record) { return record.name == name; });
        require(found != records.cend(), "imported record");
        return *found;
    };
    const auto value = [&store, &key](const CatalogRecord& record) {
        return readSharedPassword(store.payloadDirectory(), store.sharedVault(), payloadForRecord(record).entryId, key)
            .value_or(QString());
    };
    const auto forge = find(s("Forge"));
    require(forge.isAccount && forge.username == s("ada") && forge.type == s("Password")
                && forge.protection == s("Standard") && forge.payloadShared && value(forge) == s("pw-forge"),
            "login saved in the Standard tier");
    require(forge.notes.size() <= 4000, "notes stay editable");
    const auto seed = find(s("Forge 2FA seed"));
    require(seed.linkedId == forge.id && seed.type == s("OTP seed") && value(seed) == s("JBSWY3DPEHPK3PXP"),
            "linked seed");
    require(value(find(s("Forge hidden fields"))) == s("pin: 0042"), "hidden fields stored as a value");
    require(value(find(s("Forge notes"))) == first.notes, "long notes kept in full");
    const auto door = find(s("Door"));
    require(door.type == s("Secure note") && !door.isAccount && door.projects == QStringList{s("Imported")}
                && value(door) == s("the code is 1234"),
            "secure note");
    require(!find(s("Empty password")).hasPayload, "no empty value is stored");
    require(payloadFiles(store).size() == 1, "one shared generation");

    const auto reopenCount = records.size();
    const auto generation = store.sharedVault().generation;
    const auto files = payloadFiles(store);
    const auto unchanged = [&](const char* context) {
        require(store.records().size() == reopenCount && store.sharedVault().generation == generation
                    && payloadFiles(store) == files,
                context);
    };

    // One bad record refuses the whole batch and discards the staged vault.
    {
        CatalogRecord good = forge;
        good.id = QUuid::createUuid();
        good.hasPayload = good.payloadShared = false;
        CatalogRecord bad = good;
        bad.id = QUuid::createUuid();
        bad.name = s("   ");
        const auto staged = stageSharedPasswords(
            store.payloadDirectory(), store.sharedVault(), {{QUuid::createUuid(), s("x")}}, key);
        require(staged.has_value(), "stage");
        QVector<CatalogRecord> batch{good, bad};
        require(!store.addRecords(batch, error, &*staged), "invalid record refused");
        unchanged("invalid record left the previous vault");
    }
    // An entry that already exists cannot be staged over.
    require(!stageSharedPasswords(store.payloadDirectory(), store.sharedVault(),
                                  {{payloadForRecord(forge).entryId, s("x")}}, key),
            "no overwrite");
    require(!stageSharedPasswords(store.payloadDirectory(), store.sharedVault(),
                                  {{QUuid::createUuid(), QString()}}, key),
            "no empty value");
    unchanged("refused staging left nothing");

    // The catalog changed on disk, so the final write fails: no record and no value is published.
    {
        QFile file(path);
        require(file.open(QIODevice::Append) && file.write("x") == 1, "modify catalog");
    }
    require(!commitImport(store, store.payloadDirectory(), key, {login("Late", "", "l", "pw")}, error)
                && !error.isEmpty(),
            "failed catalog write");
    unchanged("failed catalog write left the previous vault");
}
} // namespace

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    require(Crypto::init(), "crypto");
    testBrowserCsv();
    testBitwardenJson();
    testBitwardenCards();
    testBitwardenUnreadable();
    testBitwardenSkipped();
    testOtherCsv();
    testDuplicates();
    testSavedDuplicates();
    testCards();
    testBatchSave();
    return 0;
}
