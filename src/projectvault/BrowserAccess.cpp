/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "BrowserAccess.h"

#include "crypto/Random.h"
#include "crypto/kdf/Argon2Kdf.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDate>
#include <QJsonArray>

#include <algorithm>

namespace ProjectVault
{
namespace
{
const auto PinKey = QStringLiteral("pin");
const auto SaltKey = QStringLiteral("salt");
const auto HashKey = QStringLiteral("hash");
const auto BrowsersKey = QStringLiteral("browsers");
const auto IdKey = QStringLiteral("id");
const auto NameKey = QStringLiteral("name");
const auto AddedKey = QStringLiteral("added");
const auto TokenKey = QStringLiteral("token");
const auto NeverKey = QStringLiteral("never");
constexpr int MinPinDigits = 6;
constexpr int SaltSize = 16;

QString message(const char* text)
{
    return QCoreApplication::translate("BrowserAccess", text);
}

// Empty when it could not be computed.
QByteArray pinHash(const QString& pin, const QByteArray& salt)
{
    Argon2Kdf kdf(Argon2Kdf::Type::Argon2id);
    // Fixed, and not taken from this PC's processor count: the vault can be opened on another one.
    if (!kdf.setMemory(64 * 1024) || !kdf.setRounds(3) || !kdf.setParallelism(1) || !kdf.setSeed(salt)) {
        return {};
    }
    auto bytes = pin.toUtf8();
    QByteArray hash;
    const bool done = kdf.transform(bytes, hash);
    bytes.fill(0);
    return done ? hash : QByteArray();
}

// Takes the same time wherever the first difference is.
bool sameBytes(const QByteArray& one, const QByteArray& other)
{
    if (one.size() != other.size()) {
        return false;
    }
    unsigned char difference = 0;
    for (qsizetype i = 0; i < one.size(); ++i) {
        difference |= static_cast<unsigned char>(one.at(i) ^ other.at(i));
    }
    return difference == 0;
}

QString tokenHash(const QByteArray& token)
{
    return QString::fromLatin1(QCryptographicHash::hash(token, QCryptographicHash::Sha256).toHex());
}
} // namespace

QString pinProblem(const QString& pin)
{
    const bool digits = std::all_of(pin.cbegin(), pin.cend(), [](QChar character) {
        return character >= QLatin1Char('0') && character <= QLatin1Char('9');
    });
    if (!digits || pin.size() < MinPinDigits) {
        return message("Use at least 6 digits.");
    }
    // The same step between all neighbours: 111111, 123456 or 654321.
    const int step = pin.at(1).unicode() - pin.at(0).unicode();
    bool even = step >= -1 && step <= 1;
    for (qsizetype i = 2; even && i < pin.size(); ++i) {
        even = pin.at(i).unicode() - pin.at(i - 1).unicode() == step;
    }
    return even ? message("Choose digits that are not all the same or in a row.") : QString();
}

bool hasPin(const QJsonObject& access)
{
    return !access.value(PinKey).toObject().isEmpty();
}

std::optional<QJsonObject> withPin(QJsonObject access, const QString& pin)
{
    const auto salt = randomGen()->randomArray(SaltSize);
    const auto hash = pinHash(pin, salt);
    if (hash.isEmpty()) {
        return std::nullopt;
    }
    access.insert(PinKey, QJsonObject{{SaltKey, QString::fromLatin1(salt.toBase64())},
                                      {HashKey, QString::fromLatin1(hash.toBase64())}});
    return access;
}

bool pinMatches(const QJsonObject& access, const QString& pin)
{
    const auto stored = access.value(PinKey).toObject();
    const auto salt = QByteArray::fromBase64(stored.value(SaltKey).toString().toLatin1());
    const auto hash = QByteArray::fromBase64(stored.value(HashKey).toString().toLatin1());
    if (salt.size() != SaltSize || hash.isEmpty()) {
        return false;
    }
    return sameBytes(pinHash(pin, salt), hash);
}

QJsonObject withBrowser(QJsonObject access, const QString& name, const QByteArray& token)
{
    auto browsers = access.value(BrowsersKey).toArray();
    browsers.append(QJsonObject{{IdKey, QUuid::createUuid().toString(QUuid::WithoutBraces)},
                                {NameKey, name},
                                {AddedKey, QDate::currentDate().toString(Qt::ISODate)},
                                {TokenKey, tokenHash(token)}});
    access.insert(BrowsersKey, browsers);
    return access;
}

QJsonObject withoutBrowser(QJsonObject access, const QUuid& id)
{
    QJsonArray kept;
    const auto browsers = access.value(BrowsersKey).toArray();
    for (const auto& browser : browsers) {
        if (QUuid(browser.toObject().value(IdKey).toString()) != id) {
            kept.append(browser);
        }
    }
    access.insert(BrowsersKey, kept);
    return access;
}

bool knowsToken(const QJsonObject& access, const QByteArray& token)
{
    if (token.isEmpty()) {
        return false;
    }
    // Compared as hashes, so the time taken says nothing about a stored token.
    const auto hash = tokenHash(token);
    const auto browsers = access.value(BrowsersKey).toArray();
    return std::any_of(browsers.cbegin(), browsers.cend(), [&hash](const QJsonValue& browser) {
        return browser.toObject().value(TokenKey).toString() == hash;
    });
}

QJsonObject withNever(QJsonObject access, const QString& host, bool never)
{
    const auto name = host.toLower();
    QJsonArray sites;
    const auto stored = access.value(NeverKey).toArray();
    for (const auto& site : stored) {
        if (site.toString() != name) {
            sites.append(site);
        }
    }
    if (never) {
        sites.append(name);
    }
    access.insert(NeverKey, sites);
    return access;
}

bool isNever(const QJsonObject& access, const QString& host)
{
    return access.value(NeverKey).toArray().contains(host.toLower());
}

QVector<PairedBrowser> pairedBrowsers(const QJsonObject& access)
{
    QVector<PairedBrowser> paired;
    const auto browsers = access.value(BrowsersKey).toArray();
    for (const auto& item : browsers) {
        const auto browser = item.toObject();
        paired.append({QUuid(browser.value(IdKey).toString()), browser.value(NameKey).toString(),
                       QDate::fromString(browser.value(AddedKey).toString(), Qt::ISODate)});
    }
    return paired;
}

QStringList neverSites(const QJsonObject& access)
{
    QStringList sites;
    const auto stored = access.value(NeverKey).toArray();
    for (const auto& site : stored) {
        sites.append(site.toString());
    }
    sites.sort();
    return sites;
}

QJsonObject withoutConnection(QJsonObject access)
{
    access.remove(PinKey);
    access.remove(BrowsersKey);
    return access;
}
} // namespace ProjectVault
