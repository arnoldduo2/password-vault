/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "BrowserBroker.h"
#include "Authenticator.h"
#include "BridgeProtocol.h"
#include "BrowserAccess.h"
#include "BrowserPrompt.h"
#include "HelloProtection.h"
#include "ItemTypes.h"
#include "PayloadStore.h"
#include "PaymentCompany.h"
#include "PaymentData.h"
#include "RecordDialog.h"
#include "SiteMatch.h"
#include "VaultSession.h"
#include "core/PasswordGenerator.h"
#include "crypto/Random.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QCryptographicHash>
#include <QDate>
#include <QDateTime>
#include <QFile>
#include <QJsonArray>
#include <QMessageAuthenticationCode>
#include <QRegularExpression>
#include <QScopeGuard>
#include <QSet>
#include <QStringList>
#include <QUrl>

#include <algorithm>
#include <iterator>
#include <utility>

namespace ProjectVault
{
namespace
{
const auto BadRequest = QStringLiteral("badRequest");
const auto NotPaired = QStringLiteral("notPaired");
const auto Locked = QStringLiteral("locked");
const auto Busy = QStringLiteral("busy");
const auto Expired = QStringLiteral("expired");
const auto Cancelled = QStringLiteral("cancelled");
const auto Failed = QStringLiteral("failed");
const auto OwnVault = QStringLiteral("ownVault");
const auto Limit = QStringLiteral("limit");

const auto OriginField = QStringLiteral("origin");
const auto HandleField = QStringLiteral("handle");
const auto TabField = QStringLiteral("tab");
const auto TokenField = QStringLiteral("token");
const auto BrowserField = QStringLiteral("browser");
const auto UsernameField = QStringLiteral("username");
const auto PasswordField = QStringLiteral("password");
const auto ResultField = QStringLiteral("result");
const auto AccountsField = QStringLiteral("accounts");
const auto AsNewField = QStringLiteral("asNew");
const auto MaxLengthField = QStringLiteral("maxLength");
const auto PayeeField = QStringLiteral("payee");
const auto PartsField = QStringLiteral("parts");
const auto FramesField = QStringLiteral("frames");
// Of a card; the first three are also its field ids in PaymentData.
const auto NumberField = QStringLiteral("number");
const auto CvvField = QStringLiteral("cvv");
const auto CardholderField = QStringLiteral("cardholder");
const auto ExpiresField = QStringLiteral("expires");

constexpr int MaxWrongPins = 3;
constexpr int MaxWrongGuesses = 5;
constexpr int MaxUsername = 1024;
constexpr int MaxPassword = 4096;
constexpr int MaxAccounts = 50;
constexpr int MaxFrames = 50;
constexpr int MaxCardName = 100;
constexpr int MaxCardholder = 255;
constexpr int MaxBrowserName = 100;
constexpr int TokenSize = 32;
constexpr int HandleSize = 18;
constexpr int ChallengeSize = 32;
constexpr int FilledSaltSize = 32;
constexpr int GeneratedLength = 20;
// Shorter would be weak without anyone noticing.
constexpr int MinGenerated = 12;

bool isWhole(const QJsonValue& value)
{
    return value.isDouble() && value.toInteger(-1) >= 0;
}

QString text(const QJsonObject& request, const QString& field)
{
    return request.value(field).toString();
}

// A password or a part of a card out of a request, wiped at the end.
struct Secret
{
    explicit Secret(const QJsonObject& request, const QString& field = PasswordField)
        : text(request.value(field).toString())
    {
    }
    ~Secret()
    {
        text.fill(QChar());
    }
    Q_DISABLE_COPY_MOVE(Secret)
    QString text;
};

// What the user chose for a password to save: one of the logins on offer, a new one, or nothing yet.
bool validChoice(const QJsonObject& request)
{
    const auto handle = request.value(HandleField);
    const auto asNew = request.value(AsNewField);
    return (handle.isUndefined() || !handle.toString().isEmpty()) && (asNew.isUndefined() || asNew.isBool())
           && (handle.isUndefined() || !asNew.toBool());
}

// The parts of a card a page can ask for. Its PIN is not one of them.
bool validParts(const QJsonArray& parts)
{
    static const QStringList known{NumberField, CvvField, CardholderField, ExpiresField};
    return !parts.isEmpty() && parts.size() <= known.size()
           && std::all_of(parts.cbegin(), parts.cend(),
                          [](const QJsonValue& part) { return known.contains(part.toString()); });
}

bool validFrames(const QJsonValue& frames)
{
    const auto origins = frames.toArray();
    return frames.isArray() && origins.size() <= MaxFrames
           && std::all_of(origins.cbegin(), origins.cend(),
                          [](const QJsonValue& origin) { return parseSite(origin.toString()).has_value(); });
}

// A card typed on a page.
bool validCard(const QJsonObject& request)
{
    static const QRegularExpression month(QStringLiteral("\\A(20[0-9]{2}-(0[1-9]|1[0-2]))?\\z"));
    return parseSite(text(request, OriginField)) && looksLikeCardNumber(Secret(request, NumberField).text)
           && request.value(ExpiresField).isString() && month.match(text(request, ExpiresField)).hasMatch();
}

// What is saved with it.
bool validCardDetails(const QJsonObject& request)
{
    static const QRegularExpression digits(QStringLiteral("\\A[0-9]{3,4}\\z"));
    const auto name = text(request, QStringLiteral("name")).trimmed();
    return !name.isEmpty() && name.size() <= MaxCardName && request.value(CardholderField).isString()
           && text(request, CardholderField).size() <= MaxCardholder
           && (!request.contains(CvvField) || digits.match(Secret(request, CvvField).text).hasMatch());
}

bool validRequest(const QString& type, const QJsonObject& request)
{
    if (type == QStringLiteral("status") || type == QStringLiteral("launch") || type == QStringLiteral("unlock")) {
        return true;
    }
    if (type == QStringLiteral("generate")) {
        return !request.contains(MaxLengthField) || isWhole(request.value(MaxLengthField));
    }
    if (type == QStringLiteral("pair")) {
        const auto name = text(request, BrowserField).simplified();
        return !name.isEmpty() && name.size() <= MaxBrowserName;
    }
    if (type == QStringLiteral("find")) {
        return parseSite(text(request, OriginField)) && isWhole(request.value(TabField));
    }
    if (type == QStringLiteral("findCards")) {
        return payeeOf(text(request, OriginField), text(request, PayeeField)) && isWhole(request.value(TabField));
    }
    if (type == QStringLiteral("fillCard")) {
        return !text(request, HandleField).isEmpty() && validParts(request.value(PartsField).toArray())
               && validFrames(request.value(FramesField));
    }
    if (type == QStringLiteral("checkCard") || type == QStringLiteral("saveCard")) {
        // A check asks nobody, so it takes no code: it would tell whether that is right.
        return validCard(request)
               && (type == QStringLiteral("checkCard") ? !request.contains(CvvField) : validCardDetails(request));
    }
    if (type == QStringLiteral("never")) {
        return parseSite(text(request, OriginField)).has_value();
    }
    if (type == QStringLiteral("check") || type == QStringLiteral("save")) {
        const auto length = Secret(request).text.size();
        return parseSite(text(request, OriginField)) && request.value(UsernameField).isString()
               && text(request, UsernameField).size() <= MaxUsername && length > 0 && length <= MaxPassword
               && (type == QStringLiteral("check") || validChoice(request));
    }
    if (type == QStringLiteral("code") && !(parseSite(text(request, OriginField)) && isWhole(request.value(TabField)))) {
        return false;
    }
    return (type == QStringLiteral("fill") || type == QStringLiteral("code")) && !text(request, HandleField).isEmpty();
}

// The host as it is compared, with a port that is not the usual one.
QString siteName(const QString& address)
{
    const auto site = parseSite(address);
    if (!site) {
        return {};
    }
    return site->port == 443 ? site->host : QStringLiteral("%1:%2").arg(site->host).arg(site->port);
}

bool isFillable(const CatalogRecord& record)
{
    return record.isAccount && record.hasPayload && !record.payloadFile;
}

bool isSeed(const CatalogRecord& record)
{
    return record.type == TypeName::OtpSeed && record.hasPayload && !record.payloadFile && !record.linkedId.isNull();
}

bool isCard(const CatalogRecord& record)
{
    return !record.isAccount && record.type == TypeName::PaymentCard && record.hasPayload && !record.payloadFile;
}

// Whether the item still holds the value that `before` did.
bool isUnchanged(const CatalogRecord& before, const CatalogRecord& now)
{
    return before.payloadShared == now.payloadShared && before.payloadId == now.payloadId
           && before.payloadDigest == now.payloadDigest && before.lastFour == now.lastFour;
}

// A card is good until the end of its month.
bool hasEnded(const QString& expires)
{
    return !expires.isEmpty() && expires < QDate::currentDate().toString(QStringLiteral("yyyy-MM"));
}

std::optional<CatalogRecord> recordWithId(const CatalogStore& store, const QUuid& id)
{
    for (const auto& record : store.records()) {
        if (record.id == id) {
            return record;
        }
    }
    return std::nullopt;
}

// An item that is meant to have its own password, which only the window can set.
bool lacksOwnVault(const CatalogRecord& record)
{
    return !record.hasPayload && record.protection == QStringLiteral("Independent vault");
}

QJsonObject accountOf(const CatalogRecord& record, const QString& handle, bool sameHost)
{
    return {{HandleField, handle},
            {QStringLiteral("name"), record.name},
            {UsernameField, record.username},
            {QStringLiteral("host"), siteName(record.consoleUrl)},
            {QStringLiteral("sameHost"), sameHost}};
}

QByteArray saltedHash(const QByteArray& salt, const QString& value)
{
    auto bytes = value.toUtf8();
    const auto hash = QMessageAuthenticationCode::hash(bytes, salt, QCryptographicHash::Sha256);
    bytes.fill(0);
    return hash;
}

void wipe(std::optional<QString>& value)
{
    if (value) {
        value->fill(QChar());
        value.reset();
    }
}
} // namespace

BrowserBroker::BrowserBroker(VaultSession& session, HelloProvider& hello, BrowserPrompt& prompt, QObject* parent)
    : QObject(parent)
    , m_session(session)
    , m_hello(hello)
    , m_prompt(prompt)
{
    connect(&m_session, &VaultSession::stateChanged, this, [this](bool unlocked) {
        if (!unlocked) {
            m_handles.clear();
            m_filled.clear();
            m_wrongPins = 0;
        }
    });
    connect(&m_session, &VaultSession::unlocked, this, [this] { m_guesses.clear(); });
    // Whatever is typed now would no longer count.
    connect(&m_session, &VaultSession::epochChanged, this, [this] {
        if (m_active) {
            m_prompt.dismiss();
        }
    });
    connect(&m_session, &VaultSession::accessChanged, this, [this] {
        m_filled.removeIf([this](const auto& item) { return !isPaired(item.value().token); });
        if (m_active && activeRemoved()) {
            m_prompt.dismiss();
        }
    });
}

void BrowserBroker::handle(quint64 client, const QJsonObject& request, std::function<void(QJsonObject)> reply)
{
    const auto type = text(request, QStringLiteral("type"));
    auto outcome = request.value(QStringLiteral("v")).toInt(-1) == BridgeVersion
                           && isWhole(request.value(QStringLiteral("id"))) && validRequest(type, request)
                       ? answer(client, type, request)
                       : Outcome{{}, BadRequest};
    if (!outcome.error.isEmpty()) {
        reply(errorReply(request, outcome.error));
        return;
    }
    outcome.fields.insert(QStringLiteral("v"), BridgeVersion);
    outcome.fields.insert(QStringLiteral("id"), request.value(QStringLiteral("id")));
    outcome.fields.insert(QStringLiteral("ok"), true);
    reply(outcome.fields);
    wipeSecrets(outcome.fields);
}

void BrowserBroker::clientLeft(quint64 client)
{
    m_handles.removeIf([client](const auto& item) { return item.value().client == client; });
    if (m_active == client) {
        m_activeLeft = true;
        m_prompt.dismiss();
    }
}

BrowserBroker::Outcome BrowserBroker::answer(quint64 client, const QString& type, const QJsonObject& request)
{
    m_session.checkTime();
    if (type == QStringLiteral("status")) {
        return status(request);
    }
    if (type == QStringLiteral("launch")) {
        return {};
    }
    // The open vault has no Vaultwerk PIN, so an unlock would change nothing.
    if (m_session.windowOpen() && !m_session.isEnabled()) {
        return {{}, NotPaired};
    }
    const bool pairing = type == QStringLiteral("pair");
    if (!pairing) {
        const auto token = text(request, TokenField);
        if (token.isEmpty() || (m_session.catalog() && !isPaired(token))) {
            return {{}, NotPaired};
        }
    }
    const bool unlocking = type == QStringLiteral("unlock");
    // While everything is locked a token can't be checked: showing the unlock page is all that is done for one.
    if (!unlocking && !m_session.store()) {
        return {{}, Locked};
    }
    if (type == QStringLiteral("find")) {
        return find(client, request);
    }
    if (type == QStringLiteral("findCards")) {
        return findCards(client, request);
    }
    if (type == QStringLiteral("generate")) {
        return generate(request);
    }
    if (m_active) {
        return {{}, Busy};
    }
    m_active = client;
    m_activeToken = pairing ? QString() : text(request, TokenField);
    m_activeLeft = false;
    m_epoch = m_session.epoch();
    const auto done = qScopeGuard([this] {
        m_active.reset();
        m_activeToken.clear();
    });
    if (unlocking) {
        return unlock();
    }
    if (type == QStringLiteral("fill")) {
        return fill(client, request);
    }
    if (type == QStringLiteral("fillCard")) {
        return fillCard(client, request);
    }
    if (type == QStringLiteral("code")) {
        return code(client, request);
    }
    if (type == QStringLiteral("check")) {
        return check(client, request);
    }
    if (type == QStringLiteral("checkCard")) {
        return checkCard(request);
    }
    // The rest writes. It waits for nothing the window is doing, which could be about to write as well.
    if (m_session.windowBusy && m_session.windowBusy()) {
        return {{}, Busy};
    }
    return pairing                              ? pair(request)
           : type == QStringLiteral("save")     ? save(client, request)
           : type == QStringLiteral("saveCard") ? saveCard(request)
                                                : never(request);
}

BrowserBroker::Outcome BrowserBroker::status(const QJsonObject& request) const
{
    Outcome outcome;
    outcome.fields.insert(QStringLiteral("state"),
                          m_session.store() ? QStringLiteral("unlocked") : QStringLiteral("locked"));
    // Not known while everything is locked: the paired browsers are in the catalog.
    if (m_session.catalog() || m_session.windowOpen()) {
        outcome.fields.insert(QStringLiteral("paired"), isPaired(text(request, TokenField)));
    }
    return outcome;
}

bool BrowserBroker::isPaired(const QString& token) const
{
    const auto* catalog = m_session.catalog();
    return catalog && knowsToken(catalog->browserAccess(), QByteArray::fromBase64(token.toLatin1()));
}

bool BrowserBroker::activeRemoved() const
{
    return !m_activeToken.isEmpty() && m_session.catalog() && !isPaired(m_activeToken);
}

BrowserBroker::Outcome BrowserBroker::unlock()
{
    if (m_session.store()) {
        return {};
    }
    if (m_session.isEnabled() && m_session.windowOpen()) {
        return {{}, approveMaster(tr("The browser's time is over. Enter your master password to use the vault in the "
                                     "browser again."),
                                  [this](QString& typed) { return m_session.renew(typed); })};
    }
    if (showWindow) {
        showWindow();
    }
    return {};
}

BrowserBroker::Outcome BrowserBroker::pair(const QJsonObject& request)
{
    const auto name = text(request, BrowserField).simplified();
    auto error = approveMaster(tr("Connect %1 to Vaultwerk? Only continue if you just clicked Connect in the browser.\n"
                                  "While Vaultwerk is unlocked, this browser can then see your user names for a site and "
                                  "save new logins without asking you. Filling a password or replacing a saved one needs "
                                  "your approval each time.")
                                   .arg(name),
                               [this](const QString& typed) { return isMasterPassword(typed); });
    if (!error.isEmpty()) {
        return {{}, error};
    }
    // A fill is approved with the Windows Hello key, which a vault without Hello protection has not needed so far. When
    // it can't be made now, the first fill tries again.
    if (m_hello.unavailableReason().isEmpty()) {
        QString ignored;
        bool cancelled = false;
        m_hello.sign(randomGen()->randomArray(ChallengeSize), true, ignored, &cancelled);
        error = interrupted();
        if (error.isEmpty() && cancelled) {
            error = Cancelled;
        }
        if (!error.isEmpty()) {
            return {{}, error};
        }
    }
    auto* store = m_session.store();
    auto token = randomGen()->randomArray(TokenSize);
    if (!store->saveBrowserAccess(withBrowser(store->browserAccess(), name, token), error)) {
        return {{}, Failed};
    }
    m_session.notifyAccessChanged();
    Outcome outcome;
    outcome.fields.insert(TokenField, QString::fromLatin1(token.toBase64()));
    token.fill(0);
    return outcome;
}

BrowserBroker::Outcome BrowserBroker::find(quint64 client, const QJsonObject& request)
{
    const auto origin = text(request, OriginField);
    const auto tab = request.value(TabField).toInt();
    forgetOffers(client, tab);
    struct Match
    {
        const CatalogRecord* record;
        bool sameHost;
    };
    QVector<Match> matches;
    QSet<QUuid> withSeed;
    const auto& records = m_session.store()->records();
    for (const auto& record : records) {
        if (isSeed(record)) {
            withSeed.insert(record.linkedId);
        }
        const auto match = isFillable(record) ? matchSite(record.consoleUrl, origin) : SiteMatch::None;
        if (match != SiteMatch::None) {
            matches.append({&record, match == SiteMatch::SameHost});
        }
    }
    std::stable_sort(matches.begin(), matches.end(), [](const Match& left, const Match& right) {
        return left.sameHost != right.sameHost
                   ? left.sameHost
                   : left.record->name.compare(right.record->name, Qt::CaseInsensitive) < 0;
    });
    QJsonArray accounts;
    for (const auto& match : std::as_const(matches)) {
        if (accounts.size() == MaxAccounts) {
            break;
        }
        const auto id = newHandle({client, tab, origin, match.record->id, QDeadlineTimer(handleMs)});
        auto account = accountOf(*match.record, id, match.sameHost);
        account.insert(QStringLiteral("hasCode"), withSeed.contains(match.record->id));
        accounts.append(account);
    }
    return {{{AccountsField, accounts}}, {}};
}

QString BrowserBroker::newHandle(const Handle& handle)
{
    const auto id = QString::fromLatin1(randomGen()->randomArray(HandleSize).toBase64());
    m_handles.insert(id, handle);
    return id;
}

BrowserBroker::Outcome BrowserBroker::fill(quint64 client, const QJsonObject& request)
{
    const auto offered = m_handles.constFind(text(request, HandleField));
    if (offered == m_handles.constEnd() || offered->client != client) {
        return {{}, Expired};
    }
    if (!offered->tab || offered->codeOnly || !offered->payee.isEmpty()) {
        return {{}, Expired};
    }
    const auto handle = *offered;
    // One use, whatever comes of it.
    m_handles.erase(offered);
    const auto record = recordWithId(*m_session.store(), handle.record);
    // Matched again: the login may have changed since it was offered.
    if (handle.until.hasExpired() || !record || !isFillable(*record)
        || matchSite(record->consoleUrl, handle.origin) == SiteMatch::None) {
        return {{}, Expired};
    }
    const ApprovalRequest approval{.site = siteName(handle.origin),
                                   .storedSite = siteName(record->consoleUrl),
                                   .name = record->name,
                                   .account = record->username,
                                   .needsOwnPassword = !record->payloadShared};
    auto error = approveFill(approval);
    if (!error.isEmpty()) {
        return {{}, error};
    }

    std::optional<QString> value;
    const auto wipeValue = qScopeGuard([&value] { wipe(value); });
    error = readValue(*record, approval, value);
    if (!error.isEmpty()) {
        return {{}, error};
    }
    if (!record->payloadShared) {
        const auto salt = randomGen()->randomArray(FilledSaltSize);
        m_filled.insert(record->id,
                        {salt, saltedHash(salt, *value), record->payloadId, record->payloadDigest, m_activeToken});
    }
    Outcome outcome{{{QStringLiteral("username"), record->username}, {QStringLiteral("password"), *value}}, {}};
    if (seedOf(record->id)) {
        outcome.fields.insert(QStringLiteral("codeHandle"),
                              newHandle({client, handle.tab, handle.origin, record->id, QDeadlineTimer(handleMs), true,
                                         QDeadlineTimer(codeMs)}));
    }
    return outcome;
}

BrowserBroker::Outcome BrowserBroker::code(quint64 client, const QJsonObject& request)
{
    const auto offered = m_handles.constFind(text(request, HandleField));
    if (offered == m_handles.constEnd() || offered->client != client || !offered->tab || !offered->payee.isEmpty()) {
        return {{}, Expired};
    }
    const auto handle = *offered;
    // One use, whatever comes of it.
    m_handles.erase(offered);
    const auto login = recordWithId(*m_session.store(), handle.record);
    const auto seed = seedOf(handle.record);
    // Only where it was offered. Matched again: the login and its 2FA item may have changed since.
    if (handle.until.hasExpired() || !login || !isFillable(*login) || !seed
        || handle.tab != request.value(TabField).toInt()
        || siteName(handle.origin) != siteName(text(request, OriginField))
        || matchSite(login->consoleUrl, handle.origin) == SiteMatch::None) {
        return {{}, Expired};
    }
    const ApprovalRequest approval{.site = siteName(handle.origin),
                                   .storedSite = siteName(login->consoleUrl),
                                   .name = login->name,
                                   .account = login->username,
                                   .seed = seed->name,
                                   .needsOwnPassword = !seed->payloadShared};
    if (handle.approved.hasExpired()) {
        const auto refused = approveFill(approval);
        if (!refused.isEmpty()) {
            return {{}, refused};
        }
    }
    std::optional<QString> value;
    const auto wipeValue = qScopeGuard([&value] { wipe(value); });
    const auto error = readValue(*seed, approval, value);
    if (!error.isEmpty()) {
        return {{}, error};
    }
    const auto codes = Authenticator::websiteCodes(*value, QDateTime::currentSecsSinceEpoch());
    if (codes.isEmpty()) {
        return {{}, Failed};
    }
    return {{{QStringLiteral("code"), codes.first().code}, {QStringLiteral("validUntil"), codes.first().validUntil}}, {}};
}

void BrowserBroker::forgetOffers(quint64 client, int tab)
{
    m_handles.removeIf([client, tab](const auto& item) {
        return item.value().until.hasExpired() || (item.value().client == client && item.value().tab == tab);
    });
}

BrowserBroker::Outcome BrowserBroker::findCards(quint64 client, const QJsonObject& request)
{
    const auto tab = request.value(TabField).toInt();
    forgetOffers(client, tab);
    QVector<CatalogRecord> records;
    const auto& all = m_session.store()->records();
    std::copy_if(all.cbegin(), all.cend(), std::back_inserter(records), isCard);
    std::stable_sort(records.begin(), records.end(), [](const CatalogRecord& left, const CatalogRecord& right) {
        return left.name.compare(right.name, Qt::CaseInsensitive) < 0;
    });
    QJsonArray cards;
    for (const auto& record : records.first(std::min<qsizetype>(records.size(), MaxAccounts))) {
        const auto id = newHandle({.client = client,
                                   .tab = tab,
                                   .origin = text(request, OriginField),
                                   .record = record.id,
                                   .until = QDeadlineTimer(handleMs),
                                   .payee = text(request, PayeeField)});
        cards.append(QJsonObject{{HandleField, id},
                                 {QStringLiteral("name"), record.name},
                                 {QStringLiteral("bank"), record.service},
                                 {QStringLiteral("lastFour"), record.lastFour},
                                 {QStringLiteral("expired"), hasEnded(record.expires)}});
    }
    return {{{QStringLiteral("cards"), cards}}, {}};
}

BrowserBroker::Outcome BrowserBroker::fillCard(quint64 client, const QJsonObject& request)
{
    const auto offered = m_handles.constFind(text(request, HandleField));
    if (offered == m_handles.constEnd() || offered->client != client || offered->payee.isEmpty()) {
        return {{}, Expired};
    }
    const auto handle = *offered;
    // One use, whatever comes of it.
    m_handles.erase(offered);
    const auto offeredRecord = recordWithId(*m_session.store(), handle.record);
    const auto payee = payeeOf(handle.origin, handle.payee);
    if (handle.until.hasExpired() || !offeredRecord || !isCard(*offeredRecord) || !payee) {
        return {{}, Expired};
    }
    // Decided here and not by the extension: the number and the code are only for whom the approval names. The name and
    // the expiry are for the shop's page as well, when that has fields for a card.
    const auto frames = request.value(FramesField).toArray();
    QJsonArray secretFrames;
    for (const auto& frame : frames) {
        if (isSameParty(handle.payee, frame.toString())) {
            secretFrames.append(frame);
        }
    }
    const bool shopAsks = frames.contains(handle.origin);
    QStringList payeeParts;
    QStringList shopParts;
    for (const auto& part : {NumberField, CvvField, CardholderField, ExpiresField}) {
        if (!request.value(PartsField).toArray().contains(part)
            || (part == ExpiresField && offeredRecord->expires.isEmpty())) {
            continue;
        }
        if (!secretFrames.isEmpty()) {
            payeeParts.append(part);
        }
        if (shopAsks && part != NumberField && part != CvvField) {
            shopParts.append(part);
        }
    }
    // The shop's own fields: one party, so one list, which has all of the other.
    if (*payee == Payee::Shop && !payeeParts.isEmpty()) {
        shopParts = std::exchange(payeeParts, {});
    }
    const ApprovalRequest approval{.site = siteName(handle.origin),
                                   .name = offeredRecord->name,
                                   .needsOwnPassword = !offeredRecord->payloadShared,
                                   .card = true,
                                   .lastFour = offeredRecord->lastFour,
                                   .payee = *payee == Payee::Shop ? QString() : siteName(handle.payee),
                                   .knownPayee = *payee == Payee::Known,
                                   .shopParts = shopParts,
                                   .payeeParts = payeeParts};
    auto error = approveFill(approval);
    if (!error.isEmpty()) {
        return {{}, error};
    }
    // The window can have changed the item during the approval, which was for the card with those last four digits.
    const auto record = recordWithId(*m_session.store(), handle.record);
    if (!record || !isCard(*record) || !isUnchanged(*offeredRecord, *record)) {
        return {{}, Expired};
    }

    std::optional<QString> value;
    const auto wipeValue = qScopeGuard([&value] { wipe(value); });
    error = readValue(*record, approval, value);
    if (!error.isEmpty()) {
        return {{}, error};
    }
    PaymentData data;
    if (readPayment(record->type, *value, data) != PaymentRead::Ok) {
        return {{}, Failed};
    }
    Outcome outcome{{{QStringLiteral("secretFrames"), secretFrames}}, {}};
    // What the approval said, and nothing else.
    for (const auto& part : payeeParts + shopParts) {
        const auto stored = part == ExpiresField ? record->expires : data.values.value(part);
        if (!stored.isEmpty()) {
            outcome.fields.insert(part, stored);
        }
    }
    return outcome;
}

BrowserBroker::Outcome BrowserBroker::generate(const QJsonObject& request)
{
    const auto length = std::min<qint64>(GeneratedLength, request.value(MaxLengthField).toInteger(GeneratedLength));
    if (length < MinGenerated) {
        return {{}, QStringLiteral("tooShort")};
    }
    PasswordGenerator generator;
    generator.setLength(static_cast<int>(length));
    generator.setCharClasses(PasswordGenerator::DefaultCharset | PasswordGenerator::SpecialCharacters);
    generator.setFlags(PasswordGenerator::DefaultFlags);
    return {{{PasswordField, generator.generatePassword()}}, {}};
}

std::optional<CatalogRecord> BrowserBroker::seedOf(const QUuid& login) const
{
    for (const auto& record : m_session.store()->records()) {
        if (isSeed(record) && record.linkedId == login) {
            return record;
        }
    }
    return std::nullopt;
}

QString BrowserBroker::readValue(const CatalogRecord& record,
                                 const ApprovalRequest& request,
                                 std::optional<QString>& value)
{
    // Copies: a vault read runs a nested event loop, in which the catalog can close.
    const auto directory = m_session.store()->payloadDirectory();
    const auto reference = payloadForRecord(record);
    if (record.payloadShared) {
        const auto vault = m_session.store()->sharedVault();
        value = readSharedPassword(directory, vault, reference.entryId, KeyAccess(*m_session.store()).key());
    } else {
        const auto refused = approveOwn(request, [&](const QSharedPointer<const CompositeKey>& key) {
            value = readPayloadPassword(directory, reference, key, record.payloadDigest);
            return value.has_value();
        });
        if (!refused.isEmpty()) {
            return refused;
        }
    }
    const auto ended = interrupted();
    return ended.isEmpty() && !value ? Failed : ended;
}

BrowserBroker::Known BrowserBroker::knownLogins(const QJsonObject& request) const
{
    const auto origin = text(request, OriginField);
    const auto username = text(request, UsernameField).trimmed();
    Known known;
    known.unnamed = username.isEmpty();
    for (const auto& record : m_session.store()->records()) {
        if (!record.isAccount || record.payloadFile
            || (!known.unnamed && record.username.trimmed().compare(username, Qt::CaseInsensitive) != 0)) {
            continue;
        }
        const auto match = matchSite(record.consoleUrl, origin);
        if (match == SiteMatch::None || ((known.sameHost || known.unnamed) && match != SiteMatch::SameHost)) {
            continue;
        }
        if (match == SiteMatch::SameHost && !known.sameHost) {
            known.records.clear();
            known.sameHost = true;
        }
        known.records.append(record);
    }
    return known;
}

bool BrowserBroker::isOne(const Known& known)
{
    return known.sameHost && !known.unnamed && known.records.size() == 1;
}

bool BrowserBroker::canAdd(const Known& known)
{
    return !known.sameHost || known.unnamed;
}

const BrowserBroker::Filled* BrowserBroker::filledOf(const CatalogRecord& record) const
{
    const auto found = m_filled.constFind(record.id);
    return found != m_filled.constEnd() && record.hasPayload && !record.payloadShared
                   && found->payloadId == record.payloadId && found->payloadDigest == record.payloadDigest
               ? &*found
               : nullptr;
}

BrowserBroker::Outcome BrowserBroker::choose(quint64 client, const QJsonObject& request, const Known& known)
{
    m_handles.removeIf([](const auto& item) { return item.value().until.hasExpired(); });
    QJsonArray accounts;
    for (const auto& record : known.records.first(std::min<qsizetype>(known.records.size(), MaxAccounts))) {
        const auto id = newHandle({client, {}, text(request, OriginField), record.id, QDeadlineTimer(handleMs)});
        accounts.append(accountOf(record, id, known.sameHost));
    }
    return {{{ResultField, QStringLiteral("choose")},
             {AccountsField, accounts},
             {QStringLiteral("canAdd"), canAdd(known)}},
            {}};
}

BrowserBroker::Outcome BrowserBroker::check(quint64 client, const QJsonObject& request)
{
    const auto result = [](const char* text) { return Outcome{{{ResultField, QLatin1String(text)}}, {}}; };
    if (isNever(m_session.store()->browserAccess(), parseSite(text(request, OriginField))->host)) {
        return result("never");
    }
    const auto known = knownLogins(request);
    if (known.records.isEmpty()) {
        return result("new");
    }
    // The others are not opened, so nothing is told about their passwords but whether one was just filled.
    QVector<CatalogRecord> readable;
    std::copy_if(known.records.cbegin(), known.records.cend(), std::back_inserter(readable),
                 [this](const CatalogRecord& record) {
                     return record.hasPayload && (record.payloadShared || filledOf(record));
                 });
    // Before any read: a right password must not be told either, or a page could go on trying. One check is one guess for
    // each login it reads, so several logins with the same user name give no more guesses than one.
    if (guessesUsedUp(readable)) {
        return {{}, Limit};
    }
    const Secret typed(request);
    // A copy: a vault read runs a nested event loop, in which the catalog can close.
    const auto directory = m_session.store()->payloadDirectory();
    for (const auto& record : std::as_const(readable)) {
        if (!record.payloadShared) {
            const auto* filled = filledOf(record);
            if (filled && filled->hash == saltedHash(filled->salt, typed.text)) {
                return result("same");
            }
            continue;
        }
        const auto vault = m_session.store()->sharedVault();
        auto value =
            readSharedPassword(directory, vault, payloadForRecord(record).entryId, KeyAccess(*m_session.store()).key());
        const auto wipeValue = qScopeGuard([&value] { wipe(value); });
        const auto ended = interrupted();
        if (!ended.isEmpty() || !value) {
            return {{}, ended.isEmpty() ? Failed : ended};
        }
        if (*value == typed.text) {
            return result("same");
        }
    }
    countWrongGuess(readable);
    return isOne(known) ? result("changed") : choose(client, request, known);
}

bool BrowserBroker::guessesUsedUp(const QVector<CatalogRecord>& records)
{
    bool stopped = false;
    for (const auto& record : records) {
        auto& guesses = m_guesses[record.id];
        guesses.wrong.removeIf([](const QDeadlineTimer& until) { return until.hasExpired(); });
        guesses.stopped = guesses.stopped || guesses.wrong.size() >= MaxWrongGuesses;
        stopped = stopped || guesses.stopped;
    }
    return stopped;
}

void BrowserBroker::countWrongGuess(const QVector<CatalogRecord>& records)
{
    for (const auto& record : records) {
        m_guesses[record.id].wrong.append(QDeadlineTimer(guessMs));
    }
}

QString BrowserBroker::matchCard(const QJsonObject& request, CardMatch& match)
{
    const Secret number(request, NumberField);
    const Secret code(request, CvvField);
    const auto expires = text(request, ExpiresField);
    const auto hasMonth = [&expires](const CatalogRecord& record) { return expires.isEmpty() || record.expires == expires; };
    // Copies: a vault read runs a nested event loop, in which the catalog can close.
    const auto directory = m_session.store()->payloadDirectory();
    const auto vault = m_session.store()->sharedVault();
    match.readFrom = vault.generation;
    // The others can't be this card, so they are not opened, and tell nothing.
    QVector<CatalogRecord> candidates;
    for (const auto& record : m_session.store()->records()) {
        if (isCard(record) && record.lastFour == number.text.right(4)) {
            candidates.append(record);
        }
    }
    // Before any read, as in check().
    if (guessesUsedUp(candidates)) {
        return Limit;
    }
    bool wrongCode = false;
    for (const auto& record : std::as_const(candidates)) {
        if (!record.payloadShared) {
            continue;
        }
        auto value =
            readSharedPassword(directory, vault, payloadForRecord(record).entryId, KeyAccess(*m_session.store()).key());
        const auto wipeValue = qScopeGuard([&value] { wipe(value); });
        const auto ended = interrupted();
        if (!ended.isEmpty() || !value) {
            return ended.isEmpty() ? Failed : ended;
        }
        PaymentData data;
        // One that can't be read is no reason to refuse another card.
        if (readPayment(record.type, *value, data) != PaymentRead::Ok || data.values.value(NumberField) != number.text) {
            continue;
        }
        const auto stored = data.values.value(CvvField);
        if (hasMonth(record) && (code.text.isEmpty() || stored == code.text)) {
            match.state = CardMatch::Same;
            return {};
        }
        wrongCode = wrongCode || (!code.text.isEmpty() && !stored.isEmpty() && stored != code.text);
        // Of several the last one to expire is the one that was renewed.
        if (!match.record || match.record->expires < record.expires) {
            match.state = CardMatch::Changed;
            match.record = record;
            match.hasCode = data.values.contains(CvvField);
        }
    }
    // One with its own password can't be opened to compare.
    if (std::any_of(candidates.cbegin(), candidates.cend(),
                    [&hasMonth](const CatalogRecord& record) { return !record.payloadShared && hasMonth(record); })) {
        match.state = CardMatch::Same;
    }
    // A wrong code too, and before any prompt, or whoever cancels that could go on trying. The month is not counted: a
    // renewed card is ordinary, and its month is no secret like the code.
    if (match.state == CardMatch::New || (match.state == CardMatch::Changed && wrongCode)) {
        countWrongGuess(candidates);
    }
    return {};
}

BrowserBroker::Outcome BrowserBroker::checkCard(const QJsonObject& request)
{
    CardMatch match;
    const auto error = matchCard(request, match);
    if (!error.isEmpty()) {
        return {{}, error};
    }
    return {{{ResultField, match.state == CardMatch::Same      ? QStringLiteral("same")
                           : match.state == CardMatch::Changed ? QStringLiteral("changed")
                                                               : QStringLiteral("new")}},
            {}};
}

BrowserBroker::Outcome BrowserBroker::saveCard(const QJsonObject& request)
{
    CardMatch match;
    auto error = matchCard(request, match);
    if (!error.isEmpty()) {
        return {{}, error};
    }
    if (match.state == CardMatch::Same) {
        return {{{ResultField, QStringLiteral("same")}}, {}};
    }
    const bool isNew = match.state == CardMatch::New;
    error = isNew ? saveNewCard(request, match) : updateCard(request, match);
    if (!error.isEmpty()) {
        return {{}, error};
    }
    m_session.notifyRecordsChanged();
    return {{{ResultField, isNew ? QStringLiteral("saved") : QStringLiteral("updated")}}, {}};
}

QString BrowserBroker::saveNewCard(const QJsonObject& request, const CardMatch& match)
{
    CatalogRecord record;
    record.id = QUuid::createUuid();
    record.name = text(request, QStringLiteral("name")).trimmed();
    record.type = TypeName::PaymentCard;
    record.protection = QStringLiteral("Standard");
    record.payloadShared = true;
    record.expires = text(request, ExpiresField);
    PaymentChange change;
    for (const auto& field : {NumberField, CvvField, CardholderField}) {
        change.values.insert(field, text(request, field));
    }
    QString value;
    const auto wipeValue = qScopeGuard([&value] { value.fill(QChar()); });
    QString ignored;
    // From the same generation as the comparison: the window can have saved this card since.
    return mergePayment(record, {}, change, value, ignored) ? storeShared(std::nullopt, record, value, {}, match.readFrom)
                                                            : Failed;
}

QString BrowserBroker::updateCard(const QJsonObject& request, const CardMatch& match)
{
    const auto& known = *match.record;
    const auto expires = text(request, ExpiresField);
    const bool hasCode = request.contains(CvvField);
    const auto error = approvePin({.site = siteName(text(request, OriginField)),
                                   .name = known.name,
                                   .update = true,
                                   .card = true,
                                   .lastFour = known.lastFour,
                                   .expires = expires,
                                   .dropsCode = match.hasCode && !hasCode});
    if (!error.isEmpty()) {
        return error;
    }
    // Anything the window saved during the PIN counts more than this.
    if (m_session.store()->sharedVault().generation != match.readFrom) {
        return Busy;
    }
    // Read again, so that the details are not kept in memory during the PIN.
    auto stored = readSharedPassword(m_session.store()->payloadDirectory(), m_session.store()->sharedVault(),
                                     payloadForRecord(known).entryId, KeyAccess(*m_session.store()).key());
    const auto wipeStored = qScopeGuard([&stored] { wipe(stored); });
    const auto ended = interrupted();
    if (!ended.isEmpty() || !stored) {
        return ended.isEmpty() ? Failed : ended;
    }
    PaymentData data;
    if (readPayment(known.type, *stored, data) != PaymentRead::Ok) {
        return Failed;
    }
    PaymentChange change;
    if (hasCode) {
        change.values.insert(CvvField, text(request, CvvField));
    } else {
        change.cleared.append(CvvField);
    }
    // The name on the card as the user keeps it stays.
    if (data.values.value(CardholderField).isEmpty()) {
        change.values.insert(CardholderField, text(request, CardholderField));
    }
    auto record = known;
    QString value;
    const auto wipeValue = qScopeGuard([&value] { value.fill(QChar()); });
    QString ignored;
    if (!mergePayment(record, *stored, change, value, ignored)) {
        return Failed;
    }
    const auto amend = [&](CatalogRecord& current) {
        // The month is in the catalog, which the window can save without a new generation.
        if (current.expires != known.expires || current.type != known.type) {
            return false;
        }
        current.lastFour = record.lastFour;
        if (!expires.isEmpty()) {
            current.expires = expires;
        }
        return true;
    };
    return storeShared(known.id, record, value, amend, match.readFrom, false);
}

BrowserBroker::Outcome BrowserBroker::never(const QJsonObject& request)
{
    auto* store = m_session.store();
    QString error;
    const auto host = parseSite(text(request, OriginField))->host;
    if (!store->saveBrowserAccess(withNever(store->browserAccess(), host, true), error)) {
        return {{}, Failed};
    }
    m_session.notifyAccessChanged();
    return {};
}

BrowserBroker::Outcome BrowserBroker::save(quint64 client, const QJsonObject& request)
{
    const auto known = knownLogins(request);
    if (request.contains(HandleField)) {
        const auto offered = m_handles.constFind(text(request, HandleField));
        if (offered == m_handles.constEnd() || offered->client != client || offered->tab) {
            return {{}, Expired};
        }
        const auto handle = *offered;
        // One use, whatever comes of it.
        m_handles.erase(offered);
        // Matched again: the login may have changed since, and the handle is for the site and user name it was made for.
        const auto chosen = std::find_if(known.records.cbegin(), known.records.cend(),
                                         [&handle](const CatalogRecord& record) { return record.id == handle.record; });
        if (handle.until.hasExpired() || chosen == known.records.cend()
            || siteName(handle.origin) != siteName(text(request, OriginField))) {
            return {{}, Expired};
        }
        return update(*chosen, request);
    }
    const bool asNew = request.value(AsNewField).toBool();
    if (known.records.isEmpty() || (asNew && canAdd(known))) {
        return saveNew(request);
    }
    // Nothing is replaced unless it is clear which one, or the user chose it.
    return isOne(known) && !asNew ? update(known.records.first(), request) : choose(client, request, known);
}

BrowserBroker::Outcome BrowserBroker::saveNew(const QJsonObject& request)
{
    const auto origin = text(request, OriginField);
    CatalogRecord record;
    record.id = QUuid::createUuid();
    record.name = parseSite(origin)->host;
    record.type = TypeName::Password;
    record.isAccount = true;
    record.protection = QStringLiteral("Standard");
    record.payloadShared = true;
    record.username = text(request, UsernameField).trimmed();
    record.consoleUrl =
        QUrl(origin).adjusted(QUrl::RemovePath | QUrl::RemoveQuery | QUrl::RemoveFragment).toString(QUrl::FullyEncoded);
    const auto error = storeShared(std::nullopt, record, Secret(request).text);
    if (!error.isEmpty()) {
        return {{}, error};
    }
    m_session.notifyRecordsChanged();
    return {{{ResultField, QStringLiteral("saved")}}, {}};
}

BrowserBroker::Outcome BrowserBroker::update(const CatalogRecord& known, const QJsonObject& request)
{
    if (lacksOwnVault(known)) {
        return {{}, OwnVault};
    }
    const bool own = known.hasPayload && !known.payloadShared;
    const ApprovalRequest approval{.site = siteName(text(request, OriginField)),
                                   .storedSite = siteName(known.consoleUrl),
                                   .name = known.name,
                                   .account = known.username,
                                   .needsOwnPassword = own,
                                   .update = true,
                                   .replaces = known.hasPayload};
    auto error = approvePin(approval);
    if (error.isEmpty()) {
        const Secret value(request);
        error = own ? storeOwn(known, approval, value.text) : storeShared(known.id, known, value.text);
    }
    if (!error.isEmpty()) {
        return {{}, error};
    }
    m_session.notifyRecordsChanged();
    return {{{ResultField, QStringLiteral("updated")}}, {}};
}

QString BrowserBroker::storeShared(const std::optional<QUuid>& known,
                                   CatalogRecord record,
                                   const QString& value,
                                   const std::function<bool(CatalogRecord&)>& amend,
                                   const std::optional<QUuid>& readFrom,
                                   bool keepPrevious)
{
    const auto directory = m_session.store()->payloadDirectory();
    const auto vault = m_session.store()->sharedVault();
    if (readFrom && *readFrom != vault.generation) {
        return Busy;
    }
    const auto staged = stageSharedPassword(directory, vault, payloadForRecord(record).entryId,
                                            KeyAccess(*m_session.store()).key(), value, record.hasPayload, keepPrevious);
    // A browser that leaves now does not take the save back; one that was removed in Settings has no more say.
    if (m_session.epoch() != m_epoch || activeRemoved()) {
        if (staged) {
            discardSharedVault(directory, staged->generation);
        }
        return m_session.epoch() != m_epoch ? Locked : NotPaired;
    }
    if (!staged) {
        return Failed;
    }
    auto* store = m_session.store();
    // The window can have saved something during the prompt or the write: its record counts, and its values must not be
    // replaced by a copy made before them.
    auto current = known ? recordWithId(*store, *known) : std::optional<CatalogRecord>(record);
    if (store->sharedVault().generation != vault.generation || !current || current->hasPayload != record.hasPayload
        || (current->hasPayload && !current->payloadShared) || lacksOwnVault(*current) || (amend && !amend(*current))) {
        // Also the copy the window replaced, which it could not remove while it was being read here.
        removeStaleSharedVaults(directory, store->sharedVault().generation);
        return Busy;
    }
    record = *current;
    record.hasPayload = true;
    record.payloadShared = true;
    record.payloadDigest.clear();
    markRotated(record, QDate::currentDate());
    QVector<CatalogRecord> records{record};
    QString error;
    const bool saved = known ? store->saveRecord(record, error, &*staged) : store->addRecords(records, error, &*staged);
    return saved ? QString() : Failed;
}

QString BrowserBroker::storeOwn(const CatalogRecord& known, const ApprovalRequest& request, const QString& value)
{
    const auto directory = m_session.store()->payloadDirectory();
    const auto previous = payloadForRecord(known);
    const auto windowPlace = QUuid::createUuidV5(previous.vaultId, QByteArrayLiteral("replacement"));
    if (QFile::exists(payloadPath(directory, payloadForRecord(windowPlace)))) {
        // Left by a save of the window that was cut off. Saving the item in the window picks it up.
        return Failed;
    }
    // Never that place: the window can replace the item while this waits for a read or write. So nothing but this call
    // knows the new file until a record points to it, and only this call removes it.
    const auto next = payloadForRecord(QUuid::createUuid());
    const auto changedMeanwhile = [&] {
        const auto current = m_session.epoch() == m_epoch ? recordWithId(*m_session.store(), known.id) : std::nullopt;
        return !current || !current->hasPayload || current->payloadShared || current->payloadId != known.payloadId
               || current->payloadDigest != known.payloadDigest;
    };
    QSharedPointer<const CompositeKey> key;
    const auto refused = approveOwn(request, [&](const QSharedPointer<const CompositeKey>& typed) {
        QByteArray digest;
        key = typed;
        // The password is not to blame when the window has replaced the file.
        return (verifyPayload(directory, previous, typed, &digest)
                && (known.payloadDigest.isEmpty() || known.payloadDigest == digest))
               || changedMeanwhile();
    });
    if (!refused.isEmpty()) {
        return refused;
    }
    if (changedMeanwhile()) {
        return Busy;
    }
    QByteArray digest;
    const bool written = writePayloadPassword(directory, next, key, value, false, true, previous)
                         && verifyPayload(directory, next, key, &digest);
    const auto discard = [&](const QString& error) {
        QFile::remove(payloadPath(directory, next));
        return error;
    };
    if (m_session.epoch() != m_epoch) {
        return discard(Locked);
    }
    if (activeRemoved()) {
        return discard(NotPaired);
    }
    if (changedMeanwhile()) {
        return discard(Busy);
    }
    if (!written) {
        return discard(Failed);
    }
    auto* store = m_session.store();
    auto current = recordWithId(*store, known.id);
    current->payloadId = next.vaultId;
    current->payloadDigest = digest;
    markRotated(*current, QDate::currentDate());
    QString error;
    if (!store->saveRecord(*current, error)) {
        return discard(Failed);
    }
    QFile::remove(payloadPath(directory, previous));
    return {};
}

QString BrowserBroker::approveOwn(const ApprovalRequest& request,
                                  const std::function<bool(const QSharedPointer<const CompositeKey>&)>& check)
{
    QString problem;
    for (;;) {
        auto typed = m_prompt.ownPassword(request, problem);
        const auto wipeTyped = qScopeGuard([&typed] { wipe(typed); });
        auto ended = interrupted();
        if (!ended.isEmpty()) {
            return ended;
        }
        if (!typed) {
            return Cancelled;
        }
        auto key = QSharedPointer<CompositeKey>::create();
        key->addKey(QSharedPointer<PasswordKey>::create(*typed));
        wipe(typed);
        const bool right = check(key);
        ended = interrupted();
        if (!ended.isEmpty()) {
            return ended;
        }
        if (right) {
            return {};
        }
        problem = tr("Could not open the item. Check its password.");
    }
}

QString BrowserBroker::approveFill(const ApprovalRequest& request)
{
    const auto withMaster = [this, &request](const QString& why) {
        QStringList lines{(request.card             ? tr("Fill the card %1 at %2.")
                           : request.seed.isEmpty() ? tr("Fill the login %1 at %2.")
                                                    : tr("Fill the 2FA code of %1 at %2."))
                              .arg(request.name, request.site)};
        lines.append(domainLines(request.site));
        if (request.card && !request.lastFour.isEmpty()) {
            lines.append(tr("It ends in %1.").arg(request.lastFour));
        }
        if (!request.account.isEmpty()) {
            lines.append(tr("Account: %1").arg(request.account));
        }
        lines.append(shopLines(request));
        lines.append(payeeLines(request));
        const auto other = request.card ? QString() : otherSiteText(request);
        if (!other.isEmpty()) {
            lines.append(other);
        }
        lines.append(why);
        return approveMaster(lines.join(QLatin1Char('\n')),
                             [this](const QString& typed) { return isMasterPassword(typed); });
    };
    if (!m_hello.unavailableReason().isEmpty()) {
        return withMaster(tr("Windows Hello is not available, so this needs your master password."));
    }
    const auto refused = approvePin(request);
    if (!refused.isEmpty()) {
        return refused;
    }
    // Makes the key when there is none: the browser was paired before Windows Hello was set up, or it was reset. A key
    // that exists, which can protect the vault itself, is never replaced.
    QString problem;
    bool cancelled = false;
    const bool confirmed = !m_hello.sign(randomGen()->randomArray(ChallengeSize), true, problem, &cancelled).isEmpty();
    const auto ended = interrupted();
    if (!ended.isEmpty() || confirmed) {
        return ended;
    }
    return cancelled ? Cancelled
                     : withMaster(problem + QLatin1Char('\n') + tr("Enter your master password instead."));
}

QString BrowserBroker::approvePin(const ApprovalRequest& request)
{
    const auto lastTry = tr("One more wrong PIN locks the vault.");
    // Those tries can be someone else's, so the user is told before typing anything.
    QString problem = m_wrongSinceRight == 0   ? QString()
                      : m_wrongSinceRight == 1 ? tr("1 wrong PIN was entered since the last right one.")
                                               : tr("%1 wrong PINs were entered since the last right one.")
                                                     .arg(m_wrongSinceRight);
    if (m_wrongPins == MaxWrongPins - 1) {
        problem += QLatin1Char(' ') + lastTry;
    }
    for (;;) {
        auto typed = m_prompt.pin(request, problem);
        const auto wipeTyped = qScopeGuard([&typed] { wipe(typed); });
        const auto ended = interrupted();
        if (!ended.isEmpty()) {
            return ended;
        }
        if (!typed) {
            return Cancelled;
        }
        if (pinMatches(m_session.store()->browserAccess(), *typed)) {
            m_wrongPins = 0;
            m_wrongSinceRight = 0;
            return {};
        }
        ++m_wrongSinceRight;
        // Counted over all requests and browsers, so that cancelling gives no new tries.
        if (++m_wrongPins >= MaxWrongPins) {
            m_wrongPins = 0;
            m_session.lockAll();
            return Locked;
        }
        problem = tr("That is not the Vaultwerk PIN.");
        if (m_wrongPins == MaxWrongPins - 1) {
            problem += QLatin1Char(' ') + lastTry;
        }
    }
}

QString BrowserBroker::approveMaster(const QString& reason, const std::function<bool(QString&)>& check)
{
    QString problem;
    for (;;) {
        auto typed = m_prompt.masterPassword(reason, problem);
        const auto wipeTyped = qScopeGuard([&typed] { wipe(typed); });
        const auto ended = interrupted();
        if (!ended.isEmpty()) {
            return ended;
        }
        if (!typed) {
            return Cancelled;
        }
        if (check(*typed)) {
            return {};
        }
        problem = tr("That is not the master password.");
    }
}

bool BrowserBroker::isMasterPassword(const QString& typed) const
{
    const auto* store = m_session.store();
    return store && store->usesKey(*store->keyFor(typed));
}

QString BrowserBroker::interrupted() const
{
    // The PC can have slept during it.
    m_session.checkTime();
    return m_session.epoch() != m_epoch ? Locked
           : m_activeLeft               ? Cancelled
           : activeRemoved()            ? NotPaired
                                        : QString();
}
} // namespace ProjectVault
