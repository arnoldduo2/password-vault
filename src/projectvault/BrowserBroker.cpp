/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "BrowserBroker.h"
#include "BridgeProtocol.h"
#include "BrowserAccess.h"
#include "BrowserPrompt.h"
#include "HelloProtection.h"
#include "ItemTypes.h"
#include "PayloadStore.h"
#include "RecordDialog.h"
#include "SiteMatch.h"
#include "VaultSession.h"
#include "crypto/Random.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QDate>
#include <QFile>
#include <QJsonArray>
#include <QScopeGuard>
#include <QSet>
#include <QStringList>
#include <QUrl>

#include <algorithm>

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

const auto OriginField = QStringLiteral("origin");
const auto HandleField = QStringLiteral("handle");
const auto TabField = QStringLiteral("tab");
const auto TokenField = QStringLiteral("token");
const auto BrowserField = QStringLiteral("browser");
const auto UsernameField = QStringLiteral("username");
const auto PasswordField = QStringLiteral("password");
const auto ResultField = QStringLiteral("result");

constexpr int MaxWrongPins = 3;
constexpr int MaxWrongGuesses = 5;
constexpr int MaxUsername = 1024;
constexpr int MaxPassword = 4096;
constexpr int MaxAccounts = 50;
constexpr int MaxBrowserName = 100;
constexpr int TokenSize = 32;
constexpr int HandleSize = 18;
constexpr int ChallengeSize = 32;

bool isWhole(const QJsonValue& value)
{
    return value.isDouble() && value.toInteger(-1) >= 0;
}

QString text(const QJsonObject& request, const QString& field)
{
    return request.value(field).toString();
}

bool validRequest(const QString& type, const QJsonObject& request)
{
    if (type == QStringLiteral("status") || type == QStringLiteral("launch") || type == QStringLiteral("unlock")) {
        return true;
    }
    if (type == QStringLiteral("pair")) {
        const auto name = text(request, BrowserField).simplified();
        return !name.isEmpty() && name.size() <= MaxBrowserName;
    }
    if (type == QStringLiteral("find")) {
        return parseSite(text(request, OriginField)) && isWhole(request.value(TabField));
    }
    if (type == QStringLiteral("never")) {
        return parseSite(text(request, OriginField)).has_value();
    }
    if (type == QStringLiteral("check") || type == QStringLiteral("save")) {
        const auto password = text(request, PasswordField);
        return parseSite(text(request, OriginField)) && request.value(UsernameField).isString()
               && text(request, UsernameField).size() <= MaxUsername && !password.isEmpty()
               && password.size() <= MaxPassword;
    }
    return type == QStringLiteral("fill") && !text(request, HandleField).isEmpty();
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

std::optional<CatalogRecord> recordWithId(const CatalogStore& store, const QUuid& id)
{
    for (const auto& record : store.records()) {
        if (record.id == id) {
            return record;
        }
    }
    return std::nullopt;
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
    if (type == QStringLiteral("status")) {
        return status(request);
    }
    if (type == QStringLiteral("launch")) {
        return {};
    }
    const bool pairing = type == QStringLiteral("pair");
    if (!pairing) {
        if (text(request, TokenField).isEmpty() || (m_session.catalog() && !isPaired(request))) {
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
    if (m_active) {
        return {{}, Busy};
    }
    m_active = client;
    m_activeLeft = false;
    m_epoch = m_session.epoch();
    const auto done = qScopeGuard([this] { m_active.reset(); });
    if (unlocking) {
        return unlock();
    }
    if (type == QStringLiteral("fill")) {
        return fill(client, request);
    }
    if (type == QStringLiteral("check")) {
        return check(request);
    }
    // The rest writes. It waits for nothing the window is doing, which could be about to write as well.
    if (m_session.windowBusy && m_session.windowBusy()) {
        return {{}, Busy};
    }
    return pairing ? pair(request) : type == QStringLiteral("save") ? save(request) : never(request);
}

BrowserBroker::Outcome BrowserBroker::status(const QJsonObject& request) const
{
    Outcome outcome;
    outcome.fields.insert(QStringLiteral("state"),
                          m_session.store() ? QStringLiteral("unlocked") : QStringLiteral("locked"));
    // Not known while everything is locked: the paired browsers are in the catalog.
    if (m_session.catalog()) {
        outcome.fields.insert(QStringLiteral("paired"), isPaired(request));
    }
    return outcome;
}

bool BrowserBroker::isPaired(const QJsonObject& request) const
{
    const auto* catalog = m_session.catalog();
    return catalog
           && knowsToken(catalog->browserAccess(), QByteArray::fromBase64(text(request, TokenField).toLatin1()));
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
    auto error = approveMaster(tr("Connect %1 to Vaultwerk? It can then ask for your website logins. You approve each one.")
                                   .arg(name),
                               [this](const QString& typed) { return isMasterPassword(typed); });
    if (!error.isEmpty()) {
        return {{}, error};
    }
    // A fill is approved with the Windows Hello key, which a vault without Hello protection has not needed so far.
    if (m_hello.unavailableReason().isEmpty()) {
        QString ignored;
        const bool made = !m_hello.sign(randomGen()->randomArray(ChallengeSize), true, ignored).isEmpty();
        error = interrupted();
        if (error.isEmpty() && !made) {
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
    Outcome outcome;
    outcome.fields.insert(TokenField, QString::fromLatin1(token.toBase64()));
    token.fill(0);
    return outcome;
}

BrowserBroker::Outcome BrowserBroker::find(quint64 client, const QJsonObject& request)
{
    const auto origin = text(request, OriginField);
    const auto tab = request.value(TabField).toInt();
    // What the tab was offered before is replaced.
    m_handles.removeIf([client, tab](const auto& item) {
        return item.value().until.hasExpired() || (item.value().client == client && item.value().tab == tab);
    });
    struct Match
    {
        const CatalogRecord* record;
        bool sameHost;
    };
    QVector<Match> matches;
    QSet<QUuid> withSeed;
    const auto& records = m_session.store()->records();
    for (const auto& record : records) {
        if (record.type == TypeName::OtpSeed && record.hasPayload) {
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
        const auto id = QString::fromLatin1(randomGen()->randomArray(HandleSize).toBase64());
        m_handles.insert(id, {client, tab, origin, match.record->id, QDeadlineTimer(handleMs)});
        accounts.append(QJsonObject{{HandleField, id},
                                    {QStringLiteral("name"), match.record->name},
                                    {QStringLiteral("username"), match.record->username},
                                    {QStringLiteral("host"), siteName(match.record->consoleUrl)},
                                    {QStringLiteral("sameHost"), match.sameHost},
                                    {QStringLiteral("hasCode"), withSeed.contains(match.record->id)}});
    }
    return {{{QStringLiteral("accounts"), accounts}}, {}};
}

BrowserBroker::Outcome BrowserBroker::fill(quint64 client, const QJsonObject& request)
{
    const auto offered = m_handles.constFind(text(request, HandleField));
    if (offered == m_handles.constEnd() || offered->client != client) {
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
    const ApprovalRequest approval{siteName(handle.origin), siteName(record->consoleUrl),
                                   record->username.isEmpty() ? record->name : record->username, !record->payloadShared};
    auto error = approveFill(approval);
    if (!error.isEmpty()) {
        return {{}, error};
    }

    std::optional<QString> value;
    const auto wipeValue = qScopeGuard([&value] { wipe(value); });
    // Copies: a vault read runs a nested event loop, in which the catalog can close.
    const auto directory = m_session.store()->payloadDirectory();
    const auto reference = payloadForRecord(*record);
    if (record->payloadShared) {
        const auto vault = m_session.store()->sharedVault();
        value = readSharedPassword(directory, vault, reference.entryId, KeyAccess(*m_session.store()).key());
    } else {
        error = approveOwn(approval, [&](const QSharedPointer<const CompositeKey>& key) {
            value = readPayloadPassword(directory, reference, key, record->payloadDigest);
            return value.has_value();
        });
        if (!error.isEmpty()) {
            return {{}, error};
        }
    }
    error = interrupted();
    if (error.isEmpty() && !value) {
        error = Failed;
    }
    if (!error.isEmpty()) {
        return {{}, error};
    }
    return {{{QStringLiteral("username"), record->username}, {QStringLiteral("password"), *value}}, {}};
}

std::optional<CatalogRecord> BrowserBroker::knownLogin(const QJsonObject& request) const
{
    const auto origin = text(request, OriginField);
    const auto username = text(request, UsernameField).trimmed();
    std::optional<CatalogRecord> ofDomain;
    for (const auto& record : m_session.store()->records()) {
        if (!record.isAccount || record.payloadFile
            || record.username.trimmed().compare(username, Qt::CaseInsensitive) != 0) {
            continue;
        }
        const auto match = matchSite(record.consoleUrl, origin);
        if (match == SiteMatch::SameHost) {
            return record;
        }
        if (match == SiteMatch::SameDomain && !ofDomain) {
            ofDomain = record;
        }
    }
    return ofDomain;
}

BrowserBroker::Outcome BrowserBroker::check(const QJsonObject& request)
{
    const auto result = [](const char* text) { return Outcome{{{ResultField, QLatin1String(text)}}, {}}; };
    if (isNever(m_session.store()->browserAccess(), parseSite(text(request, OriginField))->host)) {
        return result("never");
    }
    const auto known = knownLogin(request);
    if (!known) {
        return result("new");
    }
    // Neither is opened, so this tells nothing about a password.
    if (!known->hasPayload || !known->payloadShared) {
        return result("changed");
    }
    auto& guesses = m_guesses[known->id];
    guesses.wrong.removeIf([](const QDeadlineTimer& until) { return until.hasExpired(); });
    // Before the read: a right password must not be told either, or a page could go on trying.
    guesses.stopped = guesses.stopped || guesses.wrong.size() >= MaxWrongGuesses;
    if (guesses.stopped) {
        return {{}, QStringLiteral("limit")};
    }
    // Copies: a vault read runs a nested event loop, in which the catalog can close.
    const auto directory = m_session.store()->payloadDirectory();
    const auto vault = m_session.store()->sharedVault();
    auto value = readSharedPassword(directory, vault, payloadForRecord(*known).entryId, KeyAccess(*m_session.store()).key());
    const auto wipeValue = qScopeGuard([&value] { wipe(value); });
    const auto ended = interrupted();
    if (!ended.isEmpty() || !value) {
        return {{}, ended.isEmpty() ? Failed : ended};
    }
    if (*value == text(request, PasswordField)) {
        return result("same");
    }
    m_guesses[known->id].wrong.append(QDeadlineTimer(guessMs));
    return result("changed");
}

BrowserBroker::Outcome BrowserBroker::never(const QJsonObject& request)
{
    auto* store = m_session.store();
    QString error;
    const auto host = parseSite(text(request, OriginField))->host;
    return {{}, store->saveBrowserAccess(withNever(store->browserAccess(), host, true), error) ? QString() : Failed};
}

BrowserBroker::Outcome BrowserBroker::save(const QJsonObject& request)
{
    const auto origin = text(request, OriginField);
    auto value = text(request, PasswordField);
    const auto wipeValue = qScopeGuard([&value] { value.fill(QChar()); });
    const auto known = knownLogin(request);
    QString error;
    if (!known) {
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
        error = storeShared(std::nullopt, record, value);
    } else {
        const bool own = known->hasPayload && !known->payloadShared;
        const ApprovalRequest approval{siteName(origin), siteName(known->consoleUrl),
                                       known->username.isEmpty() ? known->name : known->username, own, true};
        error = approvePin(approval);
        if (error.isEmpty()) {
            error = own ? storeOwn(*known, approval, value) : storeShared(known->id, *known, value);
        }
    }
    if (!error.isEmpty()) {
        return {{}, error};
    }
    m_session.notifyRecordsChanged();
    return {{{ResultField, known ? QStringLiteral("updated") : QStringLiteral("saved")}}, {}};
}

QString BrowserBroker::storeShared(const std::optional<QUuid>& known, CatalogRecord record, const QString& value)
{
    const auto directory = m_session.store()->payloadDirectory();
    const auto vault = m_session.store()->sharedVault();
    const auto staged = stageSharedPassword(directory, vault, payloadForRecord(record).entryId,
                                            KeyAccess(*m_session.store()).key(), value, record.hasPayload, true);
    // A browser that leaves now does not take the save back.
    if (m_session.epoch() != m_epoch) {
        if (staged) {
            discardSharedVault(directory, staged->generation);
        }
        return Locked;
    }
    if (!staged) {
        return Failed;
    }
    auto* store = m_session.store();
    // The window can have saved something during the prompt or the write: its record counts, and its values must not be
    // replaced by a copy made before them.
    const auto current = known ? recordWithId(*store, *known) : std::optional<CatalogRecord>(record);
    if (store->sharedVault().generation != vault.generation || !current || current->hasPayload != record.hasPayload
        || (current->hasPayload && !current->payloadShared)) {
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
    // The same place the window uses for a replacement.
    const auto next = payloadForRecord(QUuid::createUuidV5(previous.vaultId, QByteArrayLiteral("replacement")));
    const auto path = payloadPath(directory, next);
    if (QFile::exists(path)) {
        // Left by a save that was cut off. Saving the item in the window picks it up.
        return Failed;
    }
    QSharedPointer<const CompositeKey> key;
    const auto refused = approveOwn(request, [&](const QSharedPointer<const CompositeKey>& typed) {
        QByteArray digest;
        key = typed;
        return verifyPayload(directory, previous, typed, &digest)
               && (known.payloadDigest.isEmpty() || known.payloadDigest == digest);
    });
    if (!refused.isEmpty()) {
        return refused;
    }
    QByteArray digest;
    const bool written = writePayloadPassword(directory, next, key, value, false, true, previous)
                         && verifyPayload(directory, next, key, &digest);
    const auto discard = [&path](const QString& error) {
        QFile::remove(path);
        return error;
    };
    if (m_session.epoch() != m_epoch) {
        return discard(Locked);
    }
    if (!written) {
        return discard(Failed);
    }
    auto* store = m_session.store();
    auto current = recordWithId(*store, known.id);
    if (!current || current->payloadId != known.payloadId || current->payloadShared) {
        return discard(Busy);
    }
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
    if (!m_hello.unavailableReason().isEmpty()) {
        QStringList lines{tr("Fill the login %1 at %2.").arg(request.account, request.site)};
        const auto other = otherSiteText(request);
        if (!other.isEmpty()) {
            lines.append(other);
        }
        lines.append(tr("Windows Hello is not available, so this needs your master password."));
        return approveMaster(lines.join(QLatin1Char('\n')),
                             [this](const QString& typed) { return isMasterPassword(typed); });
    }
    const auto refused = approvePin(request);
    if (!refused.isEmpty()) {
        return refused;
    }
    QString ignored;
    const bool confirmed = !m_hello.sign(randomGen()->randomArray(ChallengeSize), false, ignored).isEmpty();
    const auto ended = interrupted();
    return !ended.isEmpty() ? ended : confirmed ? QString() : Cancelled;
}

QString BrowserBroker::approvePin(const ApprovalRequest& request)
{
    QString problem;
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
            return {};
        }
        // Counted over all requests and browsers, so that cancelling gives no new tries.
        if (++m_wrongPins >= MaxWrongPins) {
            m_wrongPins = 0;
            m_session.lockAll();
            return Locked;
        }
        problem = m_wrongPins == MaxWrongPins - 1
                      ? tr("That is not the Vaultwerk PIN. One more wrong PIN locks the vault.")
                      : tr("That is not the Vaultwerk PIN.");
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
    return m_session.epoch() != m_epoch ? Locked : m_activeLeft ? Cancelled : QString();
}
} // namespace ProjectVault
