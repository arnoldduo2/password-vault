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
#include "SiteMatch.h"
#include "VaultSession.h"
#include "crypto/Random.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QJsonArray>
#include <QScopeGuard>
#include <QSet>
#include <QStringList>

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

constexpr int MaxWrongPins = 3;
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
    return unlocking ? unlock() : pairing ? pair(request) : fill(client, request);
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
    if (m_session.windowBusy && m_session.windowBusy()) {
        return {{}, Busy};
    }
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
        QString problem;
        while (!value) {
            auto typed = m_prompt.ownPassword(approval, problem);
            const auto wipeTyped = qScopeGuard([&typed] { wipe(typed); });
            error = interrupted();
            if (error.isEmpty() && !typed) {
                error = Cancelled;
            }
            if (!error.isEmpty()) {
                return {{}, error};
            }
            auto key = QSharedPointer<CompositeKey>::create();
            key->addKey(QSharedPointer<PasswordKey>::create(*typed));
            wipe(typed);
            value = readPayloadPassword(directory, reference, key, record->payloadDigest);
            error = interrupted();
            if (!error.isEmpty()) {
                return {{}, error};
            }
            problem = tr("Could not open the item. Check its password.");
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
