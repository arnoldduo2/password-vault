/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "Authenticator.h"

#include "CatalogStore.h"
#include "core/Base32.h"
#include "core/Totp.h"
#include "crypto/Random.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QUrl>
#include <botan/mem_ops.h>

#include <algorithm>

namespace ProjectVault
{
namespace
{
const auto Seed = QStringLiteral("seed");
const auto RecoveryHash = QStringLiteral("recoveryHash");
const auto RecoveryRequired = QStringLiteral("recoveryRequired");
const auto LastStep = QStringLiteral("lastStep");
const auto RetryAfter = QStringLiteral("retryAfter");
const auto Failures = QStringLiteral("failures");

QString message(const char* text)
{
    return QCoreApplication::translate("Authenticator", text);
}

QByteArray recoveryHash(const QString& recoveryCode)
{
    return QCryptographicHash::hash(recoveryCode.trimmed().toLower().toUtf8(), QCryptographicHash::Sha256).toHex();
}

bool sameBytes(const QByteArray& expected, const QByteArray& input)
{
    return expected.size() == input.size()
           && Botan::constant_time_compare(reinterpret_cast<const uint8_t*>(expected.constData()),
                                           reinterpret_cast<const uint8_t*>(input.constData()),
                                           static_cast<size_t>(expected.size()));
}

bool recordFailure(CatalogStore& store, QJsonObject state, qint64 now, QString& error)
{
    const auto failures = std::clamp(state.value(Failures).toInt(), 0, 4) + 1;
    state.insert(Failures, failures);
    state.insert(RetryAfter, now + (failures == 5 ? 60 : 5));
    if (store.saveAuthenticator(state, error)) {
        error = message("The code was incorrect. Wait before trying again.");
    }
    return false;
}
} // namespace

QString Authenticator::newSeed()
{
    return QString::fromLatin1(Base32::removePadding(Base32::encode(randomGen()->randomArray(20))));
}

QString Authenticator::newRecoveryCode()
{
    return QString::fromLatin1(randomGen()->randomArray(24).toHex());
}

bool Authenticator::matchesCode(const QString& seed, const QString& code, qint64 now)
{
    if (now < Totp::DEFAULT_STEP || code.size() != Totp::DEFAULT_DIGITS
        || Base32::decode(Base32::addPadding(seed.toLatin1())).size() < 16) {
        return false;
    }
    bool valid = false;
    const auto expected = Totp::generateTotp(Totp::createSettings(seed), &valid, static_cast<quint64>(now));
    return valid && sameBytes(expected.toLatin1(), code.toLatin1());
}

QVector<OtpCode> Authenticator::websiteCodes(const QString& seedOrUri, qint64 now, qint64 windowSeconds)
{
    const auto input = seedOrUri.trimmed();
    QSharedPointer<Totp::Settings> settings;
    if (input.startsWith(QStringLiteral("otpauth:"), Qt::CaseInsensitive)) {
        const QUrl url(input);
        if (!url.isValid() || url.host().compare(QStringLiteral("totp"), Qt::CaseInsensitive) != 0) {
            return {};
        }
        settings = Totp::parseSettings(input);
    } else {
        auto compact = input;
        compact.remove(QLatin1Char(' '));
        compact.remove(QLatin1Char('-'));
        settings = Totp::createSettings(compact.toUpper());
        compact.fill(QChar());
    }
    if (!settings || now <= 0 || windowSeconds < 0 || settings->step == 0) {
        return {};
    }
    auto secret = Base32::decode(Base32::sanitizeInput(settings->key.toLatin1()));
    const bool usable = secret.size() >= 10;
    secret.fill(0);
    if (!usable) {
        return {};
    }
    const qint64 step = settings->step;
    QVector<OtpCode> codes;
    for (auto start = (now / step) * step; start <= now + windowSeconds && codes.size() < 64; start += step) {
        bool valid = false;
        const auto code = Totp::generateTotp(settings, &valid, static_cast<quint64>(start));
        if (!valid) {
            return {};
        }
        codes.append({code, start, start + step});
    }
    settings->key.fill(QChar());
    return codes;
}

bool Authenticator::enroll(CatalogStore& store,
                           const QString& seed,
                           const QString& recoveryCode,
                           const QString& previousRecoveryCode,
                           const QString& code,
                           qint64 now,
                           QString& error)
{
    const auto state = store.authenticator();
    if (!store.isOpen() || now < state.value(RetryAfter).toInteger()) {
        error = message("Unlock the catalog and wait before trying again.");
        return false;
    }
    if (!state.isEmpty() && !sameBytes(state.value(RecoveryHash).toString().toLatin1(), recoveryHash(previousRecoveryCode))) {
        return recordFailure(store, state, now, error);
    }
    if (seed == state.value(Seed).toString() || recoveryCode.size() < 32 || !matchesCode(seed, code, now)) {
        error = message("Enter a current code from the new authenticator before saving.");
        return false;
    }
    return store.saveAuthenticator({{Seed, seed},
                                    {RecoveryHash, QString::fromLatin1(recoveryHash(recoveryCode))},
                                    {LastStep, now / Totp::DEFAULT_STEP},
                                    {RetryAfter, 0},
                                    {Failures, 0},
                                    {RecoveryRequired, false}},
                                   error);
}

bool Authenticator::matchesRecoveryCode(const CatalogStore& store, const QString& recoveryCode)
{
    const auto expected = store.authenticator().value(RecoveryHash).toString().toLatin1();
    return !expected.isEmpty() && sameBytes(expected, recoveryHash(recoveryCode));
}

bool Authenticator::approve(CatalogStore& store, const QString& code, qint64 now, QString& error)
{
    auto state = store.authenticator();
    if (!store.isOpen()) {
        error = message("The catalog is locked.");
        return false;
    }
    if (state.isEmpty()) {
        return true;
    }
    const auto step = now / Totp::DEFAULT_STEP;
    if (state.value(RecoveryRequired).toBool() || !state.value(LastStep).isDouble()) {
        error = message("Re-enroll Authenticator in Settings using the saved recovery code.");
        return false;
    }
    if (now < state.value(RetryAfter).toInteger() || step <= state.value(LastStep).toInteger()) {
        error = message("Wait for a new code before trying again.");
        return false;
    }
    if (!matchesCode(state.value(Seed).toString(), code, now)) {
        return recordFailure(store, state, now, error);
    }
    state.insert(LastStep, step);
    state.insert(RetryAfter, 0);
    state.insert(Failures, 0);
    return store.saveAuthenticator(state, error);
}
} // namespace ProjectVault
