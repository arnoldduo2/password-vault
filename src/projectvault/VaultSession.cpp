/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "VaultSession.h"
#include "CatalogStore.h"
#include "keys/CompositeKey.h"

#include <QScopedValueRollback>
#include <QTimer>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace ProjectVault
{
VaultSession::VaultSession(QObject* parent)
    : QObject(parent)
    // Includes the time asleep, unlike the clocks for time spent working ("Interrupt Time", Microsoft Learn).
    , clock([] { return static_cast<qint64>(GetTickCount64()); })
    , m_limit(new QTimer(this))
    , m_tick(new QTimer(this))
{
    m_limit->setSingleShot(true);
    connect(m_limit, &QTimer::timeout, this, &VaultSession::endTime);
    connect(m_tick, &QTimer::timeout, this, &VaultSession::checkTime);
}

VaultSession::~VaultSession() = default;

void VaultSession::setEnabled(bool on)
{
    if (on == m_enabled) {
        return;
    }
    m_enabled = on;
    if (!on) {
        closeHeld();
    }
    emit enabledChanged(on);
    changed();
}

bool VaultSession::isEnabled() const
{
    return m_enabled;
}

void VaultSession::windowUnlocked(CatalogStore* store)
{
    m_window = store;
    startTime();
    changed();
}

void VaultSession::windowLocked(std::unique_ptr<CatalogStore> store)
{
    m_window = nullptr;
    if (store && store->isOpen() && keeps()) {
        store->sealKey();
    } else if (store) {
        store->close();
    }
    if (store && store->isOpen()) {
        closeHeld();
        m_held = std::move(store);
    } else {
        retire(std::move(store));
    }
    changed();
}

bool VaultSession::keeps() const
{
    return m_enabled && !m_locking && m_limit->isActive() && !slept() && clock() < m_end;
}

CatalogStore* VaultSession::held() const
{
    return m_held.get();
}

std::unique_ptr<CatalogStore> VaultSession::takeBack()
{
    if (!m_held) {
        return {};
    }
    auto store = std::move(m_held);
    store->unsealKey();
    changed();
    return store;
}

void VaultSession::retire(std::unique_ptr<CatalogStore> store)
{
    if (store) {
        m_retired.push_back(std::move(store));
    }
}

CatalogStore* VaultSession::store() const
{
    if (!m_enabled || !m_limit->isActive()) {
        return nullptr;
    }
    auto* store = m_window ? m_window : m_held.get();
    return store && store->isOpen() ? store : nullptr;
}

const CatalogStore* VaultSession::catalog() const
{
    return m_enabled && windowOpen() ? m_window : store();
}

qint64 VaultSession::remainingMs() const
{
    if (!store()) {
        return 0;
    }
    return qMax<qint64>(0, m_end - clock());
}

bool VaultSession::windowOpen() const
{
    return m_window && m_window->isOpen();
}

quint64 VaultSession::epoch() const
{
    return m_epoch;
}

void VaultSession::lockAll()
{
    {
        const QScopedValueRollback<bool> locking(m_locking, true);
        emit lockRequested();
    }
    stopTime();
    closeHeld();
    changed();
}

void VaultSession::checkTime()
{
    if (!m_limit->isActive()) {
        return;
    }
    const bool afterSleep = slept();
    m_lastTick = clock();
    if (m_enabled && afterSleep) {
        // As when Windows tells of the sleep: ScreenLockListener.
        lockAll();
    } else if (m_lastTick >= m_end) {
        endTime();
    }
}

bool VaultSession::slept() const
{
    return clock() - m_lastTick > maxGapMs;
}

bool VaultSession::renew(QString& password)
{
    const bool right = m_enabled && windowOpen() && m_window->usesKey(*m_window->keyFor(password));
    password.fill(QChar());
    password.clear();
    if (right) {
        startTime();
        changed();
    }
    return right;
}

void VaultSession::notifyRecordsChanged()
{
    emit recordsChanged();
}

void VaultSession::notifyAccessChanged()
{
    emit accessChanged();
}

void VaultSession::notifyBrowsersChanged()
{
    emit browsersChanged();
}

void VaultSession::startTime()
{
    m_lastTick = clock();
    m_end = m_lastTick + limitMs;
    m_limit->start(limitMs);
    m_tick->start(tickMs);
    emit unlocked();
}

void VaultSession::stopTime()
{
    m_limit->stop();
    m_tick->stop();
}

void VaultSession::endTime()
{
    stopTime();
    closeHeld();
    changed();
}

void VaultSession::closeHeld()
{
    if (m_held) {
        m_held->close();
        retire(std::move(m_held));
    }
}

void VaultSession::changed()
{
    ++m_epoch;
    const bool unlocked = store() != nullptr;
    if (unlocked != m_wasUnlocked) {
        m_wasUnlocked = unlocked;
        emit stateChanged(unlocked);
    }
    emit epochChanged();
}
} // namespace ProjectVault
