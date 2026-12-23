/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "VaultSession.h"
#include "CatalogStore.h"
#include "keys/CompositeKey.h"

#include <QScopedValueRollback>
#include <QTimer>

namespace ProjectVault
{
VaultSession::VaultSession(QObject* parent)
    : QObject(parent)
    , m_limit(new QTimer(this))
{
    m_limit->setSingleShot(true);
    connect(m_limit, &QTimer::timeout, this, [this] {
        closeHeld();
        changed();
    });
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
    return m_enabled && !m_locking && m_limit->isActive();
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
    m_limit->stop();
    closeHeld();
    changed();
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

void VaultSession::startTime()
{
    m_limit->start(limitMs);
    emit unlocked();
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
