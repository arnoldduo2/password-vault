/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#ifndef PROJECTVAULT_VAULTSESSION_H
#define PROJECTVAULT_VAULTSESSION_H

#include <QObject>
#include <QString>

#include <functional>
#include <memory>
#include <vector>

class QTimer;

namespace ProjectVault
{
class CatalogStore;

// Keeps the vault available to the browser connection for some hours after the master password was typed, also while the
// window is locked: then the window has handed its open catalog over, and shows a closed one of its own. Off unless the
// catalog has a Vaultwerk PIN; while off nothing is ever kept.
class VaultSession final : public QObject
{
    Q_OBJECT

public:
    explicit VaultSession(QObject* parent = nullptr);
    ~VaultSession() override;

    // Off closes a kept catalog.
    void setEnabled(bool on);
    bool isEnabled() const;

    // The window opened `store` with the master password, which starts the time. The window keeps owning it.
    void windowUnlocked(CatalogStore* store);
    // The window no longer uses its catalog. Kept with its key sealed when enabled and within the time, else closed.
    // Null when the window closed it itself.
    void windowLocked(std::unique_ptr<CatalogStore> store);
    // Whether windowLocked() would keep the catalog now.
    bool keeps() const;
    // The kept catalog, so that the window can check a master password against it. Null when there is none.
    CatalogStore* held() const;
    // Gives the kept catalog back, with its key unsealed, for the window's next unlock.
    std::unique_ptr<CatalogStore> takeBack();
    // Holds a store that nothing uses any more until the session ends: every read of a vault runs a nested event loop,
    // so a call into the store can still be waiting to return.
    void retire(std::unique_ptr<CatalogStore> store);

    // The catalog the browser may use, open; null when it may not.
    CatalogStore* store() const;
    // The same, but also in an open window after the time is over: only to tell which browsers are paired.
    const CatalogStore* catalog() const;
    // Milliseconds left of the time while the browser may use the vault; 0 when it may not.
    qint64 remainingMs() const;
    // Whether the window is unlocked, which it can be after the time is over.
    bool windowOpen() const;
    // Changes whenever the catalog is handed over, closed or opened: a result read before that is not for use.
    quint64 epoch() const;
    // Also locks the window.
    void lockAll();
    // Ends the browser's use when the PC slept or the time is over. It runs every `tickMs`, and is for calling before a
    // decision too: after a sleep a request can come in before the timer does.
    void checkTime();
    // For an open window whose time is over: the right master password starts it again. Wipes `password`.
    bool renew(QString& password);

    // Tells that browser saves changed the catalog.
    void notifyRecordsChanged();
    // Tells that the PIN, the paired browsers or the excluded sites changed, on either side.
    void notifyAccessChanged();
    // Tells that other browsers are registered now.
    void notifyBrowsersChanged();

    // Whether the window shows a dialog or is in the middle of a change, so that nothing else may write.
    std::function<bool()> windowBusy;
    // Tests shorten these.
    int limitMs = 4 * 60 * 60 * 1000;
    int tickMs = 10 * 1000;
    // Longer without a tick than this means that the PC slept.
    int maxGapMs = 60 * 1000;
    // Milliseconds that go on while the PC sleeps, and that setting the clock does not change. Tests replace it.
    std::function<qint64()> clock;

signals:
    void enabledChanged(bool on);
    // Whether the browser may use the vault, so whether store() gives one.
    void stateChanged(bool unlocked);
    // The master password was given, which started the time.
    void unlocked();
    void epochChanged();
    void recordsChanged();
    void accessChanged();
    void browsersChanged();
    // The window locks itself and hands its catalog over at once.
    void lockRequested();

private:
    void startTime();
    void stopTime();
    // The time is over: closes a kept catalog, and leaves an open window alone.
    void endTime();
    // Whether the PC slept since the last tick.
    bool slept() const;
    void closeHeld();
    // Counts the epoch, and reports the state when it is another one.
    void changed();

    // Active while the time runs. It can stand still while the PC sleeps, so checkTime() looks at m_end as well.
    QTimer* m_limit;
    QTimer* m_tick;
    qint64 m_end = 0;
    qint64 m_lastTick = 0;
    CatalogStore* m_window = nullptr;
    std::unique_ptr<CatalogStore> m_held;
    std::vector<std::unique_ptr<CatalogStore>> m_retired;
    quint64 m_epoch = 0;
    bool m_enabled = false;
    bool m_locking = false;
    bool m_wasUnlocked = false;
};
} // namespace ProjectVault

#endif
