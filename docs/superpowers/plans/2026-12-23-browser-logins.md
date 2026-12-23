# Vaultwerk Browser Logins (1.3) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. In this project the implementer is `Desktop App Engineer`.

**Goal:** Fill and save website logins from Vaultwerk in Chrome, Edge and Brave, so nothing has to stay in the browser's password manager.

**Architecture:** An extension finds forms and talks over native messaging to `vaultwerk-bridge.exe`, which relays frames over a named pipe to a broker inside `vaultwerk.exe`. Only the broker touches the vault. When the main window locks, it hands its open `CatalogStore` to a `VaultSession`, so the window's existing "is the store open" checks keep meaning "locked".

**Tech Stack:** C++20, Qt 6.10 (Widgets, Network), Windows API, KDBX4; Manifest V3 extension in plain JavaScript modules with no build step; Playwright for extension tests only.

**Spec:** `docs/project-vault-browser-design.md` (release A). Cards are a later release with their own design.

## Global Constraints

- 1.2.0 ships first. Work on branch `feat/v1.3`, cut from `feat/v1.2`. Version `1.3.0`, catalog schema `5`; schemas 1 to 4 still open.
- The browser connection is off until it is turned on in Settings. With it off, closing, locking and quitting behave exactly as in 1.2.
- Browser access ends when Windows locks or sleeps, and 4 hours after the last master password unlock at the latest, time asleep included. A sleep that Windows does not announce (Modern Standby) ends it when the PC wakes.
- Each fill: Vaultwerk PIN, then Windows Hello. No Hello: master password instead of both. Three wrong PINs in a row lock everything.
- Vaultwerk PIN: at least 6 digits, stored only as a salted Argon2id hash inside the catalog.
- `https` only. A password never leaves the broker without an approval for that one record and that site.
- Passwords are never written to extension storage, logs, error texts, the command line or the registry.
- New C++ files go in `src/projectvault/`, namespace `ProjectVault`, SPDX `GPL-3.0-only`. Files under `src/browser`, `src/proxy` and `src/gui` stay unchanged.
- Every vault read and every prompt runs a nested event loop: after each one, check `VaultSession::epoch()` before using the result, and hold records by value.
- Builds and tests go through agentrun. Registry changes made by a program started from the assistant's shell are private to that app, so registering with a real browser is tested only from the owner's own terminal or Start menu.
- Downloads (Playwright and its Chromium) need the owner's yes first.

## Review Focus

1. **Vaultwerk is not running, or was updated while the browser stayed open:** the extension says so and offers to start it; it never hangs. Task 8.
2. **Two-step logins** (username on one page, password on the next): the username is remembered for the same tab and site and saved with the password. Task 10.
3. **Sites that redraw their forms** (React and similar): the filled value survives and the site sees it as typed. Task 9.
4. **A record is open for editing in the window while the browser saves:** the browser save is refused with a clear message; neither change is lost. Task 7.
5. **The PC locks between the PIN and the fill:** nothing is sent. Task 6.

## Files

| File | Responsibility |
|---|---|
| `BridgeProtocol.{h,cpp}` | Message framing, limits, pipe name; shared by app and helper |
| `bridge/main.cpp` (`vaultwerk-bridge`) | Relays frames, checks the server program, starts Vaultwerk on request |
| `BridgeServer.{h,cpp}` | Named-pipe server; checks the client program |
| `SiteMatch.{h,cpp}` | Which stored address matches which page |
| `BrowserAccess.{h,cpp}` | PIN hash, paired browsers, "never here" sites (data only) |
| `VaultSession.{h,cpp}` | Who holds the open catalog, the 4-hour limit, key sealing, `epoch()` |
| `BrowserBroker.{h,cpp}` | Requests, handles, approval order, limits, saving |
| `BrowserPrompt.{h,cpp}` | The approval window |
| `BrowserRegistration.{h,cpp}` | Host manifest and registry keys per browser |
| `PayloadStore`, `CatalogStore`, `ProjectVaultWidget`, `SettingsPage`, `InspectorPane` | Changed as listed in the tasks |
| `extension/` | `manifest.json`, `worker.js`, `transport.js`, `forms.js`, `content.js`, `list.html/js`, `popup.html/js` |
| `tests/projectvault/Test{Bridge,SiteMatch,VaultSession,BrowserBroker}.cpp`, `tests/extension/` | Tests |

## Messages

Frames are a 4-byte little-endian length and UTF-8 JSON, the same on stdio and the pipe; at most 65536 bytes. Request: `{"v":1,"id":<int>,"type":<string>,"token":<base64>, ...}`. Reply: `{"v":1,"id":<same>,"ok":true, ...}` or `{"v":1,"id":<same>,"ok":false,"error":<code>}`. Unasked events: `{"v":1,"event":"state","state":"locked"|"unlocked"}`.

| Type | Fields | Reply |
|---|---|---|
| `status` | none, no token needed | `state`, `paired` |
| `launch` | none, answered by the helper | `ok` |
| `pair` | `browser` | `token` |
| `unlock` | none | `ok` once the window is shown |
| `find` | `origin`, `tab` | `accounts: [{handle, name, username, host, sameHost, hasCode}]` |
| `fill` | `handle` | `username`, `password`, `codeHandle` if a seed is linked |
| `code` | `handle`, `origin`, `tab` | `code`, `validUntil` (seconds since 1970) |
| `check` | `origin`, `username`, `password` | `result`: `new`, `changed`, `same`, `never`, `choose` |
| `save` | `origin`, `username`, `password`, and at most one of `handle` and `asNew: true` | `result`: `saved`, `updated`, `choose` |
| `never` | `origin` | `ok` |
| `generate` | `maxLength` if the field has one: a whole number from 0 | `password`: 20 characters, or `maxLength` when that is less |

Error codes: `badRequest`, `notPaired`, `notRunning`, `locked`, `busy`, `expired`, `cancelled`, `limit`, `ownVault`, `tooShort`, `failed`. `tooShort`: `maxLength` is below 12, and Vaultwerk makes no password that short. `ownVault`: the login is meant to have its own password but has no value yet, so the browser can't save it. Show "Store this password in Vaultwerk itself."

**When the connection is off.** `paired` is missing from `status` only while nothing is known, before the vault is open. With an open vault that has no Vaultwerk PIN (turned off, or restored without one) `status` answers `state: "locked"`, `paired: false`, and everything else but `launch` answers `notPaired`, also `unlock` and `pair`: an unlock would change nothing, so don't offer one. Such an unlock sends the event `state: "locked"`, so that a waiting extension asks for the status again. Turning the connection off, and changing the browsers, closes every connection. A browser that is no longer registered then can't start the helper; the others connect again by themselves.

**Wrong PINs.** Nothing changes for the extension. The first PIN window after wrong tries says "2 wrong PINs were entered since the last right one.", whichever browser they came from.

**`check` and `save` with a known user name.** Logins count as known when their user name is the same (without case) and they are of this host, or, if there are none, of other hosts of the domain. With an empty or blank `username` all logins of exactly this host count, whatever their user name, and none of other hosts.

| Known logins | `check`, password differs | `save` without a choice |
|---|---|---|
| none | `new` | saves a new login, `saved` |
| one, of this host | `changed` | asks for the PIN, `updated` |
| several of this host | `choose`, `canAdd: false` | changes nothing, `choose` |
| any number, of other hosts of the domain | `choose`, `canAdd: true` | changes nothing, `choose` |
| empty `username`: one or more of this host | `choose`, `canAdd: true` | changes nothing, `choose` |

`check` answers `same` when any of these logins holds the password. A login with its own password can't be opened for that; it counts as `same` when the password is the one Vaultwerk last filled for it, until a lock, a change of the login, or the removal of the browser that filled it. A `choose` reply also has `accounts: [{handle, name, username, host, sameHost}]` and `canAdd`. The extension repeats `save` with what the user chose: `handle` updates that login (PIN, the old password is kept), and `asNew: true` saves a new login for this host (no PIN; only where `canAdd` is true, otherwise the answer is `choose` again). Such a handle works once, for 2 minutes, for the same browser, host and user name, and does not fill; a handle from `find` does not save. After `expired`, send `save` without a choice to get new handles.

**`code`** takes the `codeHandle` of a fill, or a handle from `find` whose account `hasCode`. Both work once, for 2 minutes, for the same browser, tab and site. Within 60 seconds of the fill a `codeHandle` needs no approval; after that, and for a handle from `find`, the user approves with PIN and Hello. A 2FA item with its own password always asks for that password too. A `codeHandle` does not fill the login again.

---

### Task 1: The connection, end to end

**Files:** Create `BridgeProtocol.*`, `BridgeServer.*`, `bridge/main.cpp`, `BrowserRegistration.*`, `extension/{manifest.json,worker.js,transport.js,popup.html,popup.js}`, `tests/projectvault/TestBridge.cpp`. Modify `src/projectvault/CMakeLists.txt`, `tests/CMakeLists.txt`.

**Interfaces, produces:**
```cpp
constexpr int BridgeVersion = 1;
constexpr quint32 MaxFrame = 65536;
QByteArray frame(const QJsonObject& message);               // empty when over MaxFrame
class FrameReader { public: void feed(const QByteArray&); std::optional<QJsonObject> next(); bool failed() const; };
QString bridgePipeName();                                    // "vaultwerk-bridge-" + the user's SID

class BridgeServer : public QObject {                        // signals: received(quint64 client, QJsonObject), left(quint64 client)
public: explicit BridgeServer(std::function<bool(quint32 pid)> trusted, QObject* parent = nullptr);
        bool listen(const QString& name); void close();
        void reply(quint64 client, const QJsonObject&); void broadcast(const QJsonObject&); };

enum class Browser { Chrome, Edge, Brave };
bool registerBrowser(Browser, const QString& bridgePath, QString& error);
void unregisterBrowser(Browser);
```

- [ ] **Step 1: Write failing tests** in `TestBridge.cpp`: a frame split into single bytes gives one message; two frames in one read give two; a length of 65537 sets `failed()`; invalid UTF-8, a JSON array and a truncated frame give no message; an untrusted pid is disconnected before any `received`; a reply goes only to its client.
- [ ] **Step 2: Run** `ctest -R testprojectvaultbridge`. Expected: does not build.
- [ ] **Step 3: Implement** the protocol and server. `QLocalServer::UserAccessOption`. In the app, `trusted` compares the client's full image path (`GetNamedPipeClientProcessId`, `QueryFullProcessImageName`) with `vaultwerk-bridge.exe` beside `vaultwerk.exe`.
- [ ] **Step 4: Implement the helper.** It links Qt Core and Network only. Before relaying, it checks that the pipe's server is `vaultwerk.exe` in its own folder. Without a server it answers every request with `notRunning`, except `launch`, which starts that `vaultwerk.exe`. It exits when stdin closes, and within 1 second of losing the pipe, so an update can replace it.
- [ ] **Step 5: Implement registration.** Host name `com.vaultwerk.bridge`; manifest file `%LOCALAPPDATA%\Vaultwerk\browser\com.vaultwerk.bridge.json`; keys under `HKCU\Software\{Google\Chrome, Microsoft\Edge, BraveSoftware\Brave-Browser}\NativeMessagingHosts`. `allowed_origins` holds the one ID that follows from the `key` in `extension/manifest.json`. Generate that key pair once and commit only the public key. The private half is not needed for unpacked use; delete it.
- [ ] **Step 6: Extension skeleton.** Permissions `nativeMessaging`, `storage`, `privacy`; `minimum_chrome_version` `127`. The popup shows the `status` answer.
- [ ] **Step 7: Run the tests.** Expected: PASS.
- [ ] **Step 8: Trial with the owner** in Chrome, Edge and Brave, extension loaded unpacked: the popup shows "locked"; `chrome.action.openPopup()` works from the worker after a page load; a Vaultwerk window opened by a request comes to the front. Write the results into the spec. If Brave does not read its own key, use Chrome's key for it. If `openPopup` fails in one browser, that browser gets a badge on the icon instead. **Stop and tell the owner if the connection itself fails in any browser.**
- [ ] **Step 9: Commit** "Connect a browser extension to Vaultwerk through a helper".

### Task 2: Site matching

**Files:** Create `SiteMatch.*`, `TestSiteMatch.cpp`.

**Interfaces, produces:**
```cpp
struct Site { QString host; int port = 443; QString domain; };       // domain is empty for an IP or a public suffix
std::optional<Site> parseSite(const QString& url);                    // https only
enum class SiteMatch { None, SameDomain, SameHost };
SiteMatch matchSite(const QString& stored, const QString& current);
```

- [ ] **Step 1: Write failing tests** for `matchSite(stored, current)`:

| Stored | Current | Result |
|---|---|---|
| `https://example.com/login` | `https://example.com` | SameHost |
| `https://example.com` | `https://www.example.com` | SameDomain |
| `https://a.example.co.uk` | `https://b.example.co.uk` | SameDomain |
| `https://a.co.uk` | `https://b.co.uk` | None |
| `https://alice.github.io` | `https://bob.github.io` | None |
| `https://example.com` | `https://example.com.evil.net` | None |
| `https://example.com` | `http://example.com` | None |
| `https://example.com` | `https://example.com:8443` | None |
| `https://10.0.0.1` | `https://10.0.0.2` | None |
| `https://EXAMPLE.com.` | `https://example.com` | SameHost |
| `https://xn--e1afmkfd.com` | `https://пример.com` | SameHost |

- [ ] **Step 2: Run.** Expected: does not build.
- [ ] **Step 3: Implement.** Compare ACE host names. Find the public suffix with the cookie-jar check used in `src/gui/UrlTools.cpp:79` (Qt's own suffix list).
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** "Match stored logins to websites".

### Task 3: Schema 5 and the PIN

**Files:** Create `BrowserAccess.*`. Modify `CatalogStore.*`, `ProjectVaultWidget.cpp`, `src/projectvault/CMakeLists.txt` (version). Test: `TestCatalogStore.cpp`, `TestCatalogWindow.cpp`.

**Interfaces, produces:**
```cpp
// CatalogStore
const QJsonObject& browserAccess() const;
bool saveBrowserAccess(const QJsonObject&, QString& error);
int loadedSchema() const;
// BrowserAccess.h: each "with" function returns a changed copy
QString pinProblem(const QString& pin);                               // empty when acceptable
QJsonObject withPin(QJsonObject, const QString& pin);
bool pinMatches(const QJsonObject&, const QString& pin);
QJsonObject withBrowser(QJsonObject, const QString& name, const QByteArray& token);  // keeps SHA-256 of the token
QJsonObject withoutBrowser(QJsonObject, const QUuid& id);
bool knowsToken(const QJsonObject&, const QByteArray& token);
QJsonObject withNever(QJsonObject, const QString& host, bool never);
bool isNever(const QJsonObject&, const QString& host);
```

- [ ] **Step 1: Write failing tests:** schemas 1 to 4 open and save as 5; browser data survives saving, re-keying, a password change and a backup restore; unknown keys in it are kept; `pinProblem` refuses `12345`, `111111`, `123456`, `654321`, `12a456` and accepts `402718`; the same PIN gives two different stored hashes; the saved catalog holds neither the PIN nor a token.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Argon2id through `Argon2Kdf`: 64 MiB, 3 rounds, 16-byte salt; compare in constant time.
- [ ] **Step 4: Backup offer.** After unlocking a catalog with `loadedSchema() < 5`, ask once per unlock, before anything can save: "Version 1.2 can't open this vault after your next change. Save a backup first?" with "Save backup" and "Not now". Test both answers.
- [ ] **Step 5: Run.** Expected: PASS. **Step 6: Commit** "Store the browser settings in the catalog (schema 5)".

### Task 4: Keep old passwords

**Files:** Modify `PayloadStore.*`, `ProjectVaultWidget.*`, `InspectorPane.*`. Test: `TestPayloadStore.cpp`, `TestCatalogWindow.cpp`.

**Interfaces, produces:**
```cpp
struct PreviousValue { QString value; QString until; };               // ISO date it was replaced
constexpr int MaxPrevious = 5;
// stageSharedPassword and writePayloadPassword get a last parameter `bool keepPrevious = false`
std::optional<QVector<PreviousValue>> readSharedPrevious(const QDir&, const SharedVaultReference&, const QUuid& entryId, const QSharedPointer<const CompositeKey>&);
std::optional<QVector<PreviousValue>> readPayloadPrevious(const QDir&, const PayloadReference&, const QSharedPointer<const CompositeKey>&, const QByteArray& expectedDigest);
```

- [ ] **Step 1: Write failing tests:** six replacements keep the last five, newest first; saving the same value adds nothing; changing another entry, importing, removing another entry and re-keying keep an entry's list; deleting the entry removes it; without `keepPrevious` a replacement keeps the existing list but adds nothing; an encrypted file holds no old value in plain text.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** as one protected attribute `Vaultwerk.Previous` (JSON) on the entry. `stageShared` builds every generation from scratch, so its copy step must carry the attribute.
- [ ] **Step 4: Window.** Values of account records are saved with `keepPrevious`. The login page gets "Previous passwords": after the Reveal approval, a dialog lists the dates with "Show" and "Restore". Restoring makes the current password the newest previous one. The dialog closes on lock and wipes its values. Test restore and lock while it is open.
- [ ] **Step 5: Run.** Expected: PASS. **Step 6: Commit** "Keep the last five passwords of a login".

### Task 5: Session, tray and longer unlock

**Files:** Create `VaultSession.*`, `TestVaultSession.cpp`. Modify `CatalogStore.*`, `ProjectVaultWidget.*`, `main.cpp`. Test also: `TestCatalogWindow.cpp`.

**Interfaces, produces:**
```cpp
class VaultSession : public QObject {                    // signals: stateChanged(bool unlocked), recordsChanged()
public:
    void setEnabled(bool on);                            // off closes a held store
    void windowUnlocked(CatalogStore* store);            // starts the 4 hours
    void windowLocked(std::unique_ptr<CatalogStore> store); // keeps it when enabled and within time, else closes it
    std::unique_ptr<CatalogStore> takeBack();            // for the window's next unlock
    CatalogStore* store() const;                         // null when the browser may not use the vault
    quint64 epoch() const;                               // changes whenever the store is handed over or closed
    void lockAll();                                      // also locks the window
    bool renew(QString& password);                       // window open but 4 hours over: a right master password restarts them
    std::function<bool()> windowBusy;                    // an open dialog or running save
    int limitMs = 4 * 60 * 60 * 1000;                    // tests shorten it
};
// CatalogStore: the key is kept under CryptProtectMemory while sealed
void sealKey(); 
class KeyAccess { public: explicit KeyAccess(CatalogStore&); QSharedPointer<const CompositeKey> key() const; };
```

- [ ] **Step 1: Write failing tests:** after `windowLocked` the window's own new store is closed while `store()` still reads records; after the limit `store()` is null even if the window is open, and the window stays usable; `lockAll` closes both; with the session off, locking closes the store as today; a sealed key opens the shared vault through `KeyAccess`, with and without the Hello secret; `epoch()` changes on each handover and lock.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement the session.** `ProjectVaultWidget::lock()` moves `m_store` into it and makes a fresh closed `CatalogStore` for the same path.
- [ ] **Step 4: Window unlock while a store is held.** Check the typed password with `usesKey(*keyFor(password))`, run the same Unlock factors as today (Hello too, when the vault is protected by it), then `takeBack()`. A wrong password leaves the held store in place. Test right, wrong and Hello cancelled.
- [ ] **Step 5: Tray.** Shown only while the browser connection is on: "Open Vaultwerk", "Lock now", "Quit". Closing the window locks it and hides it. The 2-minute lock affects the window only; screen lock, sleep and "Lock now" call `lockAll()`. Without a system tray, closing quits as today.
- [ ] **Step 6: Second start.** Starting Vaultwerk again brings the running window forward through a local server named after the data directory, instead of "The vault is already open". An update and "Quit" really exit.
- [ ] **Step 7: Run all window tests.** Expected: PASS, with the existing ones unchanged. **Step 8: Commit** "Keep the vault available to the browser while the window is locked".

### Task 6: Pairing, finding and filling in the app

**Files:** Create `BrowserBroker.*`, `BrowserPrompt.*`, `TestBrowserBroker.cpp`. Modify `ProjectVaultWidget.*`, `main.cpp`.

**Interfaces, consumes:** Tasks 1 to 5. **Produces:**
```cpp
struct ApprovalRequest { QString site; QString storedSite; QString name; QString account; bool needsOwnPassword; bool update; bool replaces; };
class BrowserPrompt { public: virtual ~BrowserPrompt() = default;          // the real one is a window, tests use a fake
    virtual std::optional<QString> pin(const ApprovalRequest&, const QString& problem) = 0;
    virtual std::optional<QString> masterPassword(const QString& reason, const QString& problem) = 0;
    virtual std::optional<QString> ownPassword(const ApprovalRequest&, const QString& problem) = 0;
    virtual void dismiss() = 0; };
class BrowserBroker : public QObject { public:
    BrowserBroker(VaultSession&, HelloProvider&, BrowserPrompt&);
    void handle(quint64 client, const QJsonObject& request, std::function<void(QJsonObject)> reply); };
```

- [ ] **Step 1: Write failing tests**, with `FakeHello` and a fake prompt:
  - without a valid token everything but `status`, `launch` and `pair` answers `notPaired`; a missing field, wrong type or other version answers `badRequest`; `pair` needs the master password;
  - `find` returns no password or seed, lists same-host accounts first, and gives an empty list for an unknown site;
  - `fill` asks for PIN, then Hello, then returns one login; the order is checked;
  - a handle works once, only for the client that got it, and for 2 minutes; otherwise `expired`;
  - three wrong PINs lock the window and the session; two wrong and one right resets the count;
  - Hello cancelled gives `cancelled`; Hello unavailable asks for the master password instead of the PIN; a missing Hello key is made after the PIN; any other Hello failure asks for the master password and says why;
  - an item with its own password also asks for that password;
  - locking during the PIN, during Hello and during the read each gives `locked` and no password;
  - `unlock` shows the window's unlock page; when the window is open but the 4 hours are over, it asks for the master password and calls `renew`;
  - a second request during an approval gives `busy`; a client that leaves dismisses its prompt.
- [ ] **Step 2: Run.** Expected: does not build.
- [ ] **Step 3: Implement.** Match again in the broker with `matchSite`. When the connection is turned on, make the Hello key with `sign(challenge, true, error)`, because a vault without Hello protection has none yet. Creating it never replaces an existing key, which can protect the vault itself (`FailIfExists`, and only after `NotFound`). After a reply is written, wipe what can be reached: the value read, the password and token in the request and the reply, and the message bytes. Not reachable are the buffers of the pipe, the JSON reader and writer, Qt's input field and the browser.
- [ ] **Step 4: Approval window.** Title "Fill a login"; site, the login's name, account, and for `SameDomain` the line "Saved for %1, this page is %2." It stays on top. Escape cancels.
- [ ] **Step 5: Run.** Expected: PASS. **Step 6: Commit** "Approve and send one login to a paired browser".

### Task 7: Checking and saving in the app

**Files:** Modify `BrowserBroker.*`, `ProjectVaultWidget.*`. Test: `TestBrowserBroker.cpp`, `TestCatalogWindow.cpp`.

- [ ] **Step 1: Write failing tests:**
  - `check` answers `new`, `changed`, `same` and `never`; user names compare without case; the sixth differing password for one login within an hour gives `limit` until the next unlock;
  - `check` for an item with its own password answers `changed` without opening it;
  - `save` of a new login asks nothing and creates an account named after the host, in the Standard tier, with the page's origin as its address;
  - `save` of a known login asks for the PIN, keeps the old password and sets the updated date;
  - several logins with one user name, and logins of another host of the domain, give `choose` (see "Messages"); `save` without a choice then changes nothing, `handle` updates that one, `asNew` adds one; a check of several logins counts as one guess for each;
  - an item marked "Independent vault" without a value gives `ownVault`;
  - the window replacing the same item during the save keeps its file, and the browser gets `busy`;
  - an empty password, one over 4096 characters, or `http` gives `badRequest`;
  - while `windowBusy()` is true `save` gives `busy` and changes nothing;
  - a new login appears in an open window without unlocking again;
  - a failed write gives `failed` and leaves the old password readable.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Value and record are published in one commit with `stageSharedPassword` and `addRecords` or `saveRecord`. Emit `recordsChanged()`.
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** "Save website logins from a paired browser".

### Task 8: Extension connection and popup

**Files:** Modify `extension/{worker,transport,popup}.js`. Create `tests/extension/{package.json,helpers.js,connection.spec.js}`.

**Produces:** `transport.js`: `request(type, fields) -> Promise<reply>`, `onState(callback)`. Tests copy the extension to a temporary folder and replace only `transport.js` with a fake.

- [ ] **Step 1: Ask the owner** before downloading Playwright and its Chromium into `tests/extension`.
- [ ] **Step 2: Write failing tests:** the popup shows "Vaultwerk is not running" with "Start Vaultwerk", "Connect this browser", "Unlock Vaultwerk", or "Connected"; a reply that does not come within 5 seconds (2 minutes for `pair`, `fill`, `code` and `save`) shows an error; after the helper leaves, the next attempt is at the user's next action or after 30 seconds; after the worker restarts the browser is still paired; a `choose` reply reaches the caller of `request` as a normal reply with its accounts, and `ownVault` as an error.
- [ ] **Step 3: Implement.** Only the pairing token goes into `chrome.storage.local`, never a handle. Task 10 shows its save prompt in this popup, so keep the connection view and the prompt apart.
- [ ] **Step 4: Run** `npx playwright test connection.spec.js` in `tests/extension`. Expected: PASS. **Step 5: Commit** "Show the connection in the extension".

### Task 9: Finding forms and filling

**Files:** Create `extension/{forms.js,content.js,list.html,list.js}`, `tests/extension/{pages/,fill.spec.js}`.

**Produces:** `forms.js`: `findForms(root) -> [{kind: "login"|"username"|"signup"|"change", username, password, newPassword, codes}]`, `fillField(input, value)`.

- [ ] **Step 1: Write failing tests** on local pages (login; username only; sign-up with confirmation; change password with three fields; password shown as text; form added after loading; form in an open shadow root; form in a frame from another site; hidden decoy password field):
  - the mark appears on login and username fields only, never in the other site's frame or on the decoy;
  - nothing is requested until the mark is clicked;
  - the list shows account names and the full host for another host of the same domain (Task 10 uses the same rows for its choice, but the handles are not interchangeable);
  - choosing one fills user name and password, and does not submit;
  - a page that redraws its inputs from its own state keeps the filled value;
  - the tab going to another site before the reply arrives discards it;
  - page script cannot read the list or the password before it is filled.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** The worker takes the origin from `sender.origin` and `sender.frameId`, never from the page's message, and compares it again before filling. The list is an extension page in a frame (`use_dynamic_url`). Set values with the native `value` setter, then send `input` and `change`. If KeePassXC-Browser code is reused, check its licence and keep its notices.
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** "Fill logins from the extension".

### Task 10: Noticing and offering to save

**Files:** Modify `extension/{worker,content,popup}.js`. Create `tests/extension/save.spec.js`.

- [ ] **Step 1: Write failing tests:**
  - sign-up, login and change password offer "Save this password to Vaultwerk?" or "Update password for %1?" after a page load and after a form that disappears without one;
  - `choose` with `canAdd` shows both buttons, "Save as a new login" and "Update the saved one", with the name and full host of the saved login; the first sends `asNew: true`, the second the login's `handle`; with several saved logins the user picks one before "Update the saved one" works;
  - `choose` without `canAdd` shows the logins by name and only "Update the saved one";
  - closing the prompt without a choice sends no `save`; when `save` itself answers `choose`, the choice is shown and the password is kept; `expired` gets new handles with a `save` without a choice and shows the choice again;
  - `ownVault` shows "Store this password in Vaultwerk itself." and drops the password;
  - a login form that still shows its password field, also a locked one, is watched for up to 60 seconds and not offered if it stays; a login form that goes away within a second of the user closing it is not offered either; a sign-up or change that ends on a login page is offered, and one whose form is still there or comes again waits on the badge with "Save it only if the website accepted it.";
  - a second password replaces a waiting one only for the same or an empty user name; a generated password waits from the moment it is filled; any offer without an answer ends with "The password for %1 was not saved.";
  - with only logins of another host of the domain, the badge appears and the popup does not open by itself;
  - a user name entered on the previous step is offered with the password, for the same tab and site, for 5 minutes;
  - `same` and `never` show nothing; "Never here" sends `never`; "Not now" drops the password;
  - locked: "Unlock and save" sends `unlock`, waits for the `unlocked` event and saves; after 5 minutes it shows "The password for %1 was not saved.";
  - `busy` shows "Close the open dialog in Vaultwerk and try again." and keeps the password;
  - neither `chrome.storage` area ever holds a password.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** The prompt is the extension's own popup, opened with `chrome.action.openPopup()`, or a badge on the icon where that fails, so a website cannot cover or click it. The waiting password is a variable in the worker; the open native port keeps the worker alive. If the worker is stopped anyway, the password is lost and nothing is saved.
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** "Offer to save new and changed passwords".

### Task 11: 2FA codes and strong passwords

**Files:** Modify `BrowserBroker.*`, `extension/{content,forms,worker}.js`. Test: `TestBrowserBroker.cpp`, `tests/extension/code.spec.js`.

- [ ] **Step 1: Write failing tests:** `code` works without a new approval within 60 seconds of the fill, for the same client, tab and site; after that it asks for PIN and Hello; `find` marks accounts with a linked seed; the seed is never sent; `generate` gives 20 characters from the app's generator; the suggestion fills both sign-up fields and is then offered for saving; one-time code fields are recognised by `autocomplete="one-time-code"` and by a single 6-digit input.
- [ ] **Step 2: Run.** Expected: FAIL. **Step 3: Implement** with `Authenticator::websiteCodes`.
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** "Fill 2FA codes and suggest passwords".

### Task 12: Settings and leaving Google

**Files:** Modify `SettingsPage.*`, `ProjectVaultWidget.*`, `extension/popup.*`. Test: `TestCatalogWindow.cpp`, `tests/extension/connection.spec.js`.

- [ ] **Step 1: Write failing tests:** turning the connection on asks for the master password and a new PIN typed twice, and registers the chosen browsers; turning it off unregisters, forgets paired browsers and ends the session; changing the PIN needs the master password; a browser and a "never here" site can be removed; the popup switch turns off `passwordSavingEnabled` only when the browser says the extension may control it.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** a "Browser" card with this text: "While Vaultwerk is unlocked for the browser, its key stays in memory for up to 4 hours. Filling a password asks for the Vaultwerk PIN and Windows Hello, not for the Authenticator code. Filling only a user name, or a 2FA code within 60 seconds after its password, does not ask." Below it, and in the guide before the last step, the warning about a shared Windows account from the design.
- [ ] **Step 4: The guide.** The four steps from the spec, a list of logins without a usable address (accounts with an empty `consoleUrl`), and the warning: "Cards are not moved. Keep them in the browser, or add them to Vaultwerk by hand first."
- [ ] **Step 5: Run.** Expected: PASS. **Step 6: Commit** "Add the Browser settings and the guide for leaving Google".

### Task 13: Security review and release

**Files:** Modify `Package-Vaultwerk.ps1`, `Vaultwerk.iss`, `docs/project-vault-release.md`, `docs/project-vault-browser-design.md`. Create `docs/releases/vaultwerk-v1.3.0.md`.

- [ ] **Step 1: Package** `vaultwerk-bridge.exe` in `app` and the extension folder in the release; build and check both. The setup must be able to replace a running helper. Uninstalling removes the three registry keys and the host manifest, and never the vault.
- [ ] **Step 2: Review** by `Senior SecOps Engineer`: message handling, pairing, handles, program checks, lock races, extension permissions and storage. Fix what is confirmed, tests first.
- [ ] **Step 3: Run everything** on the committed code: the full C++ suite and all of `tests/extension`. Expected: exit 0, clipboard test skipped.
- [ ] **Step 4: Release notes,** including schema 5, the longer unlock and its limits.
- [ ] **Step 5: Check by hand with the owner:** Windows Hello; Windows lock and sleep; the 4-hour limit; an update with the browser open; Google's prompts staying off; about 15 real sites. Google's saved passwords are deleted only after this passes.
- [ ] **Step 6: Commit** "Prepare 1.3.0". Signing, pushing and publishing wait for the owner.

## Differences from the design

- The app registers the browsers when the connection is turned on, not the setup, because it is off by default. Uninstalling removes them.
- The save prompt is the extension's toolbar popup, not a box in the page, which a website could cover. It needs Chrome 127 or newer.
- A fill does not ask for the Authenticator code, even where Reveal does, because the design asks for PIN and Hello.
- The browsers' entries are put right at an unlock, not at the start: whether the connection is on is in the locked vault. Only a Vaultwerk started without `--data-directory` does it, and only for browsers that are registered already.
