# Vaultwerk Stitch Three-Pane Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rebuild the Vaultwerk UI to the owner's Stitch design: category sidebar, item list, inspector, plus Overview, Security audit, Key generator and Unlock pages.

**Architecture:** Extend the one encrypted catalog (schema 2). Put selection, counting and audit rules in pure, tested functions. Split the 2900-line widget into dumb view classes that emit signals; `ProjectVaultWidget` stays the only code that touches secrets.

**Tech Stack:** C++20, Qt 6 Widgets, QSS, KeePassXC KDBX, Qt Test.

**Spec:** `docs/superpowers/specs/2026-12-16-vaultwerk-three-tabs-design.md`. Screen layout reference: Stitch project `14245570234390017393` (download each screen's HTML before building that page).

## Global Constraints

- Panes: sidebar 240px (68px collapsed), list 360px, inspector fluid; window minimum 980x640.
- Radii: cards 8px, buttons/inputs/rows 6px, unlock card and dialogs 12px, badges full. List rows 44px minimum. Spacing on a 4px base.
- Colors come from the design system in `vaultwerk-light.qss` / `vaultwerk-dark.qss`; no hex literals in `.cpp` outside `VaultIcons.cpp`.
- Sentence case. Terms: Vault, Secret, Master key, Rotate.
- Rotation is a number of days. No date pickers anywhere.
- No control, badge or number for Windows Hello, security keys, passkeys or leak scanning.
- Secrets never enter view classes except the one revealed value, which is cleared by `maskSecret()`. 15s reveal, 20s clipboard, 2 min idle lock unchanged.
- Copy only through `ProtectedClipboard`.
- New files carry `SPDX-License-Identifier: GPL-3.0-only`.
- Build: from a vcvars64 shell, `C:/Users/user/.agentrun/agentrun run -- cmake --build build-vaultwerk-integration`. Test: same wrapper with `ctest --test-dir build-vaultwerk-integration -R projectvault --output-on-failure`; Qt and vcpkg `bin` folders on PATH. Expected: all pass, `testprojectvaultclipboard` skipped.

## Review Focus

- An existing schema 1 vault with real records: every record still listed and openable after upgrade, including imported files.
- A project and an app with the same name ("Vaultwerk"): they stay two separate sidebar entries with separate counts.
- Editing the last tag off a developer secret: save is refused; the record never disappears from every list.
- Selection changes while a secret is revealed (sidebar, list, page, search, theme): value masked and clipboard revoked.
- Large pasted JSON (16 MiB) and very long names: no crash; UI elides or scrolls.

## File structure

| File (`src/projectvault/`) | Responsibility |
|---|---|
| `CatalogStore.{h,cpp}` (modify) | schema 2 fields, validation, migration |
| `Navigation.{h,cpp}` (new) | categories, selection, filtering, counts |
| `AuditEngine.{h,cpp}` (new) | findings, health score, due dates |
| `Sidebar`, `ItemListPane`, `InspectorPane`, `OverviewPage`, `AuditPage`, `GeneratorPage`, `RecordDialog` (`.h/.cpp`, new) | views |
| `ProjectVaultWidget.{h,cpp}` (modify) | wiring, approvals, payloads |
| `CMakeLists.txt`, `tests/CMakeLists.txt`, the two `.qss` | registration, styling |

---

### Task 1: Catalog schema 2

**Files:** Modify `CatalogStore.{h,cpp}`; test `tests/projectvault/TestCatalogStore.cpp`.

**Interfaces:**
- Produces on `CatalogRecord`: `bool isAccount`, `QStringList projects`, `QStringList apps`, `int rotationDays` (0 = none, max 3650), `QDate`-as-ISO `QString updated`, `QStringList history` (ISO dates of value saves, newest first, max 20), `QUuid linkedId` (OTP seed → account).
- `QString CatalogRecord::project` is removed; `due` stays for legacy display only; `CatalogFilters::project` is removed (Task 2 handles selection).

- [ ] Tests: `schema1CatalogMigrates` (project "Website" → `projects == {"Website"}`; type Password + username + empty variable → `isAccount`; rotated `2026-11-01` + due `2027-01-30` → `rotationDays == 90`, `due` empty); `dueWithoutRotatedIsKept`; `developerSecretNeedsATag` (save fails with no tags); `accountNeedsNoProjectServiceEnvironment`; `tagsAndHistoryRoundTrip`; `schema2IsWritten`.
- [ ] Run tests; expect the new ones to fail to compile or fail.
- [ ] Implement. Accept schema "1" and "2", write "2". Store lists as JSON arrays in entry custom attributes `ProjectTags`, `AppTags`, `History`. `validRecord`: name and type required; developer secret also needs one tag; drop the service/environment requirement. Trim tags, drop empties, de-duplicate case-insensitively. Migration happens on load, persisted on next save.
- [ ] Fix the compile fallout in `ProjectVaultWidget.cpp` with minimal edits (show `projects.join(", ")`), run all tests, commit.

### Task 2: Navigation model

**Files:** Create `Navigation.{h,cpp}`; test `tests/projectvault/TestNavigation.cpp`.

**Interfaces:**
```cpp
enum class Page { Overview, List, Audit, Generator };
enum class Category { All, Logins, ApiKeys, SshCerts, EnvBundles, RecoveryCodes, Notes, Project, App };
struct NavSelection { Page page; Category category; QString tag; };
bool inSelection(const CatalogRecord&, const NavSelection&);
QVector<int> itemsFor(const QVector<CatalogRecord>&, const NavSelection&, const QString& query);
struct NavCounts { QMap<Category,int> categories; QMap<QString,int> projects, apps; };
NavCounts countRecords(const QVector<CatalogRecord>&);
```

- [ ] Tests: the spec's category table, one record per type; accounts count only under All and Logins; a record with two project tags counts once in All and once under each tag; same name as project and app stays separate; query matches name, username, service, variable and tags, case-insensitive, never notes.
- [ ] Implement (replaces `searchCatalog`; move its tests), add type names "Certificate", "Config (JSON)", "Env file". Run, commit.

### Task 3: Audit engine

**Files:** Create `AuditEngine.{h,cpp}`; test `tests/projectvault/TestAuditEngine.cpp`.

**Interfaces:**
```cpp
enum class FindingKind { RotationOverdue, RotationSoon, Reused, NoTwoFactor };
struct Finding { QUuid record; FindingKind kind; int days; };
QDate nextDue(const CatalogRecord&);  // rotated + rotationDays; legacy due; else invalid
QVector<Finding> auditRecords(const QVector<CatalogRecord>&, const QDate& today,
                              const QVector<QVector<QUuid>>& reusedGroups = {});
int healthScore(const QVector<CatalogRecord>&, const QVector<Finding>&); // % of records without a finding; 100 if empty
```

- [ ] Tests: due today = overdue; 14 days ahead = soon; 15 = none; `rotationDays == 0` = none; account without a linked OTP seed = NoTwoFactor; reused group of 2 yields 2 findings; score 3 of 4 clean = 75.
- [ ] Implement, run, commit.

### Task 4: Three-pane shell

**Files:** Create `Sidebar.{h,cpp}`, `ItemListPane.{h,cpp}`, `InspectorPane.{h,cpp}`; modify `ProjectVaultWidget.{h,cpp}`, `VaultIcons.{h,cpp}`, both `.qss`, `CMakeLists.txt`; test `TestCatalogWindow.cpp`.

**Interfaces:**
- `Sidebar`: `setCounts(const NavCounts&, int findingCount)`, `setSelection(const NavSelection&)`, signal `selected(NavSelection)`, `lockRequested`, `settingsRequested`.
- `ItemListPane`: `setItems(const QString& title, const QVector<CatalogRecord>&, const QVector<int>&)`, signals `recordSelected(QUuid)`, `queryChanged(QString)`, `newSecretRequested`.
- `InspectorPane`: `showRecord(const CatalogRecord&, const QVector<Finding>&)`, `showEmpty()`, `setRevealed(const QString&)`, `mask()`; signals `reveal/copy/copyEnv/edit/remove/exportFile/openConsole Requested`.

- [ ] Tests (offscreen): sidebar click on "API keys" lists only API keys and OAuth tokens; clicking a project lists its records; switching selection while revealed masks; sidebar is 240px and list 360px wide.
- [ ] Implement per "Main Vault & Secrets": sidebar sections; list header (title, "New secret", search with Ctrl+K, two-line rows with type icon, name, mono subtitle of username/variable and environment). Remove the table, Services view, wide-catalog toggle and filter combos. Projects and Apps sections collapse; sidebar scrolls. Filter pills (All, API keys, Logins, SSH) show only on "All items".
- [ ] Run, launch the app with sample data, compare light and dark against the screens, commit.

### Task 5: Inspector layouts

**Files:** Modify `InspectorPane.{h,cpp}`, `.qss`; test `TestCatalogWindow.cpp`.

- [ ] Tests: header shows environment pill and "Rotated N days ago"; policy card reads "Every 90 days · Next due <date>" or "No rotation"; Rotation history tab lists `history`; SSH record shows Algorithm and file name cards; Copy as .env hidden without a variable name.
- [ ] Implement per "Main Vault" and "Key & Credential Inspector": 48px icon header with Edit and primary Copy; tabs Credentials / Rotation history / Notes; fields card (value masked with eye and copy, username, variable, website, live 2FA code); metadata cards (tags, rotation policy); multi-line monospace block for Config, Env, SSH and certificate values.
- [ ] "Copy as .env" puts `VARIABLE=value` through the same approval and clipboard path as Copy. Run, commit.

### Task 6: Add and edit dialogs

**Files:** Create `RecordDialog.{h,cpp}`; modify `ProjectVaultWidget.cpp` (`editMetadata`, `storePayload`, `storeSharedPayload`); test `TestCatalogWindow.cpp`.

**Interfaces:**
- `struct RecordDraft { CatalogRecord record; QString value; QString otpSeed; QString filePath; };`
- `std::optional<RecordDraft> editRecord(QWidget*, const CatalogRecord* existing, const NavSelection& context, const QStringList& knownProjects, const QStringList& knownApps);`
- `bool validateJson(const QString&, int& line);`

- [ ] Tests: `validateJson("{\n\"a\":,\n}", line)` is false with `line == 2`; new from Logins opens the account form; new from a project preselects its tag; saving a value sets `rotated` to today and prepends `history`; rotation field is a `QSpinBox` (0–3650, suffix " days", 0 shown as "No rotation"); no `QDateEdit` exists.
- [ ] Implement: first choice Account or Developer secret; value saved in the same dialog (Standard tier by default, Independent still selectable); paste or import `.json`/`.env` up to 16 MiB stored as one value; other files import as before; account 2FA seed saved as a linked OTP seed record. Delete the old separate "Store value"/"Import file" buttons once the dialog covers them.
- [ ] Run, commit.

### Task 7: Overview page

**Files:** Create `OverviewPage.{h,cpp}`; modify widget, `.qss`; test `TestCatalogWindow.cpp`.

**Interfaces:** `OverviewPage::refresh(const QVector<CatalogRecord>&, const NavCounts&, const QVector<Finding>&)`; signals `navigate(NavSelection)`, `openRecord(QUuid)`.

- [ ] Tests: opens after unlock; cards show score, attention count, "x / y accounts with 2FA"; clicking a category tile selects that category; empty vault shows one "New secret" prompt.
- [ ] Implement: three metric cards in the audit screen's style, category tiles, "Due for rotation" (next 5), "Recently changed" (last 5 by `updated`). Run, commit.

### Task 8: Security audit page

**Files:** Create `AuditPage.{h,cpp}`; modify widget (replaces `createAudit`, `refreshAudit`, `openAuditRecord`); test `TestCatalogWindow.cpp`.

**Interfaces:** `AuditPage::refresh(records, findings, bool passwordsChecked)`; signals `runRequested`, `openRecord(QUuid)`, `rotate(QUuid)`.

- [ ] Tests: tabs filter findings; counts match the engine; "Reused passwords" says "Run audit to check" before a run; wrong catalog password leaves it unchecked.
- [ ] Implement per "Security Health & Audit" (header, Run audit, three cards, tabs, finding rows with one button: Rotate key, Generate unique, Add 2FA).
- [ ] "Run audit": catalog password and Authenticator gate once, open the shared vault, hash each Standard account/password value with a random per-run salt, group, wipe buffers, keep only record ids. Lock clears results. Independent-tier records are not opened. Run, commit.

### Task 9: Key generator page

**Files:** Create `GeneratorPage.{h,cpp}`; modify widget; test `TestCatalogWindow.cpp`.

- [ ] Tests: default 32 characters; length spinner changes output; passphrase mode yields the chosen word count; leaving the page clears the value.
- [ ] Implement with `core/PasswordGenerator` and `core/PassphraseGenerator`; Copy via `ProtectedClipboard`. Run, commit.

### Task 10: Unlock page, fonts, parity pass

**Files:** Modify `ProjectVaultWidget.cpp` (`createUnlockPage`), `.qss`, `CMakeLists.txt`; create `src/projectvault/fonts/`; modify `docs/project-vault-release.md`.

- [ ] Ask the owner before downloading Space Grotesk, Geist and Geist Mono (SIL OFL 1.1, from their official GitHub releases; state file names and sizes). Bundle with their licence files, load with `QFontDatabase`, fall back to Segoe UI / Cascadia Mono.
- [ ] Restyle Unlock per the screen: top bar, centered 448px card, show-key toggle, "Unlock vault", restore link, footer. Keep the create-vault and restore flows.
- [ ] Compare all pages light and dark against Stitch; check keyboard order, Ctrl+K, Ctrl+L, 980x640. Update the release notes (schema 2, pages).
- [ ] Full build and tests, commit.

## Later: v2.0.0 (not in this plan)
Windows Hello and security key unlock, passkeys, online leak checks. Each needs its own design; leak checks send data off the PC.
