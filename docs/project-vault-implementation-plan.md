# Project Secrets Vault Implementation Plan

> Execute tasks in order with the executing-plans workflow. Each task ends with a testable result.

**Goal**

Build a Windows desktop vault that makes credentials searchable by project, service, environment, and variable name, with fresh approval per reveal or copy.

**Architecture**

Start from a pinned stable KeePassXC release and reuse its KDBX storage, unlock, and password-generation code. Add an encrypted catalog that contains searchable metadata and opaque record references. Read the referenced credential only after fresh authentication for that action. High-impact credentials have independent KDBX files with independently generated unlock secrets.

**Tech stack**

Windows desktop, KeePassXC's existing C++/Qt toolchain, KDBX, and the upstream test harness. Confirm the Windows build and its exact toolchain in Task 1.

**Spec**

The scope and acceptance criteria below capture the requested project dashboard, typed records, per-secret approval, optional Google Authenticator integration, and recovery workflow.

## Scope and build assumptions

- Personal, local-first Windows app. The catalog is manually maintained and works offline. Opening a provider's console uses its saved management URL.
- Templates cover username/password (including VPS and sudo), API key, OAuth access or refresh token, SSH private key, encryption key, OTP seed, recovery codes, and secure note. Store rotations, expiry, or account scope as optional metadata. Keep multiline values and binary attachments intact.
- Projects and service providers are independent filters. An OpenAI credential can belong to one project while other OpenAI credentials belong to other projects. Production and development entries are separate. The environment-variable name is editable metadata, such as `OPENAI_API_KEY`.
- For V1, adding an entry is manual or imports one file that the user explicitly selects. Leave browser autofill, cloud sync, provider account discovery, bulk secret import, and credential delivery to agents or CI for subsequent plans. For eventual automation, scope each runtime identity to the particular secrets it needs. Keep production secret values out of source control, installers, and client bundles. [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- Use a distinct app name and retain the upstream licensing and notices. Record the exact upstream commit. If the fork is distributed, verify the applicable source and notice obligations before release. [KeePassXC license and notices](https://keepassxc.org/docs/KeePassXC_UserGuide#_license_and_disclaimers)

## Security and data model

| Data | Storage and access |
|---|---|
| Catalog | Encrypted KDBX with its own unlock credential. Contains an opaque record ID, project, service, label, type, environment, optional variable name, optional account label, HTTPS console URL, dates, and the reference to the payload. Titles and URLs must contain metadata only. |
| Daily credentials | Separate encrypted KDBX. Fresh vault authentication per reveal or copy. Shared-file unlock decrypts this database internally, so these records share an encryption boundary. |
| High-impact credentials | One independent KDBX per protected record, with a distinct unlock secret. Default this tier for production SSH/signing/encryption keys, VPS administrator recovery, and recovery credentials. The catalog stores neither the unlock material nor the decrypted value. |

A single approval covers one record and one action. Approval belongs to the active request and expires on selection change, cancellation, minimization, session lock, or app exit. A reveal starts with a proposed **15-second** display window. A copy starts with a proposed **20-second** clipboard expiry. Mask and revoke immediately on record change or lock. Auto-lock the catalog and all payload access after **2 minutes** idle by default. These timings are proposed defaults for the first usability test.

The app's vault approval factor and a stored website's OTP seed serve different purposes. Keep the app's own vault recovery information outside the vault it unlocks. TOTP approval adds an access check. Decryption still depends on the relevant KDBX unlock material. Local credential theft from a compromised operating system and disclosure after intentional copy are residual risks.

## Review focus

- Switching records while approval is pending discards the old request and its result. Task 3 tests the late callback.
- Interrupted saves preserve the prior record and allow recovery without revealing values. Task 2 tests the interruption.
- Missing, moved, or substituted payloads fail with a clear recovery path. Task 2 tests incorrect file identity.
- Clipboard expiry leaves a later copy from another application intact. Task 3 tests clipboard replacement.
- Losing a factor or restoring a snapshot preserves a documented recovery path and does not permit code reuse. Tasks 4 and 5 test restore and restart.

## Proposed code ownership

Paths are relative to the upstream checkout. Task 1 verifies integration points before any production edit.

| Area | Responsibility |
|---|---|
| `src/projectvault/CatalogStore.{h,cpp}` | Versioned, encrypted metadata catalog, record references, queries, and consistency checks. |
| `src/projectvault/PayloadStore.{h,cpp}` | Reuse upstream KDBX I/O for separately locked payloads. Match expected file and entry identity before use. |
| `src/projectvault/AccessController.{h,cpp}` | Scope each request to a record and action, handle cancellation and expiry, dispose of short-lived payload access. |
| `src/projectvault/ProjectVaultWidget.{h,cpp}` | Search, forms, masked detail pane, and action prompts. |
| `src/projectvault/BackupService.{h,cpp}` | Coordinated encrypted snapshots, backup verification, and staged restore. |
| `tests/projectvault/` | Dummy fixtures, lifecycle and failure tests, and a Windows desktop scenario. |

## Task 1 — Build upstream and prove the vault boundary

- [ ] Create a dedicated checkout from a stable KeePassXC release and record the exact commit, upstream security-update procedure, build commands, and license obligations. Follow the upstream Windows build guide. Wrap build and test commands with `agentrun`; for exit 75, collect the run with `agentrun wait <ID>` until it exits.
- [ ] Build unmodified upstream. Run its applicable tests and record results and skipped cases. Identify the normal desktop entry points for copy, reveal, edit, export, unlock, and file attachments.
- [ ] Use dummy fixtures to show that a transient unlock can read a target protected payload, return only the selected field to the action, and release the transient database state. Keep another protected record encrypted with independent unlock material. Round-trip both vaults with stock KeePassXC.
- [ ] Verify that managed payloads can be excluded from inherited browser integration, auto-type, agent integration, unlocked tabs, quick unlock, and bulk export in the custom UI. Test alternate access paths before accepting the design. Keep the prototype on dummy data if its workflow cannot enforce these controls.
- [ ] Record the result in the checkout and commit. **Exit:** clean upstream baseline and a reproducible two-record isolation demonstration.

[Upstream source](https://github.com/keepassxreboot/keepassxc) · [Official build guide](https://github.com/keepassxreboot/keepassxc/wiki/Building-KeePassXC)

## Task 2 — Build the searchable catalog and typed records

- [ ] Implement `CatalogStore::search(query, filters)` to return metadata-only rows. Match case-insensitively across label, project, provider, environment, account label, and variable name. Include project, provider, environment, and type filters.
- [ ] Implement the connected services view as a grouping of catalog records. Show project and environment alongside each match. Open only explicit HTTPS management URLs. Reject credential-bearing URL components and query strings in V1.
- [ ] Add typed create/edit forms and connect the guarded open/edit path to `PayloadStore`. Use generated IDs, preserve binary key files, and use the upstream password generator where requested. Require fresh authentication to change, export, or delete a payload.
- [ ] Save a new payload durably before publishing its catalog reference. Make interrupted operations recoverable. Preserve the prior record on failed edits. Detect missing or mismatched payloads and surface recovery information without attempting another record.
- [ ] Test with Claude and ElevenLabs entries in different projects, duplicate provider names across dev and prod, a sudo login, an OAuth token, and a multiline SSH key. Exact variable-name search must find the expected record. Searching for any dummy value must return zero matches. Include a simulated interruption between payload and catalog commits and a swapped-file fixture.
- [ ] Commit after the tests pass. **Exit:** a credential can be added, found, and edited via the desktop UI with masked values and no plaintext index.

## Task 3 — Enforce one action per approval

- [ ] Implement `AccessController::request(recordId, action)`, where actions include Reveal, Copy, Edit, Export, and Delete. Allow one outstanding request. Reject stale callbacks, double submission, and reuse of an approval for a different record or action. Invoke KDBX unlock for the target only after a current request.
- [ ] Add scoped Reveal and Copy. When switching from Claude to ElevenLabs, immediately mask Claude and require a new approval for ElevenLabs. Add explicit Lock and expiry paths. Wipe temporary buffers where supported and release decrypted objects promptly. Prevent secret values from entering logs, command-line arguments, telemetry, or crash attachments.
- [ ] Verify Windows clipboard behavior with history and sync enabled. Use supported history/sync exclusion and ownership-aware cleanup. Revoke owned clipboard content on switch, lock, or expiry. Preserve newer clipboard content supplied by another app. Leave Copy unavailable for affected payloads if the exclusion cannot be verified. Export private-key files only through an explicit file-save action with fresh approval.
- [ ] Test cancel/switch during a prompt, two overlapping requests, Reveal followed by Copy, wrong credential, Windows lock/resume, and clipboard replacement just before expiry. Confirm that a protected payload's key cannot unlock the other protected payload.
- [ ] Commit after the tests pass. **Exit:** the exact Claude-to-ElevenLabs flow and the equivalent keyboard/context-menu paths enforce the same access policy.

## Task 4 — Back up and recover before migrating real data

- [ ] Build a coordinated backup of the encrypted catalog and every referenced encrypted payload. Validate the snapshot by record and file identity. Restore to a staging directory, preserve the active vault, and activate only after validation and explicit confirmation.
- [ ] Document how to store recovery material independently, where backups live, and what to do after losing a factor or device. If supported by the chosen KDBX setup, test a spare hardware key where hardware unlock is used.
- [ ] Test clean-profile restore, corrupted and incomplete backups, wrong unlock material, and interrupted restore. Compare a restored dummy private key byte-for-byte and retrieve the original sudo record by name. Check that backups, temporary files, and diagnostics contain no dummy plaintext.
- [ ] Commit after the tests pass. **Exit:** complete the restore drill on a second Windows profile using the documented recovery path.

## Task 5 — Add optional Google Authenticator approval

- [ ] Evaluate an established TOTP implementation and protected verifier state for vault-specific enrollment. Verify dependency licensing and official documentation before choosing it. Use fresh KDBX authentication as the baseline when the optional factor is disabled.
- [ ] Bind the accepted code to one current record/action request. If the same time step is reused, prompt the user to wait for the next code. Consume the accepted time step durably before granting access. Enforce rate limits and fail closed if replay state is unavailable. A PIN, if later offered, must be mediated by a vetted device authenticator.
- [ ] Define factor recovery and re-enrollment using separately stored recovery material. Include tests for restart, duplicate submission, parallel requests, clock rollback, expired code, and failed state writes. Verify that any reset or restore path cannot revive a recently consumed code or silently disable the configured factor.
- [ ] Commit after the tests pass. **Exit:** accept one test code for Claude, reject it for ElevenLabs, then allow a fresh code for ElevenLabs. Repeat across an app restart.

[NIST guidance for one-time passcodes](https://pages.nist.gov/800-63-4/sp800-63b.html#sec3)

## Task 6 — Package and run the release checks

- [ ] Package a local Windows build and verify install, reopen, and upgrade against an existing dummy catalog. Run upstream and new regression suites through `agentrun`. Record actual pass, fail, and skipped results.
- [ ] Complete a security review of the implemented access paths, metadata leaks, clipboard, and backup/restore. Re-run tests after any fixes. Exercise a complete search, reveal, switch, copy, lock, restart, and restore scenario on Windows.
- [ ] After passing the release checks, migrate a small batch manually and verify recovery before moving the rest. Replace any token known to have been committed or shipped in a client bundle. Record the provider and environment alongside the replacement. [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## First build session

Execute Task 1 only. The first deliverable is a local Windows build from a pinned upstream release plus a demonstration with a dummy Claude key, ElevenLabs key, VPS sudo password, and SSH key. Prove the specific access boundary before committing to the custom screens.
