# Vaultwerk: Stitch three-pane design

Status: awaiting owner approval. Replaces the earlier "three tabs" draft.

Design source: Stitch project "Modern Password and Key Vault" (`14245570234390017393`): Master Key Unlock, Main Vault & Secrets, Key & Credential Inspector, Security Health & Audit, each light and dark, and the "Vaultwerk" design system.

## Intent
The current app does not follow the owner's design. It also forces everyday logins through a developer form, and treats apps such as OpenCode as projects.

## Owner decisions
- Three panes: sidebar 240px, item list 360px, inspector fluid. Clicking a sidebar entry fills the middle pane.
- **Overview** is a new home page shown after unlock.
- Sidebar has Stitch's type list and, below it, **Projects** and **Apps & Tools** sections.
- Rotation is set as a **number of days**, not a date picked from a calendar.
- JSON configuration is stored as one encrypted block.
- A key used in several places is saved once and tagged.
- Windows Hello, security key unlock, passkeys and online leak checks wait for v2.0.0. Until then no control or number for them appears.

## Sidebar
| Section | Entry | Contents |
|---|---|---|
| (top) | Overview | home page |
| Vaults | All items | everything |
| | Logins | accounts (email/username + password) |
| | API keys | API key, OAuth token |
| | SSH & certs | SSH private key, Certificate, Encryption key |
| | Env bundles | Config (JSON), Env file |
| | Recovery codes | Recovery codes, OTP seed |
| | Secure notes | Secure note (not in Stitch; the app already has the type) |
| Projects | one per project tag | records with that tag |
| Apps & Tools | one per app tag | records with that tag |
| Security | Security audit, Key generator | full-width pages |
| Footer | theme, Settings, Lock vault | "Local vault" instead of Stitch's sample user |

## Records
- A record is an **account** or a **developer secret**.
- Account: name, email or username, password, website (HTTPS only), notes, optional 2FA seed. One dialog. Standard tier.
- Developer secret: name, type, value or JSON/.env (paste or import), project tags, app tags (at least one tag across both), optional service, environment, variable name, console URL, "Rotate every N days", notes.
- **Rotation:** 0 days means no rotation. The last-rotated date is recorded automatically when a value is saved or replaced; next due = last rotated + N days. No date pickers.
- Existing records become developer secrets tagged with their project. Existing "Password" records with a username and no variable name become accounts. An existing due date is converted to days from the last-rotated date; if there is no last-rotated date, the due date is kept and shown until the value is next replaced.

## Pages
- **Overview:** health score, attention count, 2FA coverage (audit-card style), items per category, due for rotation, recently changed.
- **Security audit:** three metric cards, tabs (All, Rotation, Reused passwords, No 2FA), findings with one action each.
- **Key generator:** password or passphrase, length/options, copy under the protected clipboard.
- **Unlock:** Stitch card: title, master key with show toggle, Unlock vault, restore link, footer "KDBX 4 · Argon2id · Local only".

## Deviations from Stitch (owner can reverse on review)
- One secret value per record. Stitch's Stripe example shows three secrets in one item; here that is either three records under one project or one JSON/.env bundle.
- No "+4% this month" trend, "Exposed" findings, "Agent Active" badge, vault switcher or item count on the lock screen: the app has no data for them.

## Security
Unchanged: encryption, per-action approval, Authenticator gate, masking and lock timings, backup format.

**One exception to approve:** the reused-password check must read every Standard password. "Run audit" asks for the catalog password (and Authenticator code if enabled) once, compares salted hashes in memory, wipes, and shows only record names. Without that click the audit uses metadata only.

## Compatibility
Catalog schema goes from 1 to 2. This version reads both and writes 2. Older builds refuse a schema 2 catalog instead of silently dropping fields. Old backups restore.
