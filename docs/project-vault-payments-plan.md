# Vaultwerk 1.2: payments

## Goal
Keep cards, bank accounts, mobile and online wallets, and crypto wallets in the vault. Each field can be hidden, revealed and copied on its own. Payment items are personal: no project or app tag is needed.

## Decided
- Four types: **Payment card**, **Bank account**, **Mobile or online wallet**, **Crypto wallet**.
- CVV and PIN can be stored, both optional.
- Crypto wallets open with the master password by default, like other items. An own password can still be chosen per item before saving.
- Card expiry month is catalog metadata, so the audit can warn about it.
- Bitwarden cards are imported.
- The last four digits (cards and bank accounts), the bank or provider name and the card expiry are the only details shown without a password prompt.

## Fields
| Type | Shown without a prompt | Encrypted value |
|---|---|---|
| Payment card | bank, last four, expiry month | cardholder, number, CVV, PIN |
| Bank account | bank, last four | holder, account number, IBAN, SWIFT/BIC, branch or routing code, PIN |
| Mobile or online wallet | provider | phone or email, account or merchant number, PIN, password |
| Crypto wallet | wallet app, network | public address, recovery phrase, private key, extra passphrase, PIN |

Only the name and one main field are required. The main field is the card number, the account number or IBAN, the phone, email or account number, or any one of address, phrase and private key. A card number that fails its check digit, or a phrase with an unusual word count, gives a warning but can be saved.

## Approaches considered
1. **One encrypted JSON value per item (chosen).** Uses today's storage, own-password vaults, backups and re-keying unchanged.
2. **One protected KDBX attribute per field.** Closer to KeePass, but it changes every read, write, digest and re-key path.
3. **One record per field, linked.** No storage change, but one card would become four or five items.

## Steps
1. **Item type registry.** New `ItemTypes.{h,cpp}` holding each type's name, category, icon, export extension, and whether it needs a tag or can be copied as `.env`. It replaces the type names now repeated in the catalog, navigation, item list, inspector, form and `.env` code. No behaviour change; existing tests must pass untouched.
2. **Data model.** New `PaymentData.{h,cpp}`: fields per type, JSON read and write, checks, last four. New metadata for the last four and the expiry month. Catalog schema becomes 4, so 1.1.0 refuses the vault instead of silently dropping the new fields. Schemas 1 to 3 still open.
3. **Form.** A third kind, **Payment**, beside Account and Developer secret. Choosing a type shows its fields. Secret fields are masked while typing. When editing, a blank field keeps its stored value, and clearing one is an explicit action.
4. **Item page.** One row per field with Reveal and Copy. Number grouping is for display only; Copy gives plain digits.
5. **One approval per item.** See below.
6. **Sidebar, search and Overview.** A **Payments** category with a count. Search covers the name, bank or provider and last four, never the encrypted fields.
7. **Audit.** "Card expired" and "Card expires soon" (within 60 days). Payment items are left out of the reused-password check.
8. **Bitwarden import.** Cards become Payment cards, with the same preview and duplicate check, matched on name, last four and expiry. Passkeys are counted as skipped, and the app no longer offers to delete the source file when something in it was skipped.
9. **Release 1.2.0.** Version, notes, and the first real in-app update from 1.1.0.

## Approval: a change from today
Every reveal and copy asks for approval today. Paying online needs the number and the CVV, which would mean two or more prompts for one payment.

For payment items only, one approval opens that item for **60 seconds**. During that time each field can be revealed or copied. The decrypted fields are wiped when the time is up, when another item or page is opened, or when the vault locks. The factors set under **Settings** for reveal and copy still apply. A copied field still leaves the clipboard after 20 seconds.

## Not included
Browser autofill, card scanning, balances, sending payments, importing payment items from other apps, exporting a payment item to a file, and linking a payment item to a login.

## Risks
- Storing the CVV and PIN beside the number means an unlocked vault holds everything needed to spend. With the master password as the default for crypto wallets, the same is true of recovery phrases. Windows Hello on Unlock is the main extra protection, and the crypto form will say so.
- After the first save in 1.2.0, 1.1.0 can't open the vault. The update notes will say to back up first.

## Build and checks
- Branch `feat/v1.2`, started from `feat/v1.1`, with one commit per step. Its pull request waits until 1.1 is in `main`.
- Desktop App Engineer builds it, with tests first for the registry, data model, schema upgrade, import and audit. Senior SecOps Engineer then reviews secret handling, and Code Reviewer reviews the rest.
- Tests: every type saved, edited, revealed and copied; blank field keeps its value; the 60-second window ends on time, on lock and on leaving the item; own-password items; password change, Hello on and off, backup and restore with payment items; schema 3 to 4.
- By hand: both themes, a throwaway vault, and updating an installed 1.1.0 to 1.2.0 from GitHub.
