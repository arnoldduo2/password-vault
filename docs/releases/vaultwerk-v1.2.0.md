# Vaultwerk 1.2.0

Vaultwerk is an encrypted credential vault for Windows 10 (1809 or later) and Windows 11, x64.

## Back up before you upgrade

This version writes catalog schema 4. The first save upgrades an existing vault, and **1.1.0 cannot open it afterwards**. Make a backup under **Settings -> Backup & Restore** first.

## Download

- **Vaultwerk-1.2.0-setup.exe** installs for the current user, without administrator rights.
- **Vaultwerk-1.2.0-win64.zip** is the portable build. Extract it and open **app/vaultwerk.exe**.

From 1.1.0 you can also use **Check for updates** in the app. Both builds keep vault data in **%LOCALAPPDATA%\Vaultwerk**.

**These files are not code-signed.** Windows SmartScreen may warn that the publisher is unknown. To continue, choose **More info**, then **Run anyway**.

## New

- **Payments.** Keep payment cards, bank accounts, mobile or online wallets, and crypto wallets. They have their own **Payments** category and need no project or app tag.
- **Field by field.** Each field is hidden until you reveal it, and each can be copied on its own. One approval opens that item for 60 seconds. The fields are hidden again when the time is up, when you open another item or page, when you switch to another window, or when the vault locks.
- **Card expiry warnings.** The security audit lists cards that have expired or expire within 60 days.
- **Search** also finds a payment item by its bank or provider, its last four digits or its network. It never searches the encrypted fields.
- **Bitwarden cards.** Importing a Bitwarden JSON export now brings in its cards. The card brand goes to the notes. A card without a number becomes a secure note.

## Changed

- Import counts the passkeys and earlier passwords it leaves out. If anything in the file was not imported, Vaultwerk says what and why, and does not offer to delete the file.

## Know the risks

- **Security codes and PINs.** Storing the CVV and PIN is optional. If you store them next to the card number, anyone who can open the item has everything needed to spend.
- **Crypto wallets open with the master password by default**, like other items. Whoever has the recovery phrase or private key can take the funds for good. You can choose an own password for the item before you save it. **Windows Hello on Unlock** adds protection to the whole vault.
- The item's name, notes, bank or provider, network, last four digits and card expiry are shown without a password prompt while the vault is unlocked. Keep secrets out of the name and notes.

## Not included

- Filling in cards in the browser, scanning cards, balances and sending payments.
- Importing payment items from anything other than a Bitwarden JSON export.
- Exporting a payment item to a file, and linking one to a login.
- Importing passkeys and identities. Keep the export file if you need them.

## Known limits

- With Windows Hello on, keep the recovery key somewhere safe: you need it after replacing the PC, resetting Hello, or restoring on another machine.
- Windows Hello on **Unlock** is part of the encryption. Every other requirement is checked by the app.
- Each provider's import format has been tested with sample files only.
- Live cloud backup against the providers has not been verified.

Build, signing and recovery notes are in **docs/project-vault-release.md**.
