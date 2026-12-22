# Vaultwerk 1.1.0

Vaultwerk is an encrypted credential vault for Windows 10 (1809 or later) and Windows 11, x64.

## Download

- **Vaultwerk-1.1.0-setup.exe** installs for the current user, without administrator rights.
- **Vaultwerk-1.1.0-win64.zip** is the portable build. Extract it and open **app/vaultwerk.exe**.

Both builds keep vault data in **%LOCALAPPDATA%\Vaultwerk**.

**These files are not code-signed.** Windows SmartScreen may warn that the publisher is unknown. To continue, choose **More info**, then **Run anyway**.

## New

- **Updates.** Vaultwerk checks GitHub once a day (you can switch this off) and has a **Check for updates** button. It never installs without a click, and it verifies each update against a signed manifest. **1.0.0 has no updater: install 1.1.0 by hand once.**
- **Import** from Google, Chrome and Edge, Bitwarden, LastPass, 1Password, or any CSV with column mapping.
- **Windows Hello** (face, fingerprint or PIN) as an optional second factor, with a recovery key.
- **Sign-in requirements** for unlock, reveal and copy, and export.
- **2FA seeds and recovery codes** can belong to a login. In the login form, or on the login's **2FA and recovery codes** card, choose a saved item or create a new one. They can also be kept on their own.
- **Settings** is now a page; the top menu bar is gone.

## Fixed

- Cut text on the empty Overview and on long record names.
- Export keeps the original file name, confirms where it saved, and can overwrite.

## Before you upgrade

This version writes catalog schema 3. The first save upgrades an existing catalog, and **1.0.0 cannot open it afterwards**. Back up before upgrading.

## Known limits

- With Windows Hello on, keep the recovery key somewhere safe: you need it after replacing the PC, resetting Hello, or restoring on another machine.
- Backups made before you turned Hello on still open with the master password alone.
- Windows Hello on **Unlock** is part of the encryption. Every other requirement is checked by the app.
- Delete the plaintext export file after importing. Passkeys, cards and identities are not imported, so keep the file if you need them.
- Imported login notes can be read without a password prompt, like all record notes.
- Each provider's import format has been tested with sample files only.
- Live cloud backup against the providers has not been verified.

Build, signing and recovery notes are in **docs/project-vault-release.md**.
