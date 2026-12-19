# Vaultwerk 1.0.0

Vaultwerk is an encrypted credential vault for Windows 10 (1809 or later) and Windows 11, x64.

## Download

- **Vaultwerk-1.0.0-setup.exe** installs for the current user, without administrator rights.
- **Vaultwerk-1.0.0-win64.zip** is the portable build. Extract it and open **app/vaultwerk.exe**.
- **SHA256SUMS.txt** holds the SHA-256 of both. Compare with `Get-FileHash .\Vaultwerk-1.0.0-setup.exe` in PowerShell.

Both builds keep vault data in **%LOCALAPPDATA%\Vaultwerk**. Uninstalling leaves it in place.

**These files are not code-signed.** Windows SmartScreen may warn that the publisher is unknown. Check the SHA-256 first; to continue, choose **More info**, then **Run anyway**.

## Features

- Logins, API keys, SSH keys and certificates, env bundles, recovery codes and secure notes, grouped by project and app tags.
- Overview with a health score, and a security audit for rotation due, missing 2FA and (on request) reused account passwords.
- Rotation reminders set in days.
- Password and passphrase generator.
- Optional Authenticator code for credential access.
- Locks on Ctrl+L, after two minutes of inactivity and when Windows locks. Ctrl+K searches.
- Light and dark themes.
- Encrypted **.vwbak** backup and restore, optional daily backups, and connectors for Google Drive, OneDrive and a self-hosted MyStorage gateway. Sync folders work too.

## Upgrading

This version writes catalog schema 2. The first save upgrades an existing catalog, and **older builds cannot open it afterwards**. Back up before upgrading.

## Known limits

- Exclusion of copied values from Windows clipboard history and clipboard sync has not been verified.
- Live cloud backup against the providers has not been verified. Do a restore drill with test credentials before relying on a backup.
- Windows Hello and security key unlock, passkeys and online leak checks are planned for 2.0.0.

Build and recovery notes are in **docs/project-vault-release.md**.
