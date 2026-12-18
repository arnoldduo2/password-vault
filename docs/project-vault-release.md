# Vaultwerk Windows build and recovery

## Build and package

Build the **vaultwerk** target from the repository root with the Windows KeePassXC toolchain configured. Use **utils/projectvault/Package-Vaultwerk.ps1** with the configured build directory, Qt SDK root, and output directory. Extract the ZIP and run **Install-Vaultwerk.ps1** for a per-user installation, or open **app/vaultwerk.exe** directly. The installer stages each release separately and keeps catalog data under the user's local app data directory. The **--data-directory** option opens a separate vault directory for a restore drill.

Vaultwerk runs as a standalone Windows executable. KeePassXC and its notices are documented in [the baseline](project-vault-baseline.md).

## Back up and restore

Use **Settings → Backup & Restore** to save a dated encrypted **.vwbak** file, configure daily backups while the catalog is unlocked, or start a restore. A backup includes the catalog and committed credential files. Windows protects saved backup passwords and cloud connection credentials for the current account. Those saved credentials stay separate from the backup file. [Windows Data Protection API](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)

A backup also includes the shared vault that holds Standard credentials. Standard credentials open with the catalog password; Independent vault credentials each keep their own password. New items default to Standard; a new production SSH private key, encryption key or recovery codes item starts as Independent vault, which you can change before saving. Accounts are always Standard. Keep the backup recovery password, the catalog password used when the backup was made, and the passwords for Independent vault credentials accessible independently. If Authenticator is enrolled, keep its recovery code as well. Restoring an enrolled vault requires enrolling a fresh Authenticator key before credential access. Create a fresh backup after re-enrollment so the snapshot contains the new recovery verifier.

On a replacement PC, choose **Restore from file** at first launch or open **Cloud backups** from Settings. Enter the backup recovery password and the original catalog password. You can assign a new catalog password during restore. Vaultwerk validates the files in a separate directory and keeps the previous vault files after activation. Do a restore drill with test credentials before relying on a backup.

## Cloud connections

Saving to a sync folder works with Google Drive, OneDrive, and iCloud Drive for Windows. Vaultwerk reports when the local file is written. The sync application reports whether it reached the cloud.

Large Google Drive and OneDrive backups use upload sessions. Automatic backups keep the dated local file available for another attempt if the provider does not confirm the upload. [Google Drive upload sessions](https://developers.google.com/workspace/drive/api/guides/manage-uploads) · [OneDrive upload sessions](https://learn.microsoft.com/en-us/graph/api/driveitem-createuploadsession?view=graph-rest-1.0)

- **Google Drive** needs a registered Google Desktop OAuth client in a project with the Drive API enabled. Enter its client ID and desktop client secret. The connector uses the app's private app-data folder. Reconnect with the same OAuth client and Google account when restoring. [Desktop OAuth](https://developers.google.com/identity/protocols/oauth2/native-app) · [Drive app-data folder](https://developers.google.com/workspace/drive/api/guides/appdata)
- **OneDrive** needs a Microsoft Entra public desktop client supporting the intended accounts and a loopback redirect at **http://127.0.0.1/callback**. Enter the application client ID. The connector requests **Files.ReadWrite.AppFolder** and **offline_access**. Reconnect with the same client and account when restoring. [Desktop authorization flow](https://learn.microsoft.com/azure/active-directory/develop/v1-protocols-oauth-code) · [OneDrive app folder](https://learn.microsoft.com/en-us/graph/onedrive-sharepoint-appfolder)
- **MyStorage** uses the server-side gateway in **utils/projectvault/mystorage_gateway.py**. Run it on a trusted host behind an HTTPS reverse proxy. Bind the proxy to the gateway's loopback port, default **8793**, with a request size sufficient for backups. Configure **MYSTORAGE_URL**, **MYSTORAGE_TOKEN**, and a separate random **VAULTWERK_GATEWAY_KEY** on the host. Use a MyStorage app with its **/v1** object API enabled. Enter the gateway's HTTPS origin and gateway key in Vaultwerk. The gateway uses the private **vaultwerk-backups** bucket. [MyStorage integration guide](https://mystorage.nativesystemsllc.com/guide.md)

## Clipboard release check

Copy is enabled by default (**VAULTWERK_ENABLE_PROTECTED_CLIPBOARD=ON**). For an OTP seed record, Copy places the current one-time code on the clipboard, not the seed. One release check is still outstanding: on a disposable Windows profile with clipboard history and sync enabled, verify that synthetic text can be pasted while its exclusion markers are present, stays out of Windows history and off the synchronized device, expires after 20 seconds, and preserves a newer clipboard item. Configure with **VAULTWERK_ENABLE_PROTECTED_CLIPBOARD=OFF** to ship without Copy if this check fails.
