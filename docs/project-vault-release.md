# Vaultwerk Windows build and recovery

## Build and package

Build the **vaultwerk** target from the repository root with the Windows KeePassXC toolchain configured. Use **utils/projectvault/Package-Vaultwerk.ps1** with the configured build directory, Qt SDK root, and output directory. For a release, add **-Version** (x.y.z), **-CrtDirectory** (the MSVC runtime folder, to ship those DLLs with the app) and **-InnoCompiler** (the path to Inno Setup 6 **ISCC.exe**, to build a setup executable next to the ZIP; it needs **-Version**). Extract the ZIP and run **Install-Vaultwerk.ps1** for a per-user installation, or open **app/vaultwerk.exe** directly. The installer stages each release separately and keeps catalog data under the user's local app data directory. The **--data-directory** option opens a separate vault directory for a restore drill.

The script also builds **vaultwerk-bridge.exe**, the helper that browsers start, and puts it in **app** beside **vaultwerk.exe**, together with the browser extension in **app/extension**. Each program accepts only the other one from its own folder, so keep them together. **extension/manifest.json** must carry the same version as the release; with **-InnoCompiler** the script stops when it does not. **Install-Vaultwerk.ps1** gives each version its own folder, so after installing a newer one that way, load the extension in the browser again from the new folder. The setup always uses the same folder.

The setup ends helpers that run from the folder it installs to, because they keep the Qt files in use. A browser starts a new one when it needs it. If the setup fails, it puts the installed helper back, but Inno Setup does not bring back other files that it had already replaced: run the setup again. Uninstalling refuses while Vaultwerk runs, ends the helpers, and removes the three **NativeMessagingHosts\com.vaultwerk.bridge** registry keys of the current user and **%LOCALAPPDATA%\Vaultwerk\browser\com.vaultwerk.bridge.json**. It leaves the vault alone.

Vaultwerk runs as a standalone Windows executable. KeePassXC and its notices are documented in [the baseline](project-vault-baseline.md).

## Updates and releasing them

Vaultwerk checks the public [GitHub releases](https://github.com/arnoldduo2/password-vault/releases) at start, at most once a day (switch it off under **Settings -> Updates**), or when you press **Check for updates**. Nothing is downloaded or installed without a click. A release is accepted only when its manifest (version, installer name, size, SHA-256, notes) carries an Ed25519 signature from the release key, names a version newer than the running one, and the downloaded installer matches it. Requests are HTTPS to GitHub hosts only, including every redirect. Then the vault locks, the app closes and the setup starts. Vault data is not touched.

The public key is in **src/projectvault/UpdatePublicKey.h** and nowhere else. While it is empty, updates are off and Settings says so. Version 1.0.0 has no updater: its users install 1.1.0 by hand once.

The commands below are run from the repository root in PowerShell, with **$build** the build directory, **$qt** the Qt SDK root and **$iscc** the Inno Setup 6 **ISCC.exe**. If PowerShell refuses to run a script, use **powershell -ExecutionPolicy Bypass -File ...**.

### Once: create the signing key

1. Build the targets **vaultwerk** and **vaultwerk-release**.
2. Run **.\utils\projectvault\New-VaultwerkUpdateKey.ps1 -BuildDirectory $build -QtRoot $qt** and type a passphrase of at least 12 characters, twice. The encrypted private key is written to **%LOCALAPPDATA%\Vaultwerk-keys\vaultwerk-update.vwkey** (**-KeyFile** changes that; a path inside this repository is refused. A key inside any other Git repository, which includes this default if your home folder is kept in Git, gets a **.gitignore** for **\*.vwkey** written beside it unless that folder already has one) and the public key into **UpdatePublicKey.h**.
3. **Back up the key file and the passphrase**, separately, somewhere other than this PC (for example the key file on an encrypted USB drive and the passphrase in your vault and on paper). If either is lost, no installed copy can be updated automatically again: you would have to ship a new key and ask everyone to install it by hand. If the key or passphrase leaks, treat it the same way, and remove the GitHub releases an attacker could have touched.
4. Commit **UpdatePublicKey.h** and rebuild. Never commit the key file.

### Each release

1. Set **VAULTWERK_VERSION** in **src/projectvault/CMakeLists.txt** (higher than any released one) and the same **version** in **extension/manifest.json**, and build **vaultwerk** and **vaultwerk-release**.
2. Write the release notes as a plain text file (at most 16 KB).
3. Package and sign (the script builds these targets and **vaultwerk-bridge** first, checks that **vaultwerk.exe** reports this version and key, and asks for the passphrase):

   **.\utils\projectvault\Package-Vaultwerk.ps1 -BuildDirectory $build -QtRoot $qt -OutputDirectory release-1.4.0 -Version 1.4.0 -CrtDirectory $crt -InnoCompiler $iscc -NotesFile notes.txt**

   This produces the setup, the ZIP, **vaultwerk-update.json** and **vaultwerk-update.json.sig**. To sign an existing setup again, use **Sign-VaultwerkRelease.ps1**.
4. Publish on **this** repository, never upstream KeePassXC. The tag must be **vaultwerk-v** followed by the same version, and the release must not be a draft or pre-release. Push the commit first, then:

   **gh release create vaultwerk-v1.4.0 --repo arnoldduo2/password-vault --target <commit> --title "Vaultwerk 1.4.0" --notes-file notes.txt release-1.4.0\Vaultwerk-1.4.0-setup.exe release-1.4.0\Vaultwerk-1.4.0-win64.zip release-1.4.0\vaultwerk-update.json release-1.4.0\vaultwerk-update.json.sig**
5. Check it from an installed older build before telling anyone. The updater is the one part a later release cannot fix if it is broken.

**Limit: manifests do not expire.** A signed manifest stays valid for good. Downgrades are refused, but someone who can change what GitHub serves could keep offering a genuine, older release that is still newer than the installed one, or hide newer releases, and the app cannot tell. Accepted for now.

**Pulling a bad release:** installed copies never downgrade, so publish a fixed release with a higher version. Deleting the bad release stops copies that have not updated yet from being offered it.

## What's new in 1.4.0

- **Same catalog schema.** This build reads schemas 1 to 5 and writes schema 5, as 1.3.0 does.
- **Payment cards in the browser**, over the connection of 1.3.0. Each fill asks for the Vaultwerk PIN, then Windows Hello, or for the catalog password. The number and the security code go only to frames of the registered domain in which the user clicked. The name and the expiry can also go to the shop's page. The approval window names the shop, the payment company and what each can get.
- **Known payment companies** are compiled in (**src/projectvault/PaymentCompany.cpp**): Stripe, Adyen, Braintree, PayPal, Square, Checkout.com and Worldline. Any other, Shopify included, brings up a warning.
- **Saving and updating cards.** A typed card that is not stored is offered for saving; its security code is stored only when ticked. An update asks for the PIN and removes the old security code unless a new one is saved.
- **Limit on guesses.** Five numbers or security codes that don't match a stored card with the same last four digits stop the comparison until the next unlock.
- **State in the notification area and a clearer popup.** The icon shows unlocked or locked, with the time left, and the toolbar popup has the vault icon and a status line.
- **Logins.** Long addresses are shown in full in the approval window, more kinds of hidden fields are left out, and a card's security code is no longer taken for a password.

The full notes are in [releases/vaultwerk-v1.4.0.md](releases/vaultwerk-v1.4.0.md), the design and its limits in [the card design](project-vault-browser-cards-design.md).

## What was new in 1.3.0

- **Catalog schema 5.** This build reads schemas 1 to 5 and always writes schema 5. The first save upgrades an existing catalog, and 1.2.0 refuses it afterwards. Unlocking an older catalog offers a backup first, made from the catalog as it was. Old backups still restore.
- **Browser logins** for Chrome, Edge and Brave 127 or later, through our own Manifest V3 extension, native messaging, **vaultwerk-bridge.exe** and a named pipe for the current Windows user. No network port is opened. The connection is off until it is turned on under **Settings -> Browser** with the catalog password and a Vaultwerk PIN; until then no browser is registered and there is no pipe. Each browser is connected once with the catalog password. A Vaultwerk started with **--data-directory** has no browser connection.
- **Approval.** Filling a password asks for the Vaultwerk PIN, then Windows Hello, or for the catalog password when Hello is missing or fails. It never asks for the Authenticator code. Replacing a stored password asks for the PIN. Listing user names for a site and saving a new login ask nothing while the vault is unlocked for the browser. Three wrong PINs in a row lock everything. An item in its own vault also asks for its password.
- **Site matching.** Only https. The same host matches; another host of the same registered domain is listed with its address, and the approval window shows the difference. Forms in a frame from another site are not filled.
- **Longer unlock.** With the connection on, the vault stays available to the browser for up to 4 hours after the catalog password was entered, time asleep included, until Windows locks or sleeps. The key is encrypted in memory while the window is locked and it is not in use. The window still locks after 2 minutes. A sleep that Windows does not announce (Modern Standby) is noticed when the PC wakes.
- **Notification area.** With the connection on, closing the window locks it and leaves Vaultwerk running, with **Open Vaultwerk**, **Lock now** and **Quit** in the menu of its icon. Starting Vaultwerk again brings the running one forward.
- **Previous passwords.** The last 5 passwords of a login are kept, encrypted, with the date they were replaced, and can be restored.
- **2FA codes and strong passwords.** The code of a linked 2FA seed can be filled within 60 seconds of its login without a new approval; the seed never leaves Vaultwerk. Sign-up forms offer a password from the app's generator.
- **Leaving Google Password Manager** is a guide in Settings. It lists logins without a usable https address. Vaultwerk deletes nothing at Google, and cards are neither filled nor moved.

The full notes are in [releases/vaultwerk-v1.3.0.md](releases/vaultwerk-v1.3.0.md), the design and its limits in [the browser design](project-vault-browser-design.md).

## What was new in 1.2.0

- **Catalog schema 4.** This build reads schemas 1 to 4 and always writes schema 4. The first save upgrades an existing catalog, and 1.1.0 refuses it afterwards rather than dropping the payment details. Back up before upgrading. Old backups still restore.
- **Payment items.** Payment card, bank account, mobile or online wallet, and crypto wallet, under **Payments** in the sidebar. They need no project or app tag. All fields of an item are one encrypted value in the shared vault, or in the item's own vault. The catalog holds only the name, notes, bank or provider, network, last four digits and card expiry month, which show without a password prompt.
- **One approval for 60 seconds.** Approving a reveal or copy opens that one payment item for 60 seconds, which use does not extend. The decrypted fields are overwritten when the time is up, when another item or page is opened, when the item is edited, when the app is minimised, or when the vault locks. Switching to another window only hides them: the item stays open until its time ends. Any of these while the vault is still being read drops the approval, and an interrupted save changes nothing and says so. The same goes for exporting any item to a file: an interrupted export writes no file.
- **CVV and PIN are optional.** Stored beside the card number, they give anyone who can open the item everything needed to spend. Crypto wallets start as Standard, so they open with the catalog password unless an own password is chosen before saving.
- **Audit.** "Card expired" and "Card expires soon" (60 days or less to the last day of the expiry month). Payment items take no part in the reused-password check.
- **Bitwarden JSON import** includes cards. Only the brand and an unreadable expiry go to the card's notes; its original notes and every custom field go to an encrypted secure note named after the card, "... notes and fields". Duplicates are matched on name, last four digits and expiry, and skipped only when their content is already stored. Passkeys, earlier passwords, unsupported entries (such as identities and SSH keys), empty entries, unreadable values and duplicates are counted as left out; the export file is offered for deletion only when none of them were. Folders and favourites are not imported and not counted.

The full notes are in [releases/vaultwerk-v1.2.0.md](releases/vaultwerk-v1.2.0.md).

## What was new in 1.0.0

- **Catalog schema 2.** This build reads schema 1 and schema 2 catalogs and always writes schema 2. The first save upgrades an existing catalog; every record stays listed. Older Vaultwerk builds refuse a schema 2 catalog rather than silently dropping its new fields, so do not open an upgraded vault with an older build. Old backups still restore.
- **Three-pane layout.** Sidebar (240 px), item list (360 px) and inspector. The sidebar lists **Overview**; the **Vaults** types (All items, Logins, API keys, SSH & certs, Env bundles, Recovery codes, Secure notes); **Projects** and **Apps & Tools**, one entry per tag with its own count; and **Security** (Security audit, Key generator). Ctrl+K searches, Ctrl+L locks the vault.
- **Overview** opens after unlock: health score, items needing attention, 2FA coverage, items per type, items due for rotation and recently changed items. It shows names and metadata only.
- **Accounts and developer secrets.** An account is a login (email or username, password, HTTPS website, optional 2FA seed). New accounts use the Standard tier; an account migrated from an Independent vault password record keeps its Independent tier and is skipped by Run audit. A developer secret has a type, a value, project and app tags (at least one), and optional service, environment, variable name and console URL. A JSON configuration or .env file can be pasted or imported and is stored as one encrypted block. A key used in several places is saved once and tagged.
- **Rotation in days.** Set **Rotate every N days** (0 means no rotation, at most 3650). Saving or replacing a value records today's date; the next due date is that date plus N days. There are no date pickers.
- **Security audit** shows the health score, findings to act on (rotation due, no 2FA) and one action per finding, using catalog metadata only. The one exception is **Run audit**: after you approve it with the catalog password (and the Authenticator code, if enrolled) it reads every Standard account password once, compares keyed hashes (HMAC under a random per-run key) in memory, wipes them and shows only the names of records that share a password.
- **Key generator** makes passwords or passphrases. Nothing it generates is saved or logged; Copy uses the protected clipboard and the value is wiped when you leave the page or lock.
- **Unlock page** follows the new design: a show/hide toggle for the master key (a shown key cannot be copied, cut or dragged and is hidden again when the vault opens or locks or the app loses focus), **Unlock vault**, **Restore from backup** and **Open sample vault**.

### Bundled fonts

The interface uses Space Grotesk 2.0.0 (headings), Geist 1.10.0 (text) and Geist Mono 1.10.0 (values). They are embedded in the executable from **src/projectvault/fonts/** and are licensed under the SIL Open Font License 1.1 (**OFL-SpaceGrotesk.txt**, **OFL-Geist.txt** in that folder; see its README for sources). **Package-Vaultwerk.ps1** copies both licence files and the README into the package's **fonts** folder. If a font cannot be loaded, Vaultwerk falls back to Segoe UI and Cascadia Mono.

### Later: v2.0.0

Windows Hello and security key unlock, passkeys and online leak checks are not in this release. Each needs its own design, and leak checks would send data off the PC. Until then the app shows no control, badge or number for them.

## Back up and restore

Use **Settings → Backup & Restore** to save a dated encrypted **.vwbak** file, configure daily backups while the catalog is unlocked, or start a restore. A backup includes the catalog and committed credential files. Windows protects saved backup passwords and cloud connection credentials for the current account. Those saved credentials stay separate from the backup file. [Windows Data Protection API](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)

A backup also includes the shared vault that holds Standard credentials. Standard credentials open with the catalog password; Independent vault credentials each keep their own password. New items default to Standard; a new production SSH private key, encryption key or recovery codes item starts as Independent vault, which you can change before saving. New accounts are always Standard; a migrated Independent account keeps its tier. Keep the backup recovery password, the catalog password used when the backup was made, and the passwords for Independent vault credentials accessible independently. If Authenticator is enrolled, keep its recovery code as well. Restoring an enrolled vault requires enrolling a fresh Authenticator key before credential access. Create a fresh backup after re-enrollment so the snapshot contains the new recovery verifier.

On a replacement PC, choose **Restore from backup** on the unlock page or open **Cloud backups** from Settings. Enter the backup recovery password and the original catalog password. You can assign a new catalog password during restore. Vaultwerk validates the files in a separate directory and keeps the previous vault files after activation. Do a restore drill with test credentials before relying on a backup.

## Cloud connections

Saving to a sync folder works with Google Drive, OneDrive, and iCloud Drive for Windows. Vaultwerk reports when the local file is written. The sync application reports whether it reached the cloud.

Large Google Drive and OneDrive backups use upload sessions. Automatic backups keep the dated local file available for another attempt if the provider does not confirm the upload. [Google Drive upload sessions](https://developers.google.com/workspace/drive/api/guides/manage-uploads) · [OneDrive upload sessions](https://learn.microsoft.com/en-us/graph/api/driveitem-createuploadsession?view=graph-rest-1.0)

- **Google Drive** needs a registered Google Desktop OAuth client in a project with the Drive API enabled. Enter its client ID and desktop client secret. The connector uses the app's private app-data folder. Reconnect with the same OAuth client and Google account when restoring. [Desktop OAuth](https://developers.google.com/identity/protocols/oauth2/native-app) · [Drive app-data folder](https://developers.google.com/workspace/drive/api/guides/appdata)
- **OneDrive** needs a Microsoft Entra public desktop client supporting the intended accounts and a loopback redirect at **http://127.0.0.1/callback**. Enter the application client ID. The connector requests **Files.ReadWrite.AppFolder** and **offline_access**. Reconnect with the same client and account when restoring. [Desktop authorization flow](https://learn.microsoft.com/azure/active-directory/develop/v1-protocols-oauth-code) · [OneDrive app folder](https://learn.microsoft.com/en-us/graph/onedrive-sharepoint-appfolder)
- **MyStorage** uses the server-side gateway in **utils/projectvault/mystorage_gateway.py**. Run it on a trusted host behind an HTTPS reverse proxy. Bind the proxy to the gateway's loopback port, default **8793**, with a request size sufficient for backups. Configure **MYSTORAGE_URL**, **MYSTORAGE_TOKEN**, and a separate random **VAULTWERK_GATEWAY_KEY** on the host. Use a MyStorage app with its **/v1** object API enabled. Enter the gateway's HTTPS origin and gateway key in Vaultwerk. The gateway uses the private **vaultwerk-backups** bucket. [MyStorage integration guide](https://mystorage.nativesystemsllc.com/guide.md)

## Clipboard release check

Copy is enabled by default (**VAULTWERK_ENABLE_PROTECTED_CLIPBOARD=ON**). For an OTP seed record, Copy places the current one-time code on the clipboard, not the seed. One release check is still outstanding: on a disposable Windows profile with clipboard history and sync enabled, verify that synthetic text can be pasted while its exclusion markers are present, stays out of Windows history and off the synchronized device, expires after 20 seconds, and preserves a newer clipboard item. Configure with **VAULTWERK_ENABLE_PROTECTED_CLIPBOARD=OFF** to ship without Copy if this check fails.
