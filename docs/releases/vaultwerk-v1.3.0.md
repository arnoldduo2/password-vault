# Vaultwerk 1.3.0

Vaultwerk is an encrypted credential vault for Windows 10 (1809 or later) and Windows 11, x64. This version can fill and save website logins in Chrome, Edge and Brave.

## Back up before you upgrade

This version writes catalog schema 5. The first save upgrades an existing vault, and **1.2.0 cannot open it afterwards**. Vaultwerk offers a backup when you unlock an older vault. Accept it, or make one yourself under **Settings -> Backup and restore** before you install.

## Download

- **Vaultwerk-1.3.0-setup.exe** installs for the current user, without administrator rights.
- **Vaultwerk-1.3.0-win64.zip** is the portable build. Extract it and open **app/vaultwerk.exe**. If you use the browser connection, keep the extracted folder in one place: the browser loads the extension from there.

From 1.1.0 you can also use **Check for updates** in the app. Both builds keep vault data in **%LOCALAPPDATA%\Vaultwerk**.

**These files are not code-signed.** Windows SmartScreen may warn that the publisher is unknown. To continue, choose **More info**, then **Run anyway**.

## New: logins in the browser

It works in Chrome, Edge and Brave, version 127 or later. **It is off until you turn it on.** While it is off, no browser can reach Vaultwerk.

### Turn it on

1. Open **Settings -> Browser** and choose **Turn on the browser connection**. Enter your master password, choose a Vaultwerk PIN of at least 6 digits, and tick your browsers. Don't use your Windows PIN or a birthday.
2. In the browser, open **chrome://extensions**, **edge://extensions** or **brave://extensions** and turn on **Developer mode**.
3. Choose **Load unpacked** and pick the folder that Settings shows. It is the folder **extension** beside the program. Leave it there.
4. Click Vaultwerk in the browser's toolbar and choose **Connect this browser**. Vaultwerk asks for your master password.

Do steps 2 to 4 in each browser you use.

### What it does

- **Fill a login.** Click the Vaultwerk mark in a login field and pick the account. Vaultwerk asks for the Vaultwerk PIN, then for Windows Hello, and fills that one login. You press the website's own sign-in button. Without Windows Hello, it asks for your master password instead. A login with its own password asks for that too.
- **Save a login.** After you sign in or sign up with a login that Vaultwerk does not know, it offers to save it. **Never here** stops the offers for that site; you can undo that in Settings.
- **Update a password.** When a password has changed, Vaultwerk offers to update the saved one and asks for the Vaultwerk PIN.
- **Old passwords are kept.** Vaultwerk keeps the last 5 passwords of a login. Open the login and choose **Previous passwords** to see or restore one.
- **2FA codes.** If a login has a linked 2FA seed, its code can be filled within 60 seconds after the password without asking again. After that, Vaultwerk asks for the PIN and Windows Hello.
- **Strong passwords.** In a sign-up form, Vaultwerk can make a password and fill it. It keeps that password ready to save, and asks once you have sent the form. This also happens on a site where you chose **Never here**.

### How long it stays unlocked

After you enter your master password, the browser can use the vault for up to 4 hours. This ends sooner when Windows locks or the PC sleeps, or when you choose **Lock now**. Three wrong Vaultwerk PINs in a row also lock everything. The Vaultwerk window itself still locks after 2 minutes without use.

While the connection is on, closing the window does not end Vaultwerk. It stays in the notification area, next to the clock. Right-click its icon for **Open Vaultwerk**, **Lock now** and **Quit**.

## Know the risks

- **Longer in memory.** While Vaultwerk is unlocked for the browser, the key of your vault stays in memory, for up to 4 hours.
- **Several people on one Windows account.** Someone who uses your Windows account can change the extension's files, or load a false one, and collect passwords you fill or type afterwards. They can't open the vault with that. The only full protection is a separate Windows account for them, without administrator rights.
- **User names show without a PIN.** While Vaultwerk is unlocked for the browser, anyone at the PC can see the user names saved for a site, and can save new logins.
- **A filled password belongs to the page.** The website, and other extensions allowed on it, can read it.

## Leaving Google Password Manager

**Settings -> Browser -> Leave Google Password Manager** shows the steps. It also lists logins without a usable address, which Vaultwerk can't fill until you add one.

**Delete nothing at Google yet.** First sign in with Vaultwerk to about 15 of the websites you use most, and make sure that you have a backup. Then delete the passwords in the browser and in your Google account, and last the exported file, because it holds every password in plain text. Vaultwerk does not delete anything at Google.

**Cards are not moved.** Keep them in the browser, or add them to Vaultwerk by hand first.

## After an update

Close the browser completely and open it again, so that it loads the new extension. If you start a portable copy from another folder, load the extension again from that folder.

## Uninstalling

Quit Vaultwerk from the notification area first. Uninstalling removes the browser connection from Windows, but **never your vault**. Remove the extension in the browser by hand, on the same page where you loaded it.

If you install Vaultwerk again later, choose your browsers again with **Change browsers** in Settings.

The portable build has no uninstaller. Before you delete its folder, choose **Turn off the browser connection** in Settings.

## Not included

- Filling payment cards in the browser.
- Firefox.
- Websites without **https**, and login forms that a page shows from another website.
- Passkeys.
- Pressing the sign-in button for you.

## Known limits

- Vaultwerk does not recognise every login form. If the mark does not appear, copy the password from Vaultwerk.
- If the browser can't open the offer to save by itself, a number appears on the Vaultwerk icon. Click the icon.
- An offer to save that you don't answer is dropped after 5 minutes, with a message that the password was not saved. Closing the browser drops it too, without a message.
- If a website takes longer than about a minute to answer a sign-in, Vaultwerk may not offer to save the password you typed. Add it in Vaultwerk by hand then.
- After a sign-up or a password change, Vaultwerk can't always tell whether the website accepted the password. Then only a number appears on the Vaultwerk icon. Click it, and save the password only if the website accepted it.
- On some laptops, Windows does not tell programs that the PC goes to sleep. Vaultwerk then locks when the PC wakes, before it answers the browser. A sleep of less than a minute is not noticed.
- The browser connection works only with your usual vault, not when Vaultwerk is started with **--data-directory**.
- With Windows Hello protection on, keep the recovery key somewhere safe: you need it after replacing the PC, resetting Hello, or restoring on another machine.
- Live cloud backup against the providers has not been verified.

Build, signing and recovery notes are in **docs/project-vault-release.md**.
