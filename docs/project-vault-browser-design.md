# Vaultwerk in the browser: design

Status: approved on 2026-12-23. Built up to the security review; not released. The plan, with small differences listed at its end, is `docs/superpowers/plans/2026-12-23-browser-logins.md`.

## Why

Passwords and cards saved in Chrome open with the Windows PIN, which other people who use the PC know. Vaultwerk should take over what Google Password Manager does (fill, notice new logins, offer to save) so that everything saved in the browser can be deleted.

## Goals

- Fill logins and 2FA codes on websites from the vault.
- Notice a login or sign-up with an unknown or changed password and offer to save it to the vault.
- Someone who knows the Windows PIN, but not the Vaultwerk PIN or the master password, can't have Vaultwerk fill or show a password. The Windows PIN answers Windows Hello, so against them the Vaultwerk PIN is the only barrier while the browser access is unlocked. They can still tamper with the extension (see Security) and see user names.
- Release A covers logins. Release B covers payment cards.

## Not included

- Passkeys, phones, and sharing between PCs.
- Submitting a form or paying without the user's own click.
- Protection from malware, or from another person at the keyboard of the same Windows account who tampers with the browser or Vaultwerk. They can also use sites that are already signed in. A separate Windows account is the answer to that.

It would be a failure if a password reached the browser without approval, or was filled on the wrong site.

## Decided by the owner

| Topic | Decision |
|---|---|
| Browsers | Chrome, Edge and Brave first; Firefox later |
| Extension | Our own |
| Unlock | Master password (with Hello or a code if the Unlock settings ask for it) |
| Stay unlocked for the browser | Until Windows locks or sleeps, 4 hours at most |
| Each fill | Vaultwerk PIN, then Windows Hello |
| Save a new login | One click while unlocked |
| Replace a stored password | Vaultwerk PIN; the old password is kept |
| Same username saved for another host of the domain, different password (decided 2026-12-23) | Let the user choose: save a new login, or update the saved one. Nothing is replaced without that choice |
| Vault locked when saving | Offer to unlock; the password waits in memory for up to 5 minutes |
| Other people use the same Windows account (decided 2026-12-23) | They keep sharing it. Settings and the guide for leaving Google warn clearly what that means |
| User names while the browser access is unlocked (decided 2026-12-23) | Listed for a site without a PIN; passwords still need the PIN and Windows Hello |

## Approaches considered

**Connection.** Native messaging (chosen): the browser starts a small helper that talks to Vaultwerk, no network port is opened, and the browser starts it only for our extension's ID. That keeps other extensions and web pages out, but does not prove that the extension is ours: the ID follows from the public key in the manifest, so any unpacked folder with that key has it. A local web server was rejected because other programs and web pages can try to reach it. Auto-type was rejected because it cannot reliably check the site.

**Extension.** Our own (chosen) shows names first and receives one password after approval. A fork of KeePassXC's is proven on more sites, but is built around receiving the matching logins with their passwords. Its form detection may be reused where the licence allows.

## What the user sees

### Filling

```
 Email     [                    ] [V]
           +--------------------------+
           | Vaultwerk                |
           |  Work     arnold@...     |
           |  Personal duo@...        |
           +--------------------------+
```

1. The user clicks the Vaultwerk mark in the field and picks an account. Opening a page never starts a prompt by itself.
2. A Vaultwerk window shows the site and account, and asks for the PIN, then Windows Hello.
3. That one login is filled. The user presses the site's own sign-in button.
4. If the login has a linked 2FA seed, its code can be filled within 60 seconds in the same tab and on the same site without asking again. A code is spread over fields that take one digit each.

The list opens without a login selected. An arrow key or Tab goes to the first one, so a page can't get the user to choose one with a key pressed at the wrong moment.

If the vault is locked, the list shows "Unlock Vaultwerk". An item with its own password also asks for that password.

### Saving

```
 +--------------------------------------+
 | Save this password to Vaultwerk?     |
 | example.com                          |
 | Username  [duo@...            ]      |
 | [Save]   [Not now]   [Never here]    |
 +--------------------------------------+
```

- It appears after a login or sign-up form is submitted, once the page moves on or the form goes away. A form that stays is watched for up to 60 seconds, as some sites take their time. A login is not offered if a password is asked for again, or if the user closes the form or opens "Forgot password" instead.
- **Sign-up or changed password:** always offered, also when the site then shows its login page. If the same form is still there or comes again, nobody can tell whether the site accepted the password: some sites show it again after a success. Then only the badge on the icon says that it waits, and the prompt adds "Save it only if the website accepted it." Sending the form again replaces it.
- **More than one:** a second password takes the place of one that still waits only for the same user name or for none. Otherwise both wait, and the badge on the icon shows how many. At most 3 wait for one site in a tab, and 10 in all; a message says so for any other. One click or key counts for one submission only, so a page can't fill the list by itself.
- **Nobody answers:** after 5 minutes the password is dropped and a message says it was not saved. The message goes after another 5 minutes, or earlier if the browser stops the extension.
- **Unknown login:** Save creates a personal account in the Standard tier.
- **Known login, different password:** the prompt says "Update password" and asks for the PIN in Vaultwerk.
- **Saved for another host of the same domain, different password:** the prompt has two buttons, "Save as a new login" (one click) and "Update the saved one" (PIN). It does not open by itself then: only the badge on the icon says that it waits, so that one host can't bring up what is saved for another.
- **Several saved logins with this username on the site:** the user picks which one to update.
- **A page without a user name,** such as one that only confirms or changes a password: any saved login of exactly this host can be meant. Nothing is shown if one of them has the password; otherwise the user picks the login to update, or saves a new one.
- **An item with its own password:** Vaultwerk can't open it to compare. It remembers, in memory only, a salted hash of what it last filled, so that signing in with that is not offered as a change. This is forgotten on a lock, when the item changes, and when the browser that filled it is removed.
- **An item meant to have its own password, but without one yet:** the prompt says to store the password in Vaultwerk itself, so that it does not end up in the Standard tier.
- **Same password as stored:** nothing is shown. Vaultwerk does the comparison and answers only new, changed, same, or that a choice is needed.
- **Vault locked:** the prompt says "Unlock and save". After 5 minutes the password is dropped and a message says it was not saved.
- **Never here:** remembered in the vault for that site and can be undone in Settings.
- Sign-up forms also offer a strong generated password, no longer than the field takes. If that is under 12 characters, the list says that the user has to choose one. A generated password waits, with a badge on the icon, from the moment it is filled until it is saved or refused. The 5 minutes begin when its form is gone. It is offered on a "Never here" site too, as the user asked for it.

The prompt is drawn in an extension page, not in the website's own content, so the site cannot read or click it.

## Rules for matching a site

- Fill only on `https`, and only when the page's address matches the one stored with the login.
- The same host matches. Another host of the same registered domain is listed with its full address, and the approval window shows the difference. Registered domains come from the public suffix list.
- The address comes from the browser, never from text on the page.
- A login form inside a frame from another site is not filled in release A.
- Vaultwerk checks the match again itself; it does not trust the extension's answer.

## Parts

| Part | Job |
|---|---|
| Extension (Manifest V3) | Finds forms, shows the list and the save prompt, fills one login |
| Helper (`vaultwerk-bridge.exe`) | Passes messages between the browser and Vaultwerk; keeps nothing |
| Broker in Vaultwerk | Matches sites, approves, reads one value, saves; the only part with vault access |

- The helper follows `src/proxy` and the broker follows the pattern in `src/browser`, with Vaultwerk's own names, so an installed KeePassXC is not affected. `BrowserService` is not used: it works on KeePass databases and tabs, not on the vault's catalog.
- Pairing: connecting a browser for the first time asks for the master password in Vaultwerk. Settings lists paired browsers and can remove them.
- The pipe is limited to the current Windows user. Messages have a version, a size limit and a one-use request number; anything unexpected is refused.
- Turning the connection on registers the helper for the browsers the user chose; the setup does not. Uninstalling removes that registration and ends the helper, but not the extension, which the user removes in the browser. "Change browsers" in Settings chooses others later and keeps the PIN, the paired browsers and the "never here" sites.
- The pipe exists only while a browser is registered for this Windows user, so from turning the connection on until turning it off. Turning it off, or changing the browsers, disconnects every browser at once. Before the first unlock of a run Vaultwerk only tells that it is locked, and shows its unlock page when asked: without that, "Start Vaultwerk" and "Unlock" in the browser would not work.
- A Vaultwerk started with `--data-directory` has no browser connection at all. Otherwise someone else at the PC could connect the browser to a vault of their own, and get what the owner saves from then on.

### Messages

| Message | Answer |
|---|---|
| `status` | locked or unlocked |
| `find` (site) | account names, usernames and one-use handles; never passwords |
| `fill` (handle) | one login, after approval |
| `code` (handle) | one 2FA code |
| `check` (site, username, password) | new, changed, same, or the logins to choose from with one-use handles |
| `save` (site, username, password, and the choice if one is needed) | saved, updated, the logins to choose from, or the reason it was not |

## Security

- **Longer unlock.** Today the vault closes after 2 minutes without use. For the browser, Vaultwerk holds the vault key in memory while unlocked, protected with the operating system's in-memory encryption when not in use. This is the main cost of the feature, so the browser connection is off until it is turned on in Settings with the master password: until then no browser is registered, there is no pipe, and nothing is kept. A restored vault without a PIN has it off too; browsers that are still registered are then told that they are not connected.
- **The window still locks after 2 minutes.** Opening it again asks for the master password, even while the browser connection is unlocked. Closing the window leaves Vaultwerk in the tray; the tray menu has "Lock now" and "Quit".
- **Vaultwerk PIN.** At least 6 digits, and Vaultwerk warns against the Windows PIN and birthdays. Only a salted Argon2 hash is stored, inside the encrypted catalog. Three wrong tries in a row, counted over all requests and browsers until a right one, lock everything and the master password is needed again. After that there are three new tries, so the next PIN window says how many wrong ones were entered since the last right one; this count is kept while Vaultwerk runs. The PIN never opens the vault by itself.
- **Sleep.** Windows tells Vaultwerk when it locks, when the lid closes, and when a PC with classic sleep (S3) goes to sleep. With Modern Standby, desktop programs are suspended, and only those that registered for it are told ([Desktop Activity Moderator](https://learn.microsoft.com/windows/win32/w8cookbook/desktop-activity-moderator)). So Vaultwerk also looks at a clock that goes on during sleep: a gap of more than a minute locks everything before any request is answered, and the 4 hours include time asleep. In that case the protected key stays in memory until the PC wakes, and a sleep under a minute is not noticed.
- **Windows Hello.** If Hello is not available or fails, filling asks for the master password instead of dropping to the PIN alone. Cancelling Hello cancels the fill.
- **Usernames** are shown for the matching site while the vault is unlocked for the browser, without approval, to anyone at the unlocked PC. The owner accepted this. New logins are saved without approval too.
- **A shared Windows account.** Someone who uses it can change the extension's files, or load a false one, and collect passwords and cards filled or typed afterwards. They can't open the vault with that. No code closes this gap; the only full protection is a separate Windows account for them, without administrator rights.
- **The helper** protects its process as Vaultwerk does: other programs of the user that are not elevated can't read its memory, and it loads no DLL from the folder it is started in.
- **`check` cannot be used to guess passwords:** it only runs after a form was submitted, and after 5 different answers for one login within an hour it stops until the next unlock. Several logins with the same username give no more tries than one.
- **In Vaultwerk and the helper:** after use, the password read from the vault, the password and token in a message, and the message bytes are overwritten. This is not a guarantee: the buffers of Windows and Qt (pipe, JSON, input field) can keep copies that can't be reached until that memory is used again.
- **In the extension:** passwords are held in memory only, never in its storage or logs, and are dropped after filling or saving. JavaScript cannot guarantee that memory is wiped.
- Once a password is filled, the website and other extensions allowed on that page can read it, as with any password manager.

## Changes to the vault

- Keep the last 5 passwords of a login, with dates, inside the encrypted value store, with Restore in the app. Today a replaced password is gone.
- New catalog data: PIN hash, paired browsers, and "never here" sites. This is schema 5, so 1.2 will refuse the vault after the first save and a backup is offered first.
- The record saving code now lives in the main window class. Matching, approving and saving for the browser go in a separate class that both can use.
- Several logins for one site are allowed. One login still has one address.

## Moving out of Google Password Manager

A guided page in Settings:

1. Export the passwords from Chrome and import the file (already in 1.1). Logins on `http` or Android addresses are imported with the address in the notes, so they are not offered for filling; the page lists them.
2. Turn on the extension's switch that stops the browser offering to save passwords.
3. Try a few logins.
4. Delete the passwords in the browser and in the Google account, then the exported file. The page explains how; Vaultwerk does not delete anything at Google.

Google does not include cards in the password export. Since 1.4 the same page has four steps for them: add each card or save it when Vaultwerk offers it, turn on "Stop the browser saving and filling cards", pay once with a filled card, then delete the cards in the browser and the Google account.

## Release B: cards

Built in 1.4. The design is `project-vault-browser-cards-design.md`. It adds the messages `findCards`, `fillCard`, `checkCard` and `saveCard`, and it lets a card be filled in the frame of a payment company; logins are still never filled in a frame of another site.

## Getting the extension onto the PC

Chrome on Windows installs extensions normally only from the Chrome Web Store. 1.3.0 ships it as the folder `extension` beside the program, in the setup and in the ZIP, and the user loads it unpacked. An update replaces the files in that folder; the browser loads them when it starts again. An unlisted Web Store page stays possible later. It needs a developer account in the owner's name and a review by Google.

## Build order for release A

1. Trial: extension, helper and Vaultwerk exchange a message in Chrome, Edge and Brave.
2. Broker, pairing, tray, longer unlock and PIN.
3. Site matching and filling.
4. Noticing, saving and updating, with old passwords kept.
5. 2FA codes, generated passwords, and the page for leaving Google.
6. Security review by `Senior SecOps Engineer`, then packaging.

Built by `Desktop App Engineer`; 1.2 ships first.

## Checks

- Automatic: site matching (look-alike and sub-domains, ports, `http`), malformed and oversized messages, reused handles, wrong PIN limit, lock during every step, save with a locked vault, restore of an old password, schema 4 to 5.
- Automatic in a real browser: local test pages for a normal login, two-step login, sign-up, change password, forms that never reload the page, and frames.
- By hand: Windows Hello, sleep and Windows lock, about 15 real sites the owner uses, and Google's own prompts staying off.

## Proposals to check

These were filled in without asking: 6-digit PIN and three tries, 2FA code within 60 seconds of a fill, 5 old passwords kept, `https` only, no filling in frames from other sites, new logins in the Standard tier, and master password when Hello is missing.
