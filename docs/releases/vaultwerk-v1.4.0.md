# Vaultwerk 1.4.0

Vaultwerk is an encrypted credential vault for Windows 10 (1809 or later) and Windows 11, x64. This version can fill and save payment cards in Chrome, Edge and Brave.

## Before you upgrade

The vault format has not changed since 1.3.0. If you come from 1.2.0 or older, the first save upgrades your vault, and that older version cannot open it afterwards. Make a backup under **Settings -> Backup and restore** first.

## Download

- **Vaultwerk-1.4.0-setup.exe** installs for the current user, without administrator rights.
- **Vaultwerk-1.4.0-win64.zip** is the portable build. Extract it and open **app/vaultwerk.exe**. If you use the browser connection, keep the extracted folder in one place: the browser loads the extension from there.

From 1.1.0 you can also use **Check for updates** in the app. Both builds keep vault data in **%LOCALAPPDATA%\Vaultwerk**.

**These files are not code-signed.** Windows SmartScreen may warn that the publisher is unknown. To continue, choose **More info**, then **Run anyway**.

**After the update, close the browser completely and open it again**, so that it loads the new extension.

## New: cards in the browser

It uses the browser connection from 1.3.0. If that is still off, turn it on under **Settings -> Browser** and follow the steps there.

- **Fill a card.** Click the Vaultwerk mark in the card number field and pick a card. Vaultwerk asks for the Vaultwerk PIN, then for Windows Hello, or for your master password without Windows Hello. A card with its own password asks for that too. Check the page, then pay with the shop's own button. Vaultwerk never pays for you.
- **See who gets it.** The approval window names the shop, the payment company whose fields are on the page, and what each of them can get: card number, security code, name, expiry.
- **Known payment companies.** Vaultwerk knows Stripe, Adyen, Braintree, PayPal, Square, Checkout.com and Worldline. For any other it shows a warning, and you can go on if you trust it. **Shopify checkouts show this warning too**, because Shopify's own documentation does not name the address of its card fields.
- **Save a card.** After you type a card that Vaultwerk does not know, it offers to save it. The security code is saved only if you tick the box.
- **Update a card.** When the expiry has changed, Vaultwerk offers to update the card and asks for the Vaultwerk PIN. The old security code is removed unless you save the new one.
- **Stop the browser saving and filling cards.** This is a new switch when you click Vaultwerk in the browser's toolbar.

## Moving your cards from Google

Google does not include cards in its export. **Settings -> Browser -> Leave Google Password Manager** has the steps: add each card to Vaultwerk, turn on the switch, pay once with a filled card, and only then delete the cards in the browser and in your Google account. Vaultwerk deletes nothing at Google.

## Also changed

- **The notification-area icon shows the state.** A green dot means Vaultwerk is unlocked for the browser, a grey dot means locked. The tooltip and the top of the icon's menu say "Unlocked" with the time left, or "Locked". While locked, the menu offers **Unlock Vaultwerk** and **Lock now** is off.
- **A clearer browser popup.** The toolbar popup has the vault icon, a status dot for the connection, and softer, rounder controls with a thinner scrollbar.
- **Long website addresses** are shown in full in the approval window, for logins too, with the site they belong to on a line of its own.
- **Hidden fields** are left out in more cases, for logins too.
- **A security code is no longer taken for a password.** In 1.3.0 a shop that uses a password field for the security code could bring up an offer to save it as a login.

## Know the risks

- **Read the approval window.** A page can have card fields that you can't see, and Vaultwerk can't find all of them. If the window lists more than the page asks you for, cancel.
- **A filled card belongs to the page.** The shop or payment company, and other extensions allowed there, can read it, as with a card typed by hand.
- **Names, banks and last four digits show without a PIN.** While Vaultwerk is unlocked for the browser, anyone at the PC can see them on any payment page.
- **The security code completes the card.** If you save it, your PIN and Windows Hello are all that protects a card someone can pay with.
- **An approval covers the whole site of a payment company,** for example every address that ends in stripe.com, not a single one.
- **A typed card waits in the browser's memory** until it is saved or dropped: up to 10 minutes after the last change, then up to 5 minutes for the offer.
- **Several people on one Windows account.** Someone who uses your Windows account can change the extension's files and collect passwords and cards you fill or type afterwards. The only full protection is a separate Windows account for them, without administrator rights.

## Not included

- Billing addresses, bank accounts and wallets, and Google Pay, Apple Pay or PayPal buttons.
- Firefox.
- Websites without **https**, and login forms that a page shows from another website.
- Passkeys.

## Known limits

- Vaultwerk does not recognise every checkout page. If the mark does not appear or a field stays empty, copy the details from Vaultwerk.
- Vaultwerk can't tell whether a payment went through. It may offer to save a card that was refused. If a shop empties the card field and stays on the page, there is no offer.
- After five typed cards or security codes that don't match a stored card with the same last four digits, Vaultwerk stops comparing those until the next unlock.
- If you lock Vaultwerk while a card is being filled, the remaining fields stay empty. What is already filled stays on the page.
- The browser connection works only with your usual vault, not when Vaultwerk is started with **--data-directory**.
- Live cloud backup against the providers has not been verified.

The limits of filling and saving logins are in the notes of 1.3.0. Build, signing and recovery notes are in **docs/project-vault-release.md**.
