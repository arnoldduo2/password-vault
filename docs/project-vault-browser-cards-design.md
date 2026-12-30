# Cards in the browser: design (release B, Vaultwerk 1.4)

Status: approved on 2026-12-24. The plan is `docs/superpowers/plans/2026-12-24-browser-cards.md`. It builds on `project-vault-browser-design.md`; everything there still holds unless this says otherwise.

## Why

Cards saved in Chrome open with the Windows PIN, which other people who use the PC know. Logins moved to Vaultwerk in 1.3. This moves the cards, so that nothing worth stealing stays in the browser or the Google account.

## Goals

- Fill a saved card on a checkout page: number, name, expiry, and the security code if it is stored.
- Notice a card that is not in the vault and offer to save it.
- Turn off the browser's own card saving, and guide the user through deleting the cards there.

## Not included

- Paying, or pressing any button of the shop. The user always does that.
- Billing addresses, bank accounts, wallets, and Google Pay, Apple Pay or PayPal buttons.
- The card's PIN. It never goes to the browser.
- Protection from a shop that was itself broken into: it can read what is filled, as with a card typed by hand.

It would be a failure if a card number reached the browser without approval, or went to a company that the approval window did not name.

## Decided by the owner (2026-12-24)

| Topic | Decision |
|---|---|
| Each fill | Vaultwerk PIN, then Windows Hello, as for logins |
| Card fields of a payment company inside a shop's page | Known companies are filled. For any other the approval window shows a clear warning, and the user can go on |
| Security code when saving | A tick box in the save prompt, not ticked |
| Shown before the PIN | The card's name, bank and last four digits |
| Tried by hand before the release | Large online shops and software subscriptions |

## Approaches considered

1. **Extend our extension (chosen).** It already has the pairing, the approval and the list. New work: recognising card fields, and filling fields spread over several frames.
2. **Copy from Vaultwerk by hand.** Works today and stays as the way out for pages that can't be filled. Slow, and nothing checks the page.
3. **The browser's payment buttons.** They need contracts with banks or payment companies, and only work in shops that take part.

## What the user sees

### Filling

```
 Card number  [                      ] [V]
              +--------------------------+
              | Vaultwerk                |
              |  Everyday card           |
              |  Example Bank  ... 4242  |
              |  Travel card    Expired  |
              |  Other Bank    ... 1881  |
              +--------------------------+
```

1. The user clicks the mark in the card number field (or in the security code field when the page asks for nothing else), or presses the shortcut in any card field, and picks a card. No card is selected at first.
2. Vaultwerk asks for the PIN, then Windows Hello:

```
 +------------------------------------------+
 | Fill this card?                          |
 | Everyday card, ... 4242                  |
 | Shop:              shop.example          |
 | The shop can get: name.                  |
 | Card fields from:  stripe.com            |
 | These card fields can get: card number,  |
 | security code, name, expiry.             |
 | PIN  [        ]                          |
 +------------------------------------------+
```

   For a company that is not known: "Vaultwerk doesn't know this payment company. Go on only if you trust it." On a page without foreign frames only the one address is shown.

   A long address is shown in full, over several lines, as it can begin like that of a known company. When it is more than the registered domain, a line of its own says "Belongs to: example.com". Both also hold for logins.

   The window and the master password text say what each party can get, as a page can have fields that the user does not see. It is the most the party can get: Vaultwerk is told which parts the whole page asks for, not in which frame, and it doesn't open the card before the approval, so a part that isn't stored is named too. Nothing that is not named is sent.
3. The card is filled. The user checks it and pays. A field that Vaultwerk could not fill stays empty.

A card with its own password asks for that too. An expired card can be picked, but says so.

### Saving

```
 +------------------------------------------+
 | Save this card to Vaultwerk?             |
 | shop.example                             |
 | Name     [Visa 4242              ]       |
 | Expires  [08/2029]                       |
 | [ ] Save the security code too           |
 | [Save]   [Not now]                       |
 +------------------------------------------+
```

- It is offered once a valid card number was typed and the card fields are gone. Vaultwerk can't tell whether the payment went through.
- **New card:** one click, as for a new login. It becomes a personal item in the Standard tier.
- **Same number, other expiry or a ticked code:** "Update this card", which asks for the PIN. If the expiry changes and no new code is ticked, the stored code is removed: a renewed card has a new one.
- **Card already stored:** nothing is shown.
- **A stored card with its own password** can't be opened to compare. The same last four digits and expiry count as the same card.
- **Vault locked:** "Unlock and save". As for logins, the card waits in memory for at most 5 minutes.
- There is no "Never here" for cards.

## Which page gets what

- `https` all the way up; never in a sandboxed frame.
- **The shop** is the address of the tab. **The payment company** is the address of the frame whose field the user clicked. A frame of the shop's own registered domain is the shop.
- The number and the security code go only to frames of the registered domain in which the user clicked. If that is a payment company, the shop's own page never gets them from Vaultwerk.
- The name and the expiry may also go to the shop's page, as many shops ask for them there.
- Other frames get no part of the card.
- An approval counts for one card, one tab, and that shop and company together. It is void if the tab moves to another page before the fill.
- The list of known companies is part of Vaultwerk, not of the extension. It starts with Stripe, Adyen, Braintree, PayPal, Shopify, Square, Checkout.com and Worldline. Their addresses are taken from their own documentation while building, not from memory; one that can't be confirmed is left out.

## How it is built

| Part | Change |
|---|---|
| `forms.js` | Finds card fields by `autocomplete` (`cc-number`, `cc-exp`, `cc-csc` and so on), then by name. Covers expiry as one field or two, text or drop-down, 2 or 4 digit years, and a first and last name |
| `content.js` | Runs in payment frames for cards only; logins stay as they are. The card list opens in the shop's page below the frame, as a frame for one field is too small for it |
| Worker | Remembers which frames belong to one checkout and sends each only its own part |
| Broker | New requests `findCards`, `fillCard`, `checkCard`, `saveCard`, with one-use handles. It checks the shop and the company itself |
| Approval window | Shop, payment company, warning |
| Settings | The Browser page gets steps for moving cards |

- **Logins must ignore card fields.** Some shops use a password field for the security code, which 1.3 could take for a login. This is fixed here.
- **No new catalog schema.** Cards have been stored since 1.2, so 1.3 can still open the vault.
- Vaultwerk and the extension are updated together, but the browser loads the new extension only when it starts again. An old extension keeps working for logins. A new one with an old Vaultwerk says that Vaultwerk needs an update.

## Security

- `findCards` never returns more than the name, bank, last four digits and whether the card has expired. Cards aren't tied to a site, so any `https` page with a card field can bring up the list. The page itself can't read it.
- `checkCard` answers only new, changed or same, and takes no security code. It has the same limit on guesses as `check`.
- `saveCard` with a security code that is not the stored one counts as a guess too, even when its prompt is cancelled. The stored code, or the first one for a card that has none, does not count. Another expiry with the right number is no guess: a renewed card is ordinary.
- Numbers and codes are held in memory only, never in the extension's storage or in logs, and are dropped after filling or saving. In Vaultwerk they are overwritten after use, with the limits described for release A.
- Storing the security code means that PIN and Hello are all that stands before a complete card. That is why it is not ticked.
- On a shared Windows account someone can still tamper with the extension. The warning in Settings also names cards.

## Moving the cards out of the browser

Google does not include cards in its export, so they are typed in once:

1. Add each card in Vaultwerk, or let Vaultwerk offer it at the next payment.
2. Turn on "Stop the browser saving cards" in the extension's popup. It uses the browser's `autofillCreditCardEnabled` setting and can be undone.
3. Pay once with a filled card.
4. Delete the cards in the browser and the Google account. Vaultwerk explains where, and deletes nothing itself.

## Build order

1. Recognise card fields, and keep them out of logins.
2. Broker requests and approval window.
3. Fill on a shop's own form, then across payment frames.
4. Notice, save and update.
5. The switch, the steps in Settings, and the release notes.
6. Security review by `Senior SecOps Engineer`, then packaging as 1.4.0.

Built by `Desktop App Engineer` on the branch `feat/v1.4`.

## Checks

- **Automatic, Vaultwerk:** shop and company rules, look-alike addresses, reused or expired handles, a lock during each step, update of an expiry, a card with its own password, and that the card's PIN is never in a reply.
- **Automatic, browser:** a shop's own form, one payment frame, one frame per field, drop-down expiry, a security code in a password field, an unknown company, a foreign frame that must get nothing, a tab that moves on during approval, and saving in each layout.
- **By hand:** Windows Hello, and checkout pages of large shops and software subscriptions, up to but not including the payment.

## Proposals to check

Filled in without asking: one click to save a new card, no "Never here" for cards, new cards in the Standard tier, name and expiry may go to the shop's page, no billing address, and the first list of known companies.
