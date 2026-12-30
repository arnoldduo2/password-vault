# Vaultwerk Browser Cards (1.4) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. In this project the implementer is `Desktop App Engineer`.

**Goal:** Fill and save payment cards from Vaultwerk in Chrome, Edge and Brave, so no card has to stay in the browser or the Google account.

**Architecture:** The 1.3 extension, helper and broker are extended. The broker gets four card requests and decides which frames may have the number and code. The worker collects the frames of one checkout and hands each document only its own part. Card saving reuses the queue and the prompt that logins have.

**Tech Stack:** C++20, Qt 6.10, KDBX4; Manifest V3 extension in plain JavaScript without a build step; Playwright for the extension tests.

**Spec:** `docs/project-vault-browser-cards-design.md`, which builds on `docs/project-vault-browser-design.md`.

## Global Constraints

- Branch `feat/v1.4`, cut from `main` after 1.3.0. Version `1.4.0` in `src/projectvault/CMakeLists.txt` and `extension/manifest.json`. Catalog schema stays `5`, `BridgeVersion` stays `1`, and the extension gets no new permission.
- Each fill: Vaultwerk PIN, then Windows Hello; without Hello the master password. Uses the existing `approveFill`, with its limit of three wrong PINs.
- `https` all the way up, and never a sandboxed frame.
- The number and the code go only to frames of the registered domain in which the user clicked. The broker decides this, not the extension.
- The card's PIN is never in a reply.
- Before approval at most: name, bank, last four digits, expired or not.
- Number and code are never in extension storage, logs, error texts or the popup's view. `wipeSecrets` covers them.
- Every vault read and prompt runs a nested event loop: check `interrupted()` after each, and hold records by value.
- Login behaviour stays as in 1.3; all existing tests keep passing. Files under `src/browser`, `src/proxy` and `src/gui` stay unchanged.
- Test cards are the payment companies' published test numbers only, such as 4242 4242 4242 4242. No test pays anything.
- Builds and tests go through agentrun. Commit after each task; pushing waits for the owner.

## Review Focus

1. **The shop knows the card and asks only for its security code** (common at large shops): the list opens there, and only the code is read and sent. Tasks 3 and 5.
2. **Fields that format while typing** ("4242 4242 ...", "08 / 29"): the value the site ends up with is right, not doubled or cut. Task 5.
3. **The payment company adds or replaces a frame after the list was opened:** the frames are looked up when the card is handed over, not when the list opens. Task 6.
4. **The tab moves on while the approval window is open:** nothing is sent, and the handle is used up. Task 6.
5. **A renewed card with the same number:** the old code is not kept beside the new expiry. Task 3.

## Files

| File | Responsibility |
|---|---|
| `src/projectvault/PaymentCompany.{h,cpp}` (new) | Known payment companies; who a frame belongs to |
| `src/projectvault/BrowserBroker.{h,cpp}` | Four card requests, card handles |
| `src/projectvault/BrowserPrompt.{h,cpp}` | Approval text for a card |
| `src/projectvault/BridgeProtocol.cpp` | Wipes `number` and `cvv` |
| `src/projectvault/ProjectVaultWidget.cpp` | Guide for leaving Google |
| `extension/card-forms.js` (new) | Content script: finds card fields and fills them. Loaded before `forms.js` |
| `extension/card-notice.js` (new) | Content script: reports a typed card |
| `extension/checkout.js` (new) | Worker: the documents of one checkout, and what each may have |
| `extension/{forms,content,fill,save,list,prompt,popup,worker,pages,texts}.js`, `popup.html`, `manifest.json` | Changed as listed in the tasks |
| `tests/projectvault/TestPaymentCompany.cpp`, `tests/extension/card-{fill,save}.spec.js`, `tests/extension/pages/card-*.html` (new) | Tests |

## Messages

All need the token. `origin` is the shop (the tab's top page), `payee` the origin of the frame clicked in; both come from the browser. Expiry is `yyyy-MM`, or empty.

| Type | Fields | Reply |
|---|---|---|
| `findCards` | `origin`, `payee`, `tab` | `cards`: at most 50 of `{handle, name, bank, lastFour, expired}` |
| `fillCard` | `handle`, `parts` (some of `number`, `cvv`, `cardholder`, `expires`), `frames` (at most 50 origins with card fields) | the parts that were asked for and are stored; `secretFrames`: those of `frames` that may have the number and code |
| `checkCard` | `origin`, `number`, `expires` | `result`: `new`, `changed`, `same` |
| `saveCard` | `origin`, `number`, `expires`, `cardholder`, `name`, optional `cvv` | `result`: `saved`, `updated`, `same` |

Errors are those of 1.3. An older Vaultwerk answers `badRequest`, for which the extension already says that both need the same version.

---

### Task 1: Who a payment frame belongs to

**Files:** Create `PaymentCompany.{h,cpp}`, `tests/projectvault/TestPaymentCompany.cpp`. Modify both `CMakeLists.txt`.

**Interfaces:** Consumes `parseSite`. Produces:

```cpp
enum class Payee { Shop, Known, Unknown };
// Whether two https origins belong together: the same registered domain, or the same host where there is none.
bool isSameParty(const QString& one, const QString& other);
// Nothing when either is not an https address.
std::optional<Payee> payeeOf(const QString& shop, const QString& frame);
```

- [ ] **Step 1: Confirm the addresses.** For Stripe, Adyen, Braintree, PayPal, Shopify, Square, Checkout.com and Worldline, find in the company's own documentation the domain that serves its card fields. Put the page's address in a comment beside each entry. Leave out any that can't be confirmed, and report which.
- [ ] **Step 2: Write failing tests** (`payeeOf(shop, frame)`):

| Shop | Frame | Result |
|---|---|---|
| `https://shop.example` | `https://shop.example` | `Shop` |
| `https://www.shop.co.uk` | `https://pay.shop.co.uk` | `Shop` |
| `https://one.co.uk` | `https://two.co.uk` | `Unknown` |
| `https://shop.example` | `https://js.stripe.com` | `Known` |
| `https://shop.example` | `https://js.stripe.com.evil.example` | `Unknown` |
| `https://shop.example` | `https://js.str1pe.com` | `Unknown` |
| `https://10.0.0.1` | `https://10.0.0.2` | `Unknown` |
| `https://shop.example` | `http://js.stripe.com` | nothing |

  Every entry of the list is its own registered domain, so an entry can't be a public suffix.
- [ ] **Step 3: Run** `b13.bat testprojectvaultpaymentcompany`. Expected: FAIL.
- [ ] **Step 4: Implement.** Compare `Site::domain`; never compare by the end of a string.
- [ ] **Step 5: Run.** Expected: PASS. **Step 6: Commit** "Tell known payment companies from other frames".

### Task 2: List and fill cards in the broker

**Files:** Modify `BrowserBroker.*`, `BrowserPrompt.*`, `BridgeProtocol.*`. Test: `TestBrowserBroker.cpp`, `TestBridge.cpp`.

**Interfaces:** Consumes `payeeOf`, `isSameParty`, `readPayment`. Produces `findCards` and `fillCard` as in Messages. `ApprovalRequest` gains:

```cpp
// For a payment card; else empty and unused. `site` is then the shop.
bool card = false;
QString lastFour;
// The host the card fields come from when that is not the shop.
QString payee;
bool knownPayee = false;
```

  `Handle` gains `QString payee`. A handle with it fills only a card, and one without it only a login.

- [ ] **Step 1: Write failing tests:**
  - `listsCards`: only payment cards with a stored value, by name; a card past its month has `expired: true`, one in its last month `false`; the reply holds no full number, holder or code;
  - `fillsACardAfterPinAndHello`: returns exactly the `parts` asked for; a part that is not stored is missing; the stored PIN (`9876`) is nowhere in the serialised reply, also when `parts` contains `pin`, which is `badRequest`;
  - `namesShopAndPayee`: the prompt gets shop, payee and `knownPayee`; `payee` is empty for a frame of the shop;
  - `givesSecretsOnlyToThePayee`: shop `https://shop.example`, payee `https://js.stripe.com`, frames `shop.example`, `js.stripe.com`, `m.stripe.com`, `ads.example` → `secretFrames` is `js.stripe.com` and `m.stripe.com`;
  - a card handle is refused by `fill`, a login handle by `fillCard`; each works once; it expires after `handleMs`;
  - a card with its own password asks for it after PIN and Hello;
  - a lock, a browser that leaves, and one that is removed, each during PIN, Hello and own password: an error and no card value;
  - no Hello: the master password text begins `Fill the card %1 at %2.`;
  - a stored value that `readPayment` does not accept gives `failed`;
  - `TestBridge::wipesSecrets` also covers `number` and `cvv`.
- [ ] **Step 2: Run** `testprojectvaultbrowserbroker` and `testprojectvaultbridge`. Expected: FAIL.
- [ ] **Step 3: Implement.** `findCards` replaces the handles of this client and tab, like `find`. Prompt title "Fill this card?", lines: card name and `... 4242`; "Shop: %1"; with a payee "Card fields from: %1"; for an unknown one "Vaultwerk doesn't know this payment company. Go on only if you trust it."
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** "Fill payment cards for the browser".

### Task 3: Check and save cards in the broker

**Files:** Modify `BrowserBroker.*`, `PaymentData.*`. Test: `TestBrowserBroker.cpp`.

**Interfaces:** Produces `checkCard` and `saveCard`. `looksLikeCardNumber(const QString&)` moves to `PaymentData.h`. `storeShared` becomes:

```cpp
// `amend` changes the record as it is at that moment. `readFrom` is the generation `value` was made from, when it was
// made from a stored one: with any other it is Busy.
QString storeShared(const std::optional<QUuid>& known, CatalogRecord record, const QString& value,
                    const std::function<void(CatalogRecord&)>& amend = {},
                    std::optional<QUuid> readFrom = {}, bool keepPrevious = true);
```

- [ ] **Step 1: Write failing tests:**
  - `refusesABadCard`: a number that is not 12 to 19 digits with a right check digit, a code that is not 3 or 4 digits, an expiry that is not `yyyy-MM` or empty, an empty or over 100 character name, a cardholder over 255: `badRequest`;
  - `checksACard`: `new` for an unknown number, also with the last four of a stored one; `same` for the same number with the same or an empty expiry; `changed` for another expiry; when two items have the number, `same` if either matches;
  - a card with its own password: `same` for the same last four and expiry, else `new`, and no prompt;
  - `limitsGuessingCards`: after 5 checks that opened a card and did not match its number, `limit` until the next unlock;
  - `savesANewCard`: one request, no prompt; a personal Standard item of type `Payment card` with `lastFour`, `expires` and the given name; the code is stored only when sent;
  - `updatesACard`: another expiry asks for the PIN; the record's `expires` and the stored cardholder and PIN are right afterwards; without `cvv` the stored code is gone, with it the new one is stored; the replaced value is **not** kept as a previous one;
  - `saveCard` for a card that is the same: `same`, no prompt, nothing written;
  - the window saves the same card during the PIN: `busy`, and the window's change is kept.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Only cards with the same last four are opened. An update reads the stored value again after the PIN, notes the generation before that read, and uses `mergePayment` with a `PaymentChange`.
- [ ] **Step 4: Run** both broker and payment tests. Expected: PASS. **Step 5: Commit** "Save payment cards from the browser".

### Task 4: Find card fields, and keep them out of logins

**Files:** Create `extension/card-forms.js`. Modify `extension/{forms.js,manifest.json}`, `tests/extension/fake-native.js`. Test pages `card-shop.html`, `card-variants.html`. Test: `card-fill.spec.js`, `save.spec.js`.

**Interfaces:** Produces, for content scripts:

```js
// An https page inside https pages only, of any origin, and not sandboxed.
const isCardPage;
const isCardField = (element) => /* ... */;
// { number, cvv, cardholder, givenName, familyName, expires, month, year }: elements, or null for each that is not there.
// Null when the page has neither a number nor a security code.
function findCard();
```

- [ ] **Step 1: Write failing tests.** In `card-variants.html`, by section:
  - `autocomplete` `cc-number`, `cc-exp`, `cc-exp-month`, `cc-exp-year`, `cc-csc`, `cc-name`, `cc-given-name`, `cc-family-name`, also after a `section-` or `billing` token;
  - no `autocomplete`, but names such as `cardNumber`, `card_number`, `cvc`, `security-code`, `expMonth`, `nameOnCard`;
  - month and year as `select`;
  - only a security code: found when it says `cc-csc`, or its name is a code and the page also says "card";
  - **not** card fields: a gift card or loyalty card number, a phone, a postcode, an order number, a 6-digit 2FA code;
  - hidden and disabled fields are left out, by the existing `isShown`.
  - Login side: a shop's form with a `type=password` security code gets no login mark, and sending it does not offer to save a password. A login form beside a card form on one page still works.
- [ ] **Step 2: Run** `npx playwright test card-fill save`. Expected: FAIL; the password offer for the security code shows the fault in 1.3.
- [ ] **Step 3: Implement.** `forms.js` leaves out every `isCardField`. The manifest loads `card-forms.js` first.
- [ ] **Step 4: Run** all extension tests. Expected: PASS. **Step 5: Commit** "Recognise card fields and keep them out of logins".

### Task 5: Fill a shop's own form

**Files:** Create `extension/checkout.js`. Modify `extension/{content,card-forms,fill,list,pages,worker,texts}.js`, `fake-native.js`. Test: `card-fill.spec.js`.

**Interfaces:** Produces:

```js
// card-forms.js. values: { number, cvv, cardholder, expires }, each optional.
async function fillCard(values);
// checkout.js: the documents with card fields in a tab now: [{ page, parts }].
export async function cardPages(tab);
// checkout.js: what `page` may have of the reply to `fillCard`.
export function partsFor(page, reply, { shop });
// pages.js: the page in the top frame, or null.
export async function topPage(tab);
```

  `open` takes `wants: "card"`. `list.js` shows for a card its name, then bank and `... 4242`, and "Expired".

- [ ] **Step 1: Write failing tests** on `card-shop.html`:
  - one mark, in the number field; with only a security code, there; the shortcut opens the list from any card field;
  - nothing is asked before the click; the list shows names, bank, last four and "Expired", with nothing selected; an empty vault says "No cards are saved in Vaultwerk.";
  - choosing sends `fillCard` with only the parts the page has, fills them and submits nothing;
  - expiry: one field gives `08/29`, or `08/2029` when its placeholder or length asks for it; `select` by value or text for `8`, `08`, `08 - August`, `29`, `2029`; a year that is not on offer leaves it alone;
  - given and family name: the last word is the family name;
  - a field that groups digits while typing ends with `4242 4242 4242 4242`; one with `maxlength=16` gets all 16;
  - the code alone: `parts` is `["cvv"]`; when none is stored, the list says "No security code is stored for this card.";
  - `cancelled`, `locked`, `expired` and `badRequest` show their texts, as for logins.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Values go over as for logins: the worker tells one document that something is ready, that document asks, and the worker compares the sender before it answers. They are dropped after `TAKE_MS`.
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** "Fill a card in a shop's own form".

### Task 6: Fill across payment frames

**Files:** Modify `extension/{checkout,content,fill,pages}.js`. Test pages `card-checkout.html` (the shop), `card-frame.html` (all fields), `card-part.html?part=number` (one field). Test: `card-fill.spec.js`.

- [ ] **Step 1: Write failing tests.** Shop `https://shop.test`, payment company `https://pay.test`, other `https://ads.test`:
  - one payment frame, and one frame for each field: all filled after one approval; `origin` is the shop and `payee` the frame;
  - the list is drawn in the shop's page beside the frame, is not cut off by it, and closes with Escape and with a click in the shop or in the frame;
  - the holder field in the shop's page is filled, while a number or code field there stays empty;
  - a frame of `ads.test` with card fields gets nothing, whatever it asks the worker for;
  - a frame added after the list opened, but before the approval, is filled;
  - the shop's page moves on during the approval: no value is handed over, also if the new page has the same address;
  - a sandboxed frame, and a frame whose parent is `http`, have no mark;
  - a page of the shop's process that forges `take` or `cardFields` messages gets no part of the card (`inContentScript`);
  - the login list still does not open in a frame of another origin.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** The worker reads the top page's document at the click and again before handing over. `cardPages` asks at the moment of the fill: it sends `tellCards` to the tab, and each script answers with its own message, whose sender counts. `partsFor` gives `number` and `cvv` only to an origin in `secretFrames`, `cardholder` and `expires` to those and to the top page. For a click in a frame, the script focuses the field first, so the top page finds the frame by its focus.
- [ ] **Step 4: Run** all extension tests. Expected: PASS. **Step 5: Commit** "Fill cards in the frames of payment companies".

### Task 7: Notice and save a card

**Files:** Create `extension/card-notice.js`. Modify `extension/{save,prompt,popup,worker,checkout,texts}.js`, `popup.html`, `manifest.json`. Test: `card-save.spec.js`.

**Interfaces:** `save.js` exports `offerCard(page, { number, expires, cardholder, cvv })`; `page` is the shop's. Offers gain `subject: "login" | "card"`. `promptView()` for a card: `{ id, phase, note, subject, host, name, expires, lastFour, hasCode }`.

- [ ] **Step 1: Write failing tests,** in the shop's own form, one frame, and one frame for each field:
  - a valid number typed by the user is offered once its field is gone for 3 seconds or its page has closed; a number with a wrong check digit, an emptied field, and values set by the page are not;
  - expiry, holder and code from the other frames of the same page are with it;
  - a card that Vaultwerk filled is not offered;
  - the prompt: "Save this card to Vaultwerk?", host, name (`Visa 4242`; also Mastercard, American Express, Discover, else `Card 4242`), expiry, and "Save the security code too", not ticked; without a typed code there is no tick box; no "Never here";
  - "Save" sends `saveCard`, with `cvv` only when ticked, and the name and expiry as edited; an expiry that can't be read keeps the prompt open and says "Enter the expiry as MM/YYYY.";
  - `changed`: "Update this card?", with "The stored security code is removed unless you save the new one.";
  - `same` shows nothing;
  - locked: "Unlock and save"; after 5 minutes "The card was not saved.";
  - a card and a password can wait together, and the limits of 3 for a site and 10 in all hold for both;
  - no storage area and no popup view ever holds the number or code.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** The content script opens a port and reports its fields after a trusted `input` or `change`, once the number is valid; the worker joins the ports of one top document. In `save.js` a table by `subject` gives the requests and texts, and the queue, phases and timers stay shared.
- [ ] **Step 4: Run** all extension tests. Expected: PASS. **Step 5: Commit** "Offer to save cards typed on a website".

### Task 8: The browser's own card saving, and the guide

**Files:** Modify `extension/{popup.html,popup.js}`, `SettingsPage.cpp`, `ProjectVaultWidget.cpp`, `docs/project-vault-browser-design.md`. Test: `connection.spec.js`, `TestCatalogWindow.cpp`.

- [ ] **Step 1: Write failing tests:** the switch "Stop the browser saving and filling cards" sets `chrome.privacy.services.autofillCreditCardEnabled` to `false`, gives it back when turned off, and is disabled with a reason when the browser or another extension decides; the two switches don't affect each other. The guide no longer says that cards are not moved, and `guideCards` names the four steps of the design.
- [ ] **Step 2: Run.** Expected: FAIL. **Step 3: Implement.** Use one function for both switches. The text on the Browser card and the warning about a shared Windows account name cards as well.
- [ ] **Step 4: Run.** Expected: PASS. **Step 5: Commit** "Let the user turn off the browser's card saving".

### Task 9: Security review and release

**Files:** Modify version files, `docs/project-vault-release.md`. Create `docs/releases/vaultwerk-v1.4.0.md`.

- [ ] **Step 1: Review** by `Senior SecOps Engineer`: who gets which part, forged messages from a page or frame, look-alike companies, races with a lock or a moving tab, what stays in memory, and the login path in foreign frames. Fix what is confirmed, tests first.
- [ ] **Step 2: Set version 1.4.0** and write the release notes: what is new, the fault with security codes in 1.3, the known companies, what is not filled, and that the browser must be restarted for the new extension.
- [ ] **Step 3: Run everything** on the committed code: the full C++ suite and all of `tests/extension`. Expected: exit 0, clipboard test skipped.
- [ ] **Step 4: Package and test** the setup as in 1.3, also over an installed 1.3.0 with the helper running, using a throwaway folder and vault.
- [ ] **Step 5: Commit** "Prepare 1.4.0".
- [ ] **Step 6: By hand with the owner:** Windows Hello; checkout pages of large shops and of software subscriptions, up to but not including the payment; a real renewal or purchase only if the owner wants to make one anyway. Cards are deleted at Google only after this. Signing, pushing and publishing wait for the owner.

## Differences from the design

Written while building tasks 1 to 8. Where the plan and the code left a choice, the one that is safest for the card was taken.

**Companies**

- **Shopify is not in the list.** No page of its own documentation names the domain of its card fields; only third parties do. A Shopify checkout therefore shows the warning for an unknown company, and can be filled after it.
- Adyen's documentation does not name the domain either. It is taken from the source code Adyen publishes.
- Another port is another party, and a company is known only on port 443.

**Filling**

- When no frame may have the number and the code, Vaultwerk does not send them at all.
- A card that the window changes while the approval is open gives "expired", and nothing is filled.
- The master password text also names the last four digits, the company and the warning.
- A card whose stored value can't be read is left out of the list.
- In a frame that has only a security code, that field has a mark too: the frame can't know that another one has the number.
- A field that only by its name is one for a card number is a user name when a password field stands beside it and nothing else of a card does: some banks let their customers sign in that way.
- After the approval the shop's page is filled last.
- When Vaultwerk is locked or quits while a card is handed over, the frames that are still to come get nothing. What a frame already has stays there.
- The approval says what each party can get. The name and the expiry are sent only when the shop's page or the payment company has card fields in the request, so that the text holds.
- A field is left out when it is almost transparent, out of reach to the right, cut to nothing by a shape or a box, or behind the page. The same holds for logins. Not found are: another part of the page laid over a field, text or borders in the colour of the page, filters and masks, a field with a shape around it that is not in view, and a field that is merely very far down. For these the approval's list of parts is the protection.
- A script that has taken over the process of a frame can bring up the card list without a click, as for logins in 1.3. It can't read the list, and nothing is filled without the approval, which names that frame's address.

**Saving**

- A card with its own password, the same last four digits and another expiry counts as a guess, as it can't be compared. `saveCard` counts with `checkCard`.
- Of several stored cards with the same number the one that expires last is updated. The stored name, bank and cardholder stay; a cardholder is added only when none is stored.
- An update is `busy` after any change the window made to the vault since before the PIN.
- When the guess limit is reached, a typed card can be tried again only after the next unlock.
- What was typed is kept in the worker's memory while the page is open, for at most 10 minutes after the last change, and then for the 5 minutes of the prompt. The parts are joined only within one page of the shop and one address of the payment company, or with the shop's own page.
- When a payment company draws its number frame again, the card is not offered until that field is gone too.
- A payment that was refused can still bring up the offer, as nobody can tell. A site that empties the number field and stays on the page brings up none.
