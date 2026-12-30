// SPDX-License-Identifier: GPL-3.0-only

const { test, expect, clickMark, listFrame, marks, inContentScript } = require("./helpers.js");

const SHOP = "https://shop.test";
const HOST = "shop.test";
const PAY = "https://pay.test";
// Published test numbers.
const VISA = "4242424242424242";
const TYPED = { number: VISA, expires: "08/29", cvv: "123", holder: "A Dummy Holder" };
const STORED = { name: "Everyday card", bank: "Example Bank", number: VISA, expires: "2026-12", cardholder: "A Example", cvv: "999" };

const SAVE_TITLE = "Save this card to Vaultwerk?";
const UPDATE_TITLE = "Update this card?";

const button = (popup, name) => popup.getByRole("button", { name, exact: true });
const badge = (app) => app.fake(() => chrome.action.getBadgeText({}));
const saves = async (app) => (await app.sent("saveCard")).map(({ v, id, type, token, ...fields }) => fields);

async function start(app, address = "/card-shop.html", setup = {}) {
  await app.start(setup);
  return app.page(address.startsWith("https:") ? address : `${SHOP}${address}`);
}

async function type(place, values) {
  for (const [id, value] of Object.entries(values)) {
    await place.locator(`#${id}`).fill(value);
  }
}

const pay = (page) => page.getByRole("button", { name: "Pay" }).click();

// The prompt, after the toolbar popup has opened by itself.
async function prompt(app) {
  await expect.poll(() => app.toolbarPopup(), { timeout: 15_000 }).toMatch(/card/i);
  return app.openPopup();
}

async function expectNothing(app, page) {
  await page.waitForTimeout(7500);
  expect(await app.toolbarPopup()).toBeNull();
  expect(await badge(app)).toBe("");
  expect(await app.sent("saveCard")).toHaveLength(0);
}

async function frameAt(page, address) {
  await expect.poll(() => page.frames().some((frame) => frame.url() === address)).toBe(true);
  const frame = page.frames().find((one) => one.url() === address);
  await frame.locator("input").first().waitFor();
  return frame;
}

const checkout = (frames, more = "") =>
  `${SHOP}/card-checkout.html?${frames.map((frame) => `frame=${encodeURIComponent(frame)}`).join("&")}${more}`;

for (const [what, query] of [
  ["whose page has closed", ""],
  ["whose fields are gone", "?then=gone"],
]) {
  test(`a typed card ${what} is offered, and one click saves it without its code`, async ({ browserApp }) => {
    const page = await start(browserApp, `/card-shop.html${query}`);
    await type(page, TYPED);
    await pay(page);
    const popup = await prompt(browserApp);
    await expect(popup.getByRole("heading")).toHaveText(SAVE_TITLE);
    await expect(popup.locator("#site")).toHaveText(HOST);
    await expect(popup.getByLabel("Name", { exact: true })).toHaveValue("Visa 4242");
    await expect(popup.getByLabel("Expires")).toHaveValue("08/2029");
    await expect(popup.getByLabel("Save the security code too")).not.toBeChecked();
    await expect(button(popup, "Never here")).toBeHidden();
    await expect(popup.getByLabel("Username")).toBeHidden();
    expect(await popup.content()).not.toMatch(/4242424242424242|"123"|>123</);
    expect(await browserApp.stored()).not.toContain(VISA);
    await button(popup, "Save").click();
    await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
    expect(await saves(browserApp)).toEqual([
      { origin: SHOP, number: VISA, expires: "2029-08", cardholder: TYPED.holder, name: "Visa 4242" },
    ]);
    expect(await browserApp.stored()).not.toContain(VISA);
  });
}

test("the name, the expiry and the ticked code are saved as edited", async ({ browserApp }) => {
  const page = await start(browserApp);
  await type(page, TYPED);
  await pay(page);
  const popup = await prompt(browserApp);
  await popup.getByLabel("Name", { exact: true }).fill("Holiday card");
  await popup.getByLabel("Expires").fill("13/2029");
  await popup.getByLabel("Save the security code too").check();
  await button(popup, "Save").click();
  await expect(popup.locator("#note")).toHaveText("Enter the expiry as MM/YYYY.");
  expect(await saves(browserApp)).toEqual([]);
  await expect(popup.getByLabel("Name", { exact: true })).toHaveValue("Holiday card");
  await popup.getByLabel("Expires").fill("9/2030");
  await button(popup, "Save").click();
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
  expect(await saves(browserApp)).toEqual([
    { origin: SHOP, number: VISA, expires: "2030-09", cardholder: TYPED.holder, name: "Holiday card", cvv: "123" },
  ]);
});

for (const [number, name] of [
  ["5555444433331111", "Mastercard 1111"],
  ["378282246310005", "American Express 0005"],
  ["6011111111111117", "Discover 1117"],
  ["3530111333300000", "Card 0000"],
]) {
  test(`the name of a new card: ${name}`, async ({ browserApp }) => {
    const page = await start(browserApp);
    await type(page, { number });
    await pay(page);
    const popup = await prompt(browserApp);
    await expect(popup.getByLabel("Name", { exact: true })).toHaveValue(name);
    // No code was typed, so there is none to save.
    await expect(popup.getByLabel("Save the security code too")).toBeHidden();
  });
}

test("a number with a wrong check digit is not offered", async ({ browserApp }) => {
  const page = await start(browserApp);
  await type(page, { ...TYPED, number: "4242424242424241" });
  await pay(page);
  await expectNothing(browserApp, page);
  expect(await browserApp.sent("checkCard")).toHaveLength(0);
});

test("a number the user has taken out again is not offered", async ({ browserApp }) => {
  const page = await start(browserApp);
  await type(page, TYPED);
  await type(page, { number: "" });
  await pay(page);
  await expectNothing(browserApp, page);
});

test("a form the site empties after use is not offered", async ({ browserApp }) => {
  const page = await start(browserApp, "/card-shop.html?then=empty");
  await type(page, TYPED);
  await pay(page);
  await page.waitForTimeout(1500);
  await page.goto(`${SHOP}/plain.html`);
  await expectNothing(browserApp, page);
});

test("a number the page has put in itself is not offered", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.evaluate((number) => {
    const input = document.getElementById("number");
    input.value = number;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }, VISA);
  await type(page, { cvv: "123" });
  await pay(page);
  await expectNothing(browserApp, page);
});

test("a card that is still in its field is not offered", async ({ browserApp }) => {
  const page = await start(browserApp);
  await type(page, TYPED);
  await expectNothing(browserApp, page);
});

test("a card that Vaultwerk filled is not offered", async ({ browserApp }) => {
  const page = await start(browserApp, "/card-shop.html", { cards: [STORED] });
  await clickMark(page, "#number");
  const list = await listFrame(page);
  await list.getByRole("button", { name: /Everyday card/ }).click();
  await expect(page.locator("#holder")).toHaveValue(STORED.cardholder);
  await type(page, { cvv: "123" });
  await pay(page);
  await expectNothing(browserApp, page);
  expect(await browserApp.sent("checkCard")).toHaveLength(0);
});

test("a card of one payment frame is offered for the shop", async ({ browserApp }) => {
  const all = `${PAY}/card-frame.html`;
  const page = await start(browserApp, checkout([all], "&then=gone"));
  const frame = await frameAt(page, all);
  await type(frame, { number: VISA, expires: "08/29", cvv: "123" });
  await type(page, { holder: TYPED.holder });
  await pay(page);
  const popup = await prompt(browserApp);
  await expect(popup.locator("#site")).toHaveText(HOST);
  await popup.getByLabel("Save the security code too").check();
  await button(popup, "Save").click();
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
  expect(await saves(browserApp)).toEqual([
    { origin: SHOP, number: VISA, expires: "2029-08", cardholder: TYPED.holder, name: "Visa 4242", cvv: "123" },
  ]);
});

test("the parts of a card are joined from a frame for each field", async ({ browserApp }) => {
  const parts = ["number", "expires", "cvv"];
  const other = "https://ads.test/card-part.html?part=cvv";
  const frames = parts.map((part) => `${PAY}/card-part.html?part=${part}`);
  const page = await start(browserApp, checkout([...frames, other], "&then=load"));
  for (const [index, part] of parts.entries()) {
    await type(await frameAt(page, frames[index]), { [part]: TYPED[part] });
  }
  await type(page, { holder: TYPED.holder });
  // Of a third party, so it is no part of this card.
  await type(await frameAt(page, other), { cvv: "777" });
  await pay(page);
  const popup = await prompt(browserApp);
  await popup.getByLabel("Save the security code too").check();
  await button(popup, "Save").click();
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
  expect(await saves(browserApp)).toEqual([
    { origin: SHOP, number: VISA, expires: "2029-08", cardholder: TYPED.holder, name: "Visa 4242", cvv: "123" },
  ]);
});

test("a frame that is only drawn again does not bring up the offer yet", async ({ browserApp }) => {
  const number = `${PAY}/card-part.html?part=number`;
  const page = await start(browserApp, checkout([number], "&then=gone"));
  const old = await frameAt(page, number);
  await type(old, { number: VISA });
  // No company takes a field away in the very moment the user types in it.
  await page.waitForTimeout(500);
  await page.evaluate(() => document.querySelector("iframe").remove());
  await expect.poll(() => old.isDetached()).toBe(true);
  await page.evaluate((address) => addFrame(address), number);
  await frameAt(page, number);
  await expectNothing(browserApp, page);
  await pay(page);
  await expect((await prompt(browserApp)).getByRole("heading")).toHaveText(SAVE_TITLE);
});

test("a stored card with another expiry is updated", async ({ browserApp }) => {
  const page = await start(browserApp, "/card-shop.html", { cards: [STORED] });
  await type(page, TYPED);
  await pay(page);
  const popup = await prompt(browserApp);
  await expect(popup.getByRole("heading")).toHaveText(UPDATE_TITLE);
  await expect(popup.locator("#note")).toHaveText("The stored security code is removed unless you save the new one.");
  await expect(popup.getByLabel("Name", { exact: true })).toBeHidden();
  await button(popup, "Update card").click();
  await expect(popup.locator("#note")).toHaveText("Card updated in Vaultwerk.");
  const [saved] = await saves(browserApp);
  expect(saved.expires).toBe("2029-08");
  expect(saved.cvv).toBeUndefined();
});

test("a cancelled update can be tried again", async ({ browserApp }) => {
  const page = await start(browserApp, "/card-shop.html", { cards: [STORED], approval: "cancelled" });
  await type(page, TYPED);
  await pay(page);
  const popup = await prompt(browserApp);
  await popup.getByLabel("Save the security code too").check();
  await button(popup, "Update card").click();
  await expect(popup.locator("#note")).toHaveText("Cancelled in Vaultwerk.");
  await expect(popup.getByLabel("Save the security code too")).toBeChecked();
  await browserApp.fake(() => (fake.approval = "ok"));
  await button(popup, "Update card").click();
  await expect(popup.locator("#note")).toHaveText("Card updated in Vaultwerk.");
  expect((await saves(browserApp)).map(({ cvv }) => cvv)).toEqual(["123", "123"]);
});

test("a card that is stored already is not offered", async ({ browserApp }) => {
  const page = await start(browserApp, "/card-shop.html", { cards: [{ ...STORED, expires: "2029-08" }] });
  await type(page, TYPED);
  await pay(page);
  await expectNothing(browserApp, page);
  expect(await browserApp.sent("checkCard")).toHaveLength(1);
});

test("with a locked vault the card is saved after the unlock", async ({ browserApp }) => {
  const page = await start(browserApp, "/card-shop.html", { state: "locked" });
  await type(page, TYPED);
  await pay(page);
  const popup = await prompt(browserApp);
  await expect(popup.getByRole("heading")).toHaveText(SAVE_TITLE);
  await expect(popup.locator("#note")).toHaveText("Vaultwerk is locked.");
  await popup.getByLabel("Name", { exact: true }).fill("Holiday card");
  await popup.getByLabel("Save the security code too").check();
  await button(popup, "Unlock and save").click();
  await expect(popup.locator("#note")).toHaveText("Unlock Vaultwerk. The card is saved after that.");
  await browserApp.fake(() => fake.emit("unlocked"));
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
  expect((await saves(browserApp))[0]).toMatchObject({ name: "Holiday card", cvv: "123" });
});

test("a card nobody answers for is gone after 5 minutes", async ({ browserApp }) => {
  const page = await start(browserApp, "/card-shop.html", { state: "locked", clock: true });
  await type(page, TYPED);
  await pay(page);
  await expect(page.getByRole("heading")).toHaveText("Welcome");
  await expect
    .poll(async () => {
      await browserApp.fake(() => fake.advance(1000));
      return badge(browserApp);
    })
    .toBe("1");
  const popup = await prompt(browserApp);
  await browserApp.fake(() => fake.advance(301_000));
  await expect(popup.locator("#note")).toHaveText("The card was not saved.");
  await browserApp.fake(() => fake.emit("unlocked"));
  await page.waitForTimeout(500);
  expect(await browserApp.sent("saveCard")).toHaveLength(0);
});

test("a card and a password wait together, and the limits hold for both", async ({ browserApp }) => {
  const page = await start(browserApp, "/card-shop.html?login&then=gone", { state: "locked" });
  await page.locator("#user").fill("arnold@mail.test");
  await page.locator("#pass").fill("made-up-typed-9");
  await page.getByRole("button", { name: "Sign in" }).click();
  // Each is offered some seconds after its form is gone, so sent together either could be the first.
  await expect.poll(() => badge(browserApp), { timeout: 15_000 }).toBe("1");
  await type(page, TYPED);
  await pay(page);
  await expect.poll(() => badge(browserApp), { timeout: 15_000 }).toBe("2");
  for (const [number, count] of [["4012888888881881", "3"], ["4111111111111111", "4"]]) {
    await page.goto(`${SHOP}/card-shop.html?then=gone`);
    await type(page, { number });
    await pay(page);
    // The fourth of one site only says that it was not saved.
    await expect.poll(() => badge(browserApp), { timeout: 15_000 }).toBe(count);
  }
  const popup = await browserApp.openPopup();
  await expect(popup.getByRole("heading")).toHaveText("Save this password to Vaultwerk?");
  const notes = [];
  for (let i = 0; i < 4; ++i) {
    notes.push(await popup.locator("#prompt").innerText());
    const close = button(popup, i < 3 ? "Not now" : "Close");
    await expect(close).toBeEnabled();
    await close.click();
    await expect.poll(() => badge(browserApp)).toBe(i < 3 ? String(3 - i) : "");
  }
  expect(notes[3]).toContain("The card was not saved.");
});

test("after too many wrong guesses the prompt says why", async ({ browserApp }) => {
  const page = await start(browserApp, "/card-shop.html", { cards: [STORED] });
  await browserApp.fake(() => fake.guesses.set(fake.cards[0], 5));
  await type(page, TYPED);
  await pay(page);
  const popup = await prompt(browserApp);
  await expect(popup.locator("#note")).toHaveText(
    "Vaultwerk no longer compares cards with the same last four digits until the next unlock.",
  );
});

test("another code is served, but not over and over", async ({ browserApp }) => {
  const stored = { ...STORED, expires: "2029-08", cvv: "999" };
  const page = await start(browserApp, "/card-shop.html", { cards: [stored], approval: "cancelled" });
  await type(page, { ...TYPED, expires: "09/29" });
  await pay(page);
  const popup = await prompt(browserApp);
  await popup.getByLabel("Save the security code too").check();
  for (let i = 1; i <= 5; ++i) {
    await button(popup, "Update card").click();
    await expect.poll(() => saves(browserApp)).toHaveLength(i);
    await expect(popup.locator("#note")).toHaveText("Cancelled in Vaultwerk.");
  }
  await button(popup, "Update card").click();
  await expect(popup.locator("#note")).toHaveText(
    "Vaultwerk no longer compares cards with the same last four digits until the next unlock.",
  );
  // A check asks nobody, so it never has the code.
  for (const asked of await browserApp.sent("checkCard")) {
    expect(asked.cvv).toBeUndefined();
  }
});

test("a page can't have a card saved, or make up more than a card", async ({ browserApp }) => {
  const page = await start(browserApp);
  await expect(marks(page)).toHaveCount(1);
  await inContentScript(browserApp, page, `(() => {
    const port = chrome.runtime.connect({ name: "card" });
    port.postMessage({ number: "1234", expires: {}, cardholder: 5, cvv: "x".repeat(5000), gone: true });
    port.postMessage(null);
    port.postMessage({ gone: true });
    port.disconnect();
  })()`);
  await expectNothing(browserApp, page);
  expect(await browserApp.sent("checkCard")).toHaveLength(0);
});
