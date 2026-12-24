// SPDX-License-Identifier: GPL-3.0-only

const { test, expect, marks, listFrame, openList, noList, inContentScript } = require("./helpers.js");

const SHOP = "https://shop.test";
// Published test numbers.
const EVERYDAY = {
  name: "Everyday card", bank: "Example Bank", number: "4242424242424242", expires: "2029-08", cardholder: "Anna Maria Example",
  cvv: "123",
};
const TRAVEL = { name: "Travel card", bank: "Other Bank", number: "4012888888881881", expires: "2020-01", cardholder: "A Example" };
const CARDS = [TRAVEL, EVERYDAY];
const LOGIN = { name: "Shop login", username: "arnold@mail.test", address: SHOP, password: "made-up-shop-1" };

// --- Recognising the fields ---

// What findCard() makes of the page: each part with the data-part of its field, or null.
const FOUND = `(() => {
  const card = findCard();
  return card && Object.fromEntries(
    Object.entries(card).filter(([, field]) => field).map(([part, field]) => [part, field.dataset.part ?? "none"]));
})()`;

for (const [form, parts] of [
  ["hints", ["number", "cvv", "cardholder", "expires"]],
  ["split", ["number", "givenName", "familyName", "month", "year"]],
  ["sections", ["number", "cvv", "expires"]],
  ["names", ["number", "cvv", "cardholder", "month", "year"]],
  ["underscores", ["number", "cvv", "givenName", "familyName", "expires"]],
  ["selects", ["number", "month", "year"]],
  ["codeHint", ["cvv"]],
  ["codeName", ["cvv"]],
  ["codeWords", ["cvv"]],
]) {
  test(`card fields are recognised: ${form}`, async ({ browserApp }) => {
    await browserApp.start();
    const page = await browserApp.page(`${SHOP}/card-variants.html?form=${form}`);
    expect(await inContentScript(browserApp, page, FOUND)).toEqual(Object.fromEntries(parts.map((part) => [part, part])));
    // None of them is taken for a part of a login.
    expect(await inContentScript(browserApp, page, "findForms(document).length")).toBe(0);
  });
}

for (const form of ["gift", "loyalty", "others", "twoFactor", "codeWithoutCard", "hidden"]) {
  test(`these are not card fields: ${form}`, async ({ browserApp }) => {
    await browserApp.start();
    const page = await browserApp.page(`${SHOP}/card-variants.html?form=${form}`);
    expect(await inContentScript(browserApp, page, FOUND)).toBeNull();
    if (form !== "hidden") {
      expect(
        await inContentScript(browserApp, page, `[...document.querySelectorAll("input")].filter(isCardField).length`),
      ).toBe(0);
    }
  });
}

test("a security code in a password field is no login", async ({ browserApp }) => {
  await browserApp.start({ records: [LOGIN] });
  const page = await browserApp.page(`${SHOP}/card-shop.html`);
  expect(await inContentScript(browserApp, page, "findForms(document).length")).toBe(0);
});

test("a login beside a card form still works", async ({ browserApp }) => {
  await browserApp.start({ records: [LOGIN] });
  const page = await browserApp.page(`${SHOP}/card-shop.html?login`);
  await expect.poll(() => marks(page).count()).toBeGreaterThanOrEqual(2);
  const list = await openList(page);
  await list.getByRole("button", { name: /Shop login/ }).click();
  await expect(page.locator("#pass")).toHaveValue(LOGIN.password);
  await expect(page.locator("#user")).toHaveValue(LOGIN.username);
  await expect(page.locator("#cvv")).toHaveValue("");
  await expect(page.locator("#holder")).toHaveValue("");
});

// --- Filling a shop's own form ---

const row = (list, name) => list.getByRole("button", { name: new RegExp(name) });

// Opens the list from `field` and picks the everyday card.
async function fillFrom(page, field = "#number") {
  const list = await openList(page, field);
  await row(list, "Everyday card").click();
  return list;
}

test("the card number has the only mark, and nothing is asked before it is clicked", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS });
  const page = await browserApp.page(`${SHOP}/card-shop.html`);
  await expect(marks(page)).toHaveCount(1);
  await page.locator("#number").click();
  await page.keyboard.type("4");
  await page.waitForTimeout(500);
  expect(await browserApp.fake(() => fake.requests)).toEqual([]);
  const list = await openList(page, "#number");
  await expect(list.getByRole("button")).toHaveText([
    "Everyday cardExample Bank ... 4242",
    "Travel cardOther Bank ... 1881Expired",
  ]);
  await expect(list.getByRole("status")).toHaveText("Choose a card to fill.");
  expect(await list.evaluate(() => document.activeElement.id)).toBe("rows");
  const [asked] = await browserApp.sent("findCards");
  expect(asked).toMatchObject({ origin: SHOP, payee: SHOP });
  expect(await browserApp.sent("find")).toHaveLength(0);
});

test("choosing a card fills it, and does not submit", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS });
  const page = await browserApp.page(`${SHOP}/card-shop.html`);
  await fillFrom(page);
  await expect(page.locator("#holder")).toHaveValue(EVERYDAY.cardholder);
  await expect(page.locator("#number")).toHaveValue(EVERYDAY.number);
  await expect(page.locator("#expires")).toHaveValue("08/29");
  await expect(page.locator("#cvv")).toHaveValue(EVERYDAY.cvv);
  await noList(page);
  expect(await page.evaluate(() => window.submits)).toBe(0);
  const [sent] = await browserApp.sent("fillCard");
  expect(sent.parts.sort()).toEqual(["cardholder", "cvv", "expires", "number"]);
  expect(sent.frames).toEqual([SHOP]);
  expect(await browserApp.fake(() => fake.approvals)).toBe(1);
  expect(await browserApp.stored()).not.toContain(EVERYDAY.number);
});

test("only what the page has fields for is asked for", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS });
  const page = await browserApp.page(`${SHOP}/card-formats.html?form=max16`);
  await fillFrom(page);
  await expect(page.locator("#number")).toHaveValue(EVERYDAY.number);
  expect((await browserApp.sent("fillCard"))[0].parts).toEqual(["number"]);
});

test("the shortcut opens the list from any card field", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS });
  const page = await browserApp.page(`${SHOP}/card-shop.html`);
  await page.locator("#holder").focus();
  await browserApp.fake(async () => {
    const [tab] = await chrome.tabs.query({ active: true });
    fake.showList(tab);
  });
  const list = await listFrame(page);
  await row(list, "Everyday card").click();
  await expect(page.locator("#number")).toHaveValue(EVERYDAY.number);
});

test("an empty vault says so", async ({ browserApp }) => {
  await browserApp.start({ records: [LOGIN] });
  const page = await browserApp.page(`${SHOP}/card-shop.html`);
  const list = await openList(page, "#number");
  await expect(list.getByRole("status")).toHaveText("No cards are saved in Vaultwerk.");
  await expect(list.getByRole("button")).toHaveCount(0);
});

for (const [form, wanted, search = ""] of [
  ["plain", { expires: "08/29" }],
  ["placeholder", { expires: "08/2029" }],
  ["length", { expires: "08/2029" }],
  ["digits", { expires: "0829" }],
  ["native", { expires: "2029-08" }],
  ["numbers", { month: "8", year: "2029" }],
  ["padded", { month: "08", year: "2029" }],
  ["named", { month: "8", year: "29" }, "&year=29:29"],
  ["words", { month: "m8", year: "y29" }, "&year=y29:2029"],
  ["shifted", { month: "7", year: "2029" }],
  ["numbers", { month: "8", year: "" }, "&year=2031:2031"],
  ["texts", { month: "08", year: "2029" }],
  ["shortYear", { month: "08", year: "29" }],
  ["names", { given: "Anna Maria", family: "Example" }],
  ["max16", { number: "4242424242424242" }],
  ["grouping", { number: "4242 4242 4242 4242", expires: "08 / 29" }],
  ["redraw", { number: "4242424242424242", expires: "08/29", cvv: "123" }],
]) {
  test(`fills the fields the way the site wants them: ${form}${search}`, async ({ browserApp }) => {
    await browserApp.start({ cards: CARDS });
    const page = await browserApp.page(`${SHOP}/card-formats.html?form=${form}${search}`);
    await fillFrom(page);
    await noList(page);
    // The last one to be filled comes last, so that all is done once the first check has passed.
    for (const [id, value] of Object.entries(wanted).reverse()) {
      await expect(page.locator(`#${id}`)).toHaveValue(value);
    }
    expect(await page.evaluate(() => window.submits)).toBe(0);
  });
}

test("a page that asks only for the security code gets only that", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS });
  const page = await browserApp.page(`${SHOP}/card-formats.html?form=code`);
  await fillFrom(page, "#cvv");
  await expect(page.locator("#cvv")).toHaveValue(EVERYDAY.cvv);
  expect((await browserApp.sent("fillCard"))[0].parts).toEqual(["cvv"]);
});

test("a security code that is not stored is said to be missing", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS });
  const page = await browserApp.page(`${SHOP}/card-formats.html?form=code`);
  const list = await openList(page, "#cvv");
  await row(list, "Travel card").click();
  await expect(list.getByRole("status")).toHaveText("No security code is stored for this card.");
  await expect(list.getByRole("button")).toHaveCount(2);
  await expect(page.locator("#cvv")).toHaveValue("");
});

test("a refused or late card says why and lists the cards again", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS, approval: "cancelled" });
  const page = await browserApp.page(`${SHOP}/card-shop.html`);
  const list = await openList(page, "#number");
  await row(list, "Everyday card").click();
  await expect(list.getByRole("status")).toHaveText("Cancelled in Vaultwerk.");
  await browserApp.fake(() => {
    fake.approval = "ok";
    fake.handles.clear();
  });
  await row(list, "Everyday card").click();
  await expect(list.getByRole("status")).toHaveText("That took too long. Try again.");
  await expect(page.locator("#number")).toHaveValue("");
  await browserApp.fake(() => fake.emit("locked"));
  await expect(list.getByRole("status")).toHaveText("Vaultwerk is locked.");
  await browserApp.fake(() => fake.emit("unlocked"));
  await row(list, "Everyday card").click();
  await expect(page.locator("#number")).toHaveValue(EVERYDAY.number);
});

test("a lock while Vaultwerk asks fills nothing", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS, approval: "wait" });
  const page = await browserApp.page(`${SHOP}/card-shop.html`);
  const list = await openList(page, "#number");
  await row(list, "Everyday card").click();
  await expect(list.getByRole("status")).toHaveText("Approve it in Vaultwerk.");
  await browserApp.fake(() => fake.emit("locked"));
  await expect(list.getByRole("status")).toHaveText("Vaultwerk is locked.");
  await expect(page.locator("#number")).toHaveValue("");
});

test("an older Vaultwerk needs an update", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS, knowsCards: false });
  const page = await browserApp.page(`${SHOP}/card-shop.html`);
  const list = await openList(page, "#number");
  await expect(list.getByRole("status")).toContainText("Update Vaultwerk and the extension to the same version.");
});

test("another page of the shop gets nothing of a card approved for the first", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS, approval: "wait" });
  const page = await browserApp.page(`${SHOP}/card-shop.html`);
  const list = await openList(page, "#number");
  await row(list, "Everyday card").click();
  await expect.poll(() => browserApp.sent("fillCard")).toHaveLength(1);
  await page.reload();
  await browserApp.fake(() => fake.settle("ok"));
  await page.waitForTimeout(1500);
  await expect(page.locator("#number")).toHaveValue("");
});

test("a page can't take a card, or ask for more parts",async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS, approval: "wait" });
  const page = await browserApp.page(`${SHOP}/card-formats.html?form=max16`);
  const list = await openList(page, "#number");
  await row(list, "Everyday card").click();
  await expect.poll(() => browserApp.sent("fillCard")).toHaveLength(1);
  const taken = await inContentScript(browserApp, page, `(async () => {
    const answers = [];
    for (const type of ["takeCard", "take"]) {
      answers.push(await chrome.runtime.sendMessage({ type, list: location.hash }));
    }
    await chrome.runtime.sendMessage({ type: "cardFields", parts: ["pin", "number", { }] });
    await chrome.runtime.sendMessage({ type: "cardFields", parts: "pin" });
    return answers;
  })()`);
  expect(taken).toEqual([null, null]);
  await browserApp.fake(() => fake.settle("ok"));
  await expect(page.locator("#number")).toHaveValue(EVERYDAY.number);
  expect(await inContentScript(browserApp, page, `chrome.runtime.sendMessage({ type: "takeCard" })`)).toBeNull();
});
