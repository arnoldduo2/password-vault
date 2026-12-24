// SPDX-License-Identifier: GPL-3.0-only

const { test, expect, marks, openList, inContentScript } = require("./helpers.js");

const SHOP = "https://shop.test";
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
