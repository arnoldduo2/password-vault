// SPDX-License-Identifier: GPL-3.0-only

const { test, expect, marks, clickMark, listFrame, openList, noList, inContentScript } = require("./helpers.js");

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

for (const form of [
  "faint", "faintTogether", "farRight", "clipped", "clippedAround", "clippedBelow", "behind", "behindPanel", "behindBelow",
  "flat", "flatScroller", "leftOfScroller",
]) {
  test(`a field the user can't see does not count: ${form}`, async ({ browserApp }) => {
    await browserApp.start({ cards: CARDS });
    const page = await browserApp.page(`${SHOP}/card-variants.html?form=${form}`);
    expect(await inContentScript(browserApp, page, FOUND)).toEqual({ cvv: "cvv" });
    await fillFrom(page, "[data-part=cvv]");
    await expect(page.locator("[data-part=cvv]")).toHaveValue(EVERYDAY.cvv);
    await expect(page.locator("#trap")).toHaveValue("");
    expect((await browserApp.sent("fillCard"))[0].parts).toEqual(["cvv"]);
  });
}

for (const form of [
  "below", "scroller", "scrollerBelow", "sideways", "rounded", "roundedBelow", "panel", "faded", "labelled", "banner", "layered",
]) {
  test(`a field the user can get to counts: ${form}`, async ({ browserApp }) => {
    await browserApp.start();
    const page = await browserApp.page(`${SHOP}/card-variants.html?form=${form}`);
    expect(await inContentScript(browserApp, page, FOUND)).toEqual({ number: "number" });
    // The same once it was scrolled to, and with the page scrolled away from it.
    await page.locator("[data-part=number]").scrollIntoViewIfNeeded();
    expect(await inContentScript(browserApp, page, FOUND)).toEqual({ number: "number" });
    await page.evaluate(() => scrollTo(0, 0));
    expect(await inContentScript(browserApp, page, FOUND)).toEqual({ number: "number" });
  });
}

test("a field far to the right of a wide page counts while it is in view", async ({ browserApp }) => {
  await browserApp.start();
  const page = await browserApp.page(`${SHOP}/card-variants.html?form=wide`);
  expect(await inContentScript(browserApp, page, FOUND)).toBeNull();
  await page.locator("[data-part=number]").scrollIntoViewIfNeeded();
  expect(await inContentScript(browserApp, page, FOUND)).toEqual({ number: "number" });
});

for (const [what, style] of [
  ["slides in", "transform: translateX(3000px)"],
  ["fades in", "opacity: 0.01"],
]) {
  test(`the step of a form that ${what} gets its mark then`, async ({ browserApp }) => {
    await browserApp.start();
    const page = await browserApp.page(`${SHOP}/card-variants.html?form=below`);
    await page.evaluate((hidden) => {
      const form = document.querySelector("form");
      form.firstElementChild.remove();
      form.style.cssText = `${hidden}; transition: all 1.5s step-end`;
    }, style);
    await page.waitForTimeout(700);
    await expect(marks(page)).toHaveCount(0);
    await page.evaluate(() => {
      document.querySelector("form").style.transform = "none";
      document.querySelector("form").style.opacity = "1";
    });
    await expect(marks(page)).toHaveCount(1);
  });
}

for (const form of ["loginScroller", "loginBelow"]) {
  test(`a login the user has to scroll to is found: ${form}`, async ({ browserApp }) => {
    await browserApp.start();
    const page = await browserApp.page(`${SHOP}/card-variants.html?form=${form}`);
    expect(
      await inContentScript(browserApp, page, "findForms(document).map(({ username, password }) => [username.name, password.name])"),
    ).toEqual([["user", "pass"]]);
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

for (const form of ["bankLogin", "bankLoginLoose"]) {
  test(`a login with the number of a card is a login: ${form}`, async ({ browserApp }) => {
    await browserApp.start({ records: [LOGIN], cards: CARDS });
    const page = await browserApp.page(`${SHOP}/card-variants.html?form=${form}`);
    expect(await inContentScript(browserApp, page, FOUND)).toBeNull();
    const list = await openList(page, "#user");
    await list.getByRole("button", { name: /Shop login/ }).click();
    await expect(page.locator("#pass")).toHaveValue(LOGIN.password);
    await expect(page.locator("#user")).toHaveValue(LOGIN.username);
    expect(await browserApp.sent("findCards")).toHaveLength(0);
  });
}

for (const [form, parts] of [
  ["passwordCode", ["number", "cvv"]],
  ["hintedNumber", ["number"]],
  ["withExpiry", ["number", "expires"]],
]) {
  test(`a card form with a password field stays one: ${form}`, async ({ browserApp }) => {
    await browserApp.start();
    const page = await browserApp.page(`${SHOP}/card-variants.html?form=${form}`);
    expect(await inContentScript(browserApp, page, FOUND)).toEqual(Object.fromEntries(parts.map((part) => [part, part])));
    // The number is no user name.
    expect(await inContentScript(browserApp, page, "findForms(document).filter(({ username }) => username).length")).toBe(0);
  });
}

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

// --- Payment companies in frames ---

const PAY = "https://pay.test";
const ADS = "https://ads.test";
const ALL = `${PAY}/card-frame.html`;
const partOf = (origin, part) => `${origin}/card-part.html?part=${part}`;
const checkout = (frames, more = "") =>
  `${SHOP}/card-checkout.html?${frames.map((frame) => `frame=${encodeURIComponent(frame)}`).join("&")}${more}`;

async function frameAt(page, address) {
  await expect.poll(() => page.frames().some((frame) => frame.url() === address)).toBe(true);
  const frame = page.frames().find((one) => one.url() === address);
  await frame.locator("input").first().waitFor();
  return frame;
}

// Clicks the mark in a frame, and gives the list that opens in the shop's page.
async function openFrom(page, address, field = "#number") {
  const frame = await frameAt(page, address);
  await expect(marks(frame)).toHaveCount(1);
  // The browser sends a click in the first moment after the mark was drawn elsewhere, when the frame has its own process.
  await page.waitForTimeout(600);
  await clickMark(page, field, frame);
  return listFrame(page);
}

test("one payment frame is filled after one approval, and the shop's page only with the name", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS });
  const page = await browserApp.page(checkout([ALL], "&own"));
  const list = await openFrom(page, ALL);
  await row(list, "Everyday card").click();
  await expect(page.locator("#holder")).toHaveValue(EVERYDAY.cardholder);
  const frame = await frameAt(page, ALL);
  await expect(frame.locator("#number")).toHaveValue(EVERYDAY.number);
  await expect(frame.locator("#expires")).toHaveValue("08/29");
  await expect(frame.locator("#cvv")).toHaveValue(EVERYDAY.cvv);
  await expect(page.locator("#number")).toHaveValue("");
  await expect(page.locator("#cvv")).toHaveValue("");
  await noList(page);
  expect((await browserApp.sent("findCards"))[0]).toMatchObject({ origin: SHOP, payee: PAY });
  expect((await browserApp.sent("fillCard"))[0].frames.sort()).toEqual([PAY, SHOP]);
  expect(await browserApp.fake(() => fake.approvals)).toBe(1);
  expect(await page.evaluate(() => window.submits)).toBe(0);
});

test("a frame for each field is filled, also when one comes during the approval", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS, approval: "wait" });
  const [number, expires, cvv] = ["number", "expires", "cvv"].map((part) => partOf(PAY, part));
  const page = await browserApp.page(checkout([number, cvv]));
  const list = await openFrom(page, number);
  await page.evaluate((address) => addFrame(address), expires);
  await frameAt(page, expires);
  await row(list, "Everyday card").click();
  await expect.poll(() => browserApp.sent("fillCard")).toHaveLength(1);
  // The company replaces one while the user approves.
  const old = await frameAt(page, number);
  await page.evaluate(() => document.querySelector("iframe").remove());
  await expect.poll(() => old.isDetached()).toBe(true);
  await page.evaluate((address) => addFrame(address), number);
  await frameAt(page, number);
  await browserApp.fake(() => fake.settle("ok"));
  await expect((await frameAt(page, number)).locator("input")).toHaveValue(EVERYDAY.number);
  await expect((await frameAt(page, expires)).locator("input")).toHaveValue("08/29");
  await expect((await frameAt(page, cvv)).locator("input")).toHaveValue(EVERYDAY.cvv);
  await expect(page.locator("#holder")).toHaveValue(EVERYDAY.cardholder);
  expect(await browserApp.fake(() => fake.approvals)).toBe(1);
});

test("a lock during the hand-over keeps the rest of the card back", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS });
  const [number, cvv] = ["number", "cvv"].map((part) => partOf(PAY, part));
  const page = await browserApp.page(checkout([number, cvv]));
  const frames = [await frameAt(page, number), await frameAt(page, cvv)];
  // Each takes a while over what it gets, whichever is the first.
  for (const frame of frames) {
    await frame.evaluate(() => document.querySelector("input").addEventListener("input", () => {
      const end = Date.now() + 2500;
      while (Date.now() < end);
    }));
  }
  const list = await openFrom(page, number);
  await row(list, "Everyday card").click();
  await noList(page);
  await page.waitForTimeout(800);
  await browserApp.fake(() => fake.emit("locked"));
  await page.waitForTimeout(6000);
  const got = await Promise.all(frames.map((frame) => frame.locator("input").inputValue()));
  // The one that was being filled has its part.
  expect(got.filter(Boolean)).toHaveLength(1);
  await expect(page.locator("#holder")).toHaveValue("");
});

test("a card that waits for a document is given to no other sender", async ({ browserApp }) => {
  await browserApp.start({
    cards: CARDS,
    impostors: [{ tab: { id: 987654 } }, { frameId: 987654 }, { origin: ADS }, { documentId: "another" }],
  });
  const address = partOf(PAY, "number");
  const page = await browserApp.page(checkout([address]));
  const list = await openFrom(page, address);
  await row(list, "Everyday card").click();
  // The page itself still gets it.
  await expect((await frameAt(page, address)).locator("input")).toHaveValue(EVERYDAY.number);
  await expect(page.locator("#holder")).toHaveValue(EVERYDAY.cardholder);
  expect(await browserApp.fake(() => fake.taken)).toEqual(Array(8).fill(null));
});

test("the list is drawn in the shop's page below the frame, and closes again", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS });
  const number = partOf(PAY, "number");
  const cvv = partOf(PAY, "cvv");
  const page = await browserApp.page(checkout([cvv, number]));
  const list = await openFrom(page, number);
  await expect(list.getByRole("button")).toHaveCount(2);
  const box = await page.locator("vaultwerk-list").boundingBox();
  const frameBox = await page.locator("iframe").nth(1).boundingBox();
  expect(box.height).toBeGreaterThan(200);
  expect(Math.round(box.y)).toBe(Math.round(frameBox.y + frameBox.height + 4));
  expect(Math.round(box.x)).toBe(Math.round(frameBox.x));

  await page.keyboard.press("Escape");
  await noList(page);
  const frame = await frameAt(page, number);
  for (const close of [
    () => page.locator("h1").click(),
    () => frame.locator("input").click({ position: { x: 5, y: 5 } }),
    // Its own mark, once more.
    () => clickMark(page, "#number", frame),
    // Another frame of the checkout.
    async () => (await frameAt(page, cvv)).locator("input").click({ position: { x: 5, y: 5 } }),
  ]) {
    await openFrom(page, number);
    await close();
    await noList(page);
  }
  expect(await browserApp.sent("fillCard")).toHaveLength(0);
});

test("the shortcut works in a payment frame", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS });
  const expires = partOf(PAY, "expires");
  const number = partOf(PAY, "number");
  const page = await browserApp.page(checkout([number, expires]));
  await frameAt(page, number);
  await (await frameAt(page, expires)).locator("input").click();
  await browserApp.fake(async () => {
    const [tab] = await chrome.tabs.query({ active: true });
    fake.showList(tab);
  });
  const list = await listFrame(page);
  await row(list, "Everyday card").click();
  await expect((await frameAt(page, number)).locator("input")).toHaveValue(EVERYDAY.number);
});

test("a frame of the shop's own domain counts as the shop", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS });
  const own = "https://secure.shop.test/card-frame.html";
  const page = await browserApp.page(checkout([own]));
  const list = await openFrom(page, own);
  await row(list, "Everyday card").click();
  await expect((await frameAt(page, own)).locator("#number")).toHaveValue(EVERYDAY.number);
  expect((await browserApp.sent("findCards"))[0]).toMatchObject({ origin: SHOP, payee: "https://secure.shop.test" });
});

test("another frame gets no part of the card, whatever it asks for", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS, approval: "wait" });
  const other = `${ADS}/card-frame.html`;
  const page = await browserApp.page(checkout([ALL, other]));
  const ads = await frameAt(page, other);
  const list = await openFrom(page, ALL);
  await row(list, "Everyday card").click();
  await expect.poll(() => browserApp.sent("fillCard")).toHaveLength(1);
  // Its process says it has every part, and asks for them again and again.
  await inContentScript(browserApp, ads, `(() => {
    globalThis.taken = [];
    globalThis.asking = setInterval(async () => {
      chrome.runtime.sendMessage({ type: "cardFields", parts: ["number", "cvv", "cardholder", "expires"] });
      for (const type of ["takeCard", "take"]) {
        const values = await chrome.runtime.sendMessage({ type });
        if (values) taken.push(values);
      }
    }, 20);
  })()`);
  await browserApp.fake(() => fake.settle("ok"));
  await expect(page.locator("#holder")).toHaveValue(EVERYDAY.cardholder);
  await expect((await frameAt(page, ALL)).locator("#cvv")).toHaveValue(EVERYDAY.cvv);
  await page.waitForTimeout(500);
  expect(await inContentScript(browserApp, ads, "taken")).toEqual([]);
  for (const id of ["number", "expires", "cvv"]) {
    await expect(ads.locator(`#${id}`)).toHaveValue("");
  }
});

test("the shop's own process gets neither the number nor the code of a payment frame", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS, approval: "wait" });
  const page = await browserApp.page(checkout([ALL]));
  const list = await openFrom(page, ALL);
  await row(list, "Everyday card").click();
  await expect.poll(() => browserApp.sent("fillCard")).toHaveLength(1);
  await inContentScript(browserApp, page, `(() => {
    globalThis.taken = [];
    globalThis.asking = setInterval(async () => {
      chrome.runtime.sendMessage({ type: "cardFields", parts: ["number", "cvv", "cardholder", "expires"] });
      const values = await chrome.runtime.sendMessage({ type: "takeCard" });
      if (values) taken.push(values);
    }, 20);
  })()`);
  await browserApp.fake(() => fake.settle("ok"));
  await expect((await frameAt(page, ALL)).locator("#cvv")).toHaveValue(EVERYDAY.cvv);
  await page.waitForTimeout(500);
  for (const values of await inContentScript(browserApp, page, "taken")) {
    expect(Object.keys(values).sort()).toEqual(["cardholder", "expires"]);
  }
});

for (const [what, go] of [
  ["to the same address", (page) => page.reload()],
  ["to another shop", (page) => page.goto(checkout([ALL]).replace("shop.test", "other.test"))],
]) {
  test(`nothing is handed over once the shop's page has moved on ${what}`, async ({ browserApp }) => {
    await browserApp.start({ cards: CARDS, approval: "wait" });
    const page = await browserApp.page(checkout([ALL]));
    const list = await openFrom(page, ALL);
    await row(list, "Everyday card").click();
    await expect.poll(() => browserApp.sent("fillCard")).toHaveLength(1);
    await go(page);
    const frame = await frameAt(page, ALL);
    await browserApp.fake(() => fake.settle("ok"));
    await page.waitForTimeout(2000);
    await expect(frame.locator("#number")).toHaveValue("");
    await expect(page.locator("#holder")).toHaveValue("");
    // The approved one is used up.
    expect(await browserApp.fake(() => [...fake.handles.values()].map(({ card }) => card.name))).toEqual(["Travel card"]);
  });
}

for (const [what, address] of [
  ["a sandboxed frame", checkout([ALL], "&sandbox=allow-scripts")],
  ["a frame inside http", `http://plain.test/frame.html?src=${encodeURIComponent(ALL)}`],
]) {
  test(`no mark in ${what}`, async ({ browserApp }) => {
    await browserApp.start({ cards: CARDS });
    const page = await browserApp.page(address);
    const frame = await frameAt(page, ALL);
    await page.waitForTimeout(1500);
    await expect(marks(frame)).toHaveCount(0);
  });
}

test("a login in a frame of another site still has no list", async ({ browserApp }) => {
  await browserApp.start({ cards: CARDS, records: [{ ...LOGIN, address: PAY }] });
  const login = `${PAY}/login.html`;
  const page = await browserApp.page(checkout([ALL, login]));
  await frameAt(page, ALL);
  const frame = await frameAt(page, login);
  await page.waitForTimeout(1000);
  await expect(marks(frame)).toHaveCount(0);
  expect(await inContentScript(browserApp, frame, `chrome.runtime.sendMessage({ type: "open", wants: "login" })`)).toBeNull();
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
