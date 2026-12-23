// SPDX-License-Identifier: GPL-3.0-only

const { test, expect, EXTENSION_ID } = require("./helpers.js");

const SITE = "https://www.example.test";
const RECORDS = [
  { name: "Work", username: "arnold@mail.test", address: "https://www.example.test/login", password: "made-up-work-1" },
  { name: "Personal", username: "duo@mail.test", address: "https://www.example.test", password: "made-up-home-2" },
  { name: "Old shop", username: "duo@mail.test", address: "https://shop.example.test", password: "made-up-shop-3" },
  { name: "Elsewhere", username: "nobody", address: "https://other.test", password: "made-up-other-4" },
];

const marks = (page) => page.locator("vaultwerk-mark");

// Clicks the mark in a field with the mouse: it is in a closed shadow root, out of reach for selectors.
async function clickMark(page, field) {
  const input = page.locator(field);
  await expect
    .poll(async () => {
      const box = await input.boundingBox();
      for (const mark of await marks(page).all()) {
        const at = await mark.boundingBox();
        if (at && at.x > box.x && at.x < box.x + box.width && at.y >= box.y - 4 && at.y < box.y + box.height) {
          await page.mouse.click(at.x + at.width / 2, at.y + at.height / 2);
          return true;
        }
      }
      return false;
    })
    .toBe(true);
}

async function listFrame(page) {
  await expect.poll(() => page.frames().some((frame) => frame.url().includes("/list.html"))).toBe(true);
  return page.frames().find((frame) => frame.url().includes("/list.html"));
}

async function openList(page, field = "#pass") {
  await clickMark(page, field);
  return listFrame(page);
}

const noList = (page) => expect.poll(() => page.locator("vaultwerk-list").count()).toBe(0);

// Runs code where the content script runs, as an attacker would who has taken over the page's process.
async function inContentScript(app, page, expression) {
  const session = await app.context.newCDPSession(page);
  const found = [];
  session.on("Runtime.executionContextCreated", ({ context }) => found.push(context));
  await session.send("Runtime.enable");
  const context = found.find(({ origin }) => origin === `chrome-extension://${EXTENSION_ID}`);
  const { result } = await session.send("Runtime.evaluate", {
    expression, contextId: context.id, awaitPromise: true, returnByValue: true,
  });
  await session.detach();
  return result.value;
}

test("the mark is on the fields of a login, and nothing is asked before it is clicked", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/login.html`);
  await expect(marks(page)).toHaveCount(2);
  await page.locator("#user").click();
  await page.keyboard.type("someone");
  expect(await browserApp.fake(() => fake.requests)).toEqual([]);
  await openList(page);
  await expect.poll(() => browserApp.sent("find")).toHaveLength(1);
  const [find] = await browserApp.sent("find");
  expect(find.origin).toBe(SITE);
});

test("a step with only a user name has the mark, a newsletter and a search do not", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/username.html`);
  await expect(marks(page)).toHaveCount(1);
  const list = await openList(page, "#user");
  await list.getByRole("button", { name: /Personal/ }).click();
  await expect(page.locator("#user")).toHaveValue("duo@mail.test");
  // The page has no use for the password, so it is not asked for.
  expect(await browserApp.sent("fill")).toHaveLength(0);
});

for (const name of ["signup", "change"]) {
  test(`no mark on the page ${name}.html`, async ({ browserApp }) => {
    await browserApp.start({ records: RECORDS });
    const page = await browserApp.page(`${SITE}/${name}.html`);
    await page.waitForTimeout(1000);
    await expect(marks(page)).toHaveCount(0);
  });
}

test("the list shows names, and the full host of a login of another host", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/login.html`);
  const list = await openList(page);
  await expect(list.getByRole("button")).toHaveText([
    "Personalduo@mail.test",
    "Workarnold@mail.test",
    "Old shopduo@mail.testSaved for shop.example.test",
  ]);
});

test("choosing a login fills it, and does not submit", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/login.html`);
  const list = await openList(page);
  await list.getByRole("button", { name: /Work/ }).click();
  await expect(page.locator("#pass")).toHaveValue("made-up-work-1");
  await expect(page.locator("#user")).toHaveValue("arnold@mail.test");
  await noList(page);
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => window.submits)).toBe(0);
  expect(await browserApp.sent("fill")).toHaveLength(1);
  expect(await browserApp.stored()).not.toMatch(/made-up|handle/);
});

for (const [form, what] of [
  ["text", "a password shown as text"],
  ["shadow", "a form in an open shadow root"],
  ["dialog", "a form in a modal dialog"],
  ["decoy", "a form with hidden decoys"],
  ["eye", "a field with the site's own button"],
  ["redraw", "a form that is drawn again from its own state"],
]) {
  test(`fills ${what}, also when it comes later`, async ({ browserApp }) => {
    await browserApp.start({ records: RECORDS });
    const page = await browserApp.page(`${SITE}/variants.html?form=${form}&after=700`);
    await expect(marks(page)).toHaveCount(2);
    const list = await openList(page);
    await list.getByRole("button", { name: /Work/ }).click();
    await expect(page.locator("#pass")).toHaveValue("made-up-work-1");
    await expect(page.locator("#user")).toHaveValue("arnold@mail.test");
    if (form === "decoy") {
      await expect(page.locator("#trap")).toHaveValue("");
      await expect(page.locator("#trap2")).toHaveValue("");
    }
    if (form === "redraw") {
      expect(await page.evaluate(() => window.state)).toEqual({ user: "arnold@mail.test", pass: "made-up-work-1" });
    }
  });
}

test("fills in a frame of the same site", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/frame.html?src=${SITE}/login.html`);
  const frame = page.frameLocator("iframe").first();
  await expect(frame.locator("vaultwerk-mark")).toHaveCount(2);
  const box = await frame.locator("vaultwerk-mark").last().boundingBox();
  await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
  const list = await listFrame(page);
  await list.getByRole("button", { name: /Work/ }).click();
  await expect(frame.locator("#pass")).toHaveValue("made-up-work-1");
});

for (const [what, query] of [
  ["from another site", `src=https://www.other.test/login.html`],
  ["of another site around the same one", `src=https://www.other.test/frame.html?src=${SITE}/login.html`],
  ["that is sandboxed", `src=${SITE}/login.html&sandbox=allow-scripts allow-forms`],
]) {
  test(`never fills in a frame ${what}`, async ({ browserApp }) => {
    await browserApp.start({ records: RECORDS });
    const page = await browserApp.page(`${SITE}/frame.html?${query}`);
    await expect.poll(() => page.frames().some((frame) => frame.url().includes("login.html"))).toBe(true);
    await page.waitForTimeout(1500);
    for (const frame of page.frames()) {
      expect(await frame.locator("vaultwerk-mark").count()).toBe(0);
    }
  });
}

test("the worker refuses a frame from another site even if its process lies", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/frame.html?src=https://www.other.test/login.html`);
  await expect.poll(() => page.frames().length).toBe(2);
  await page.waitForTimeout(500);
  const answer = await inContentScript(
    browserApp, page.frames()[1], `chrome.runtime.sendMessage({ type: "open", wants: "login", origin: "${SITE}" })`,
  );
  expect(answer?.list).toBeUndefined();
  expect(await browserApp.sent("find")).toHaveLength(0);
});

test("no mark on http", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page("http://www.example.test/login.html");
  await page.waitForTimeout(1000);
  await expect(marks(page)).toHaveCount(0);
});

test("a content script can neither read the token nor act as the popup or the list", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/login.html`);
  await expect(marks(page)).toHaveCount(2);
  const seen = await inContentScript(
    browserApp,
    page,
    `(async () => {
      const read = await chrome.storage.local.get(null).then((all) => JSON.stringify(all), () => "refused");
      const ports = [];
      for (const name of ["popup", "list"]) {
        ports.push(await new Promise((resolve) => {
          const port = chrome.runtime.connect({ name });
          port.onMessage.addListener(() => resolve("answered"));
          port.onDisconnect.addListener(() => resolve("closed"));
          port.postMessage({ do: "pair" });
        }));
      }
      const replies = [];
      for (const type of ["status", "launch", "unlock", "pair", "find", "fill", "save", "check", "never"]) {
        replies.push(await Promise.race([
          chrome.runtime.sendMessage({ type, origin: "${SITE}", tab: 1 }).catch(() => null),
          new Promise((resolve) => setTimeout(resolve, 200, null)),
        ]));
      }
      return { read, ports, replies: replies.filter(Boolean) };
    })()`,
  );
  expect(seen).toEqual({ read: "refused", ports: ["closed", "closed"], replies: [] });
  expect(await browserApp.fake(() => fake.requests)).toEqual([]);
});

test("the page can't open the list, read it, or read the password before it is filled", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS, approval: "wait" });
  const page = await browserApp.page(`${SITE}/login.html`);
  await expect(marks(page)).toHaveCount(2);
  // Clicks made by the page's script count for nothing.
  await page.evaluate(() => {
    for (const mark of document.querySelectorAll("vaultwerk-mark")) {
      mark.click();
      mark.dispatchEvent(new MouseEvent("click", { bubbles: true, composed: true }));
    }
  });
  await page.waitForTimeout(500);
  await expect(page.locator("vaultwerk-list")).toHaveCount(0);

  const list = await openList(page);
  await list.getByRole("button", { name: /Work/ }).click();
  await expect(list.getByRole("status")).toHaveText("Approve it in Vaultwerk.");
  const seen = await page.evaluate(async (id) => {
    const outer = [...document.querySelectorAll("vaultwerk-mark, vaultwerk-list")];
    const frames = Array.from({ length: window.length }, (_, i) => {
      try {
        return window[i].document.body.innerText;
      } catch (error) {
        return error.name;
      }
    });
    return {
      roots: outer.map((element) => element.shadowRoot),
      frames,
      text: document.documentElement.outerHTML,
      loaded: await fetch(`chrome-extension://${id}/list.html`).then(() => "read", () => "refused"),
      messages: window.messages,
      value: document.getElementById("pass").value,
      extension: typeof window.chrome?.runtime?.sendMessage,
    };
  }, EXTENSION_ID);
  expect(seen.roots.every((root) => root === null)).toBe(true);
  // The page does not even get a reference to the list's window.
  expect(seen.frames).toEqual([]);
  expect(seen.text).not.toMatch(/arnold@|Personal|made-up/);
  expect(seen).toMatchObject({ loaded: "refused", messages: [], value: "", extension: "undefined" });

  await browserApp.fake(() => fake.settle("ok"));
  await expect(page.locator("#pass")).toHaveValue("made-up-work-1");
});

test("the size of the list does not tell how many logins there are", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/login.html`);
  await openList(page);
  const some = await page.locator("vaultwerk-list").boundingBox();
  await page.goto("https://empty.test/login.html");
  const list = await openList(page);
  await expect(list.getByRole("status")).toHaveText("No logins are saved for this site.");
  const none = await page.locator("vaultwerk-list").boundingBox();
  expect([none.width, none.height]).toEqual([some.width, some.height]);
});

test("a list that the page covers can't be used", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/cover.html`);
  const list = await openList(page);
  const row = list.getByRole("button", { name: /Work/ });
  await expect(list.getByRole("status")).toHaveText("The page covers this list, so it can't be used here.");
  const box = await row.boundingBox();
  await page.mouse.click(box.x + 20, box.y + 10);
  await row.focus();
  await page.keyboard.press("Enter");
  await page.waitForTimeout(500);
  expect(await browserApp.sent("fill")).toHaveLength(0);
});

test("a tab that has gone to another site gets nothing", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS, approval: "wait" });
  const page = await browserApp.page(`${SITE}/login.html`);
  const list = await openList(page);
  await list.getByRole("button", { name: /Work/ }).click();
  await expect.poll(() => browserApp.sent("fill")).toHaveLength(1);
  await page.goto("https://www.other.test/login.html");
  await expect(marks(page)).toHaveCount(2);
  await browserApp.fake(() => fake.settle("ok"));
  await page.waitForTimeout(500);
  await expect(page.locator("#pass")).toHaveValue("");
  await expect(page.locator("#user")).toHaveValue("");
});

test("another page of the same site gets nothing either", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS, approval: "wait" });
  const page = await browserApp.page(`${SITE}/login.html`);
  const list = await openList(page);
  await list.getByRole("button", { name: /Work/ }).click();
  await expect.poll(() => browserApp.sent("fill")).toHaveLength(1);
  await page.reload();
  await expect(marks(page)).toHaveCount(2);
  await browserApp.fake(() => fake.settle("ok"));
  await page.waitForTimeout(500);
  await expect(page.locator("#pass")).toHaveValue("");
});

test("closing the list takes the choice back", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS, approval: "wait" });
  const page = await browserApp.page(`${SITE}/login.html`);
  const list = await openList(page);
  await list.getByRole("button", { name: /Work/ }).click();
  await expect.poll(() => browserApp.sent("fill")).toHaveLength(1);
  await page.mouse.click(600, 500);
  await noList(page);
  await browserApp.fake(() => fake.settle("ok"));
  await page.waitForTimeout(500);
  await expect(page.locator("#pass")).toHaveValue("");
});

test("a refused or late choice says why and lists the logins again", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS, approval: "cancelled" });
  const page = await browserApp.page(`${SITE}/login.html`);
  const list = await openList(page);
  await list.getByRole("button", { name: /Work/ }).click();
  await expect(list.getByRole("status")).toHaveText("Cancelled in Vaultwerk.");
  await browserApp.fake(() => {
    fake.approval = "ok";
    fake.handles.clear();
  });
  await list.getByRole("button", { name: /Work/ }).click();
  await expect(list.getByRole("status")).toHaveText("That took too long. Try again.");
  await list.getByRole("button", { name: /Work/ }).click();
  await expect(page.locator("#pass")).toHaveValue("made-up-work-1");
});

test("a locked vault can be unlocked from the list", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS, state: "locked" });
  const page = await browserApp.page(`${SITE}/login.html`);
  const list = await openList(page);
  await expect(list.getByRole("status")).toHaveText("Vaultwerk is locked.");
  await list.getByRole("button", { name: "Unlock Vaultwerk" }).click();
  await expect.poll(() => browserApp.sent("unlock")).toHaveLength(1);
  await browserApp.fake(() => fake.emit("unlocked"));
  await expect(list.getByRole("button")).toHaveCount(3);
  await browserApp.fake(() => fake.emit("locked"));
  await expect(list.getByRole("button")).toHaveText(["Unlock Vaultwerk"]);
});

test("Vaultwerk can be started from the list", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS, running: false });
  const page = await browserApp.page(`${SITE}/login.html`);
  const list = await openList(page);
  await list.getByRole("button", { name: "Start Vaultwerk" }).click();
  await expect(list.getByRole("button")).toHaveCount(3);
});

test("the list works with the keyboard, and the page's own keys are left alone", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/login.html`);
  await expect(marks(page)).toHaveCount(2);
  const before = await page.evaluate(() => document.body.getBoundingClientRect().toJSON());

  // The mark is no extra stop between the fields.
  await page.locator("#user").focus();
  await page.keyboard.press("Tab");
  await expect(page.locator("#pass")).toBeFocused();
  await page.keyboard.press("ArrowDown");
  expect(await page.evaluate(() => window.keys)).toEqual(["Tab", "ArrowDown"]);

  // What the shortcut does; the test can't press a key that belongs to the browser itself.
  await browserApp.fake(async () => {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    await fake.showList(tab);
  });
  const list = await listFrame(page);
  // Not toBeFocused(): in a frame of another process Chromium's hasFocus() stays false for Playwright.
  const focused = () => list.evaluate(() => document.activeElement.textContent);
  await expect.poll(focused).toContain("Personal");
  await page.keyboard.press("ArrowDown");
  await expect.poll(focused).toContain("Work");
  await page.keyboard.press("Escape");
  await noList(page);
  await expect(page.locator("#pass")).toBeFocused();
  expect(await page.evaluate(() => document.body.getBoundingClientRect().toJSON())).toEqual(before);
});

test("the popup says which keys show the logins", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const popup = await browserApp.openPopup();
  await expect(popup.locator("#shortcut")).toHaveText("In a login field, press Alt+Shift+V to see your logins.");
});

test("the page does not see the click on the mark", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/login.html`);
  await openList(page);
  expect(await page.evaluate(() => window.clicks)).toBe(0);
});

test("works on a page with a strict content policy", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/login.html?csp`);
  const list = await openList(page);
  await list.getByRole("button", { name: /Work/ }).click();
  await expect(page.locator("#pass")).toHaveValue("made-up-work-1");
});

test("vault text is shown as text", async ({ browserApp }) => {
  const name = "<img src=x onerror=alert(1)>";
  await browserApp.start({ records: [{ ...RECORDS[0], name }] });
  const page = await browserApp.page(`${SITE}/login.html`);
  const list = await openList(page);
  await expect(list.getByRole("button")).toContainText(name);
  await expect(list.locator("img")).toHaveCount(0);
});
