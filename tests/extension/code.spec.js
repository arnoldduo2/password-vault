// SPDX-License-Identifier: GPL-3.0-only

const { test, expect, marks, listFrame, openList, noList, inContentScript } = require("./helpers.js");

const SITE = "https://www.example.test";
const WORK = {
  name: "Work", username: "arnold@mail.test", address: SITE, password: "made-up-work-1", code: "042195",
};
const HOME = { name: "Personal", username: "duo@mail.test", address: SITE, password: "made-up-home-2" };
const SHOP = {
  name: "Old shop", username: "duo@mail.test", address: "https://shop.example.test", password: "made-up-3", code: "731206",
};
const RECORDS = [WORK, HOME, SHOP];

const approvals = (app) => app.fake(() => fake.approvals);

async function fillLogin(app, page, name = /Work/) {
  await page.goto(`${SITE}/login.html`);
  const list = await openList(page);
  await list.getByRole("button", { name }).click();
  await expect(page.locator("#pass")).toHaveValue(/made-up/);
}

for (const [form, what] of [
  ["hint", "autocomplete says so"],
  ["six", "it is the one field for 6 digits"],
  ["pattern", "its pattern is 6 digits"],
]) {
  test(`a field for a code is recognised when ${what}`, async ({ browserApp }) => {
    await browserApp.start({ records: RECORDS });
    const page = await browserApp.page(`${SITE}/code.html?form=${form}`);
    await expect(marks(page)).toHaveCount(1);
    const list = await openList(page, "#code");
    await list.getByRole("button", { name: /Work/ }).click();
    await expect(page.locator("#code")).toHaveValue("042195");
  });
}

for (const [form, what] of [["zip", "a postal code"], ["two", "one of several short numbers"]]) {
  test(`${what} is not a field for a code`, async ({ browserApp }) => {
    await browserApp.start({ records: RECORDS });
    const page = await browserApp.page(`${SITE}/code.html?form=${form}`);
    await page.waitForTimeout(1000);
    await expect(marks(page)).toHaveCount(0);
  });
}

test("after a fill the code of that login is filled without another approval", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page("about:blank");
  await fillLogin(browserApp, page);
  expect(await approvals(browserApp)).toBe(1);
  await page.goto(`${SITE}/code.html`);
  const list = await openList(page, "#code");
  await expect(list.getByRole("status")).toHaveText("Choose a login to fill its 2FA code.");
  // Only the one it is for. Nothing is filled before the user's choice.
  await expect(list.getByRole("button")).toHaveText(["Workarnold@mail.test"]);
  expect(await browserApp.sent("code")).toHaveLength(0);
  await list.getByRole("button", { name: /Work/ }).click();
  await expect(page.locator("#code")).toHaveValue("042195");
  await noList(page);
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => window.submits)).toBe(0);
  expect(await approvals(browserApp)).toBe(1);
  expect(await browserApp.sent("find")).toHaveLength(1);
  const [request] = await browserApp.sent("code");
  expect(request).toMatchObject({ origin: SITE, tab: (await browserApp.sent("find"))[0].tab });
  expect(await browserApp.stored()).not.toMatch(/made-up|handle|042195/);

  // The next one is approved on its own.
  const again = await openList(page, "#code");
  await expect(again.getByRole("button")).toHaveText([
    "Workarnold@mail.test", "Old shopduo@mail.testSaved for shop.example.test",
  ]);
  await again.getByRole("button", { name: /Work/ }).click();
  await expect.poll(() => approvals(browserApp)).toBe(2);
});

test("a code in the same form as the password", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/code.html?form=login`);
  await expect(marks(page)).toHaveCount(3);
  let list = await openList(page);
  await list.getByRole("button", { name: /Work/ }).click();
  await expect(page.locator("#pass")).toHaveValue("made-up-work-1");
  await expect(page.locator("#code")).toHaveValue("");
  list = await openList(page, "#code");
  await list.getByRole("button", { name: /Work/ }).click();
  await expect(page.locator("#code")).toHaveValue("042195");
  await expect(page.locator("#pass")).toHaveValue("made-up-work-1");
  expect(await approvals(browserApp)).toBe(1);
});

test("a minute after the fill the code needs its own approval", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS, clock: true });
  const page = await browserApp.page("about:blank");
  await fillLogin(browserApp, page);
  await page.goto(`${SITE}/code.html`);
  await browserApp.fake(() => {
    fake.approval = "wait";
    return fake.advance(61_000);
  });
  const list = await openList(page, "#code");
  await list.getByRole("button", { name: /Work/ }).click();
  await expect(list.getByRole("status")).toHaveText("Approve it in Vaultwerk.");
  await expect(page.locator("#code")).toHaveValue("");
  await browserApp.fake(() => fake.settle("ok"));
  // The handover to the page waits for no timer.
  await expect(page.locator("#code")).toHaveValue("042195");
});

for (const [what, address, change] of [
  ["on another host", "https://shop.example.test/code.html", () => {}],
  ["after a lock", `${SITE}/code.html`, () => {
    fake.emit("locked");
    fake.emit("unlocked");
  }],
]) {
  test(`${what} the fill before does not count for the code`, async ({ browserApp }) => {
    await browserApp.start({ records: RECORDS });
    const page = await browserApp.page("about:blank");
    await fillLogin(browserApp, page);
    await browserApp.fake(change);
    await page.goto(address);
    const list = await openList(page, "#code");
    await expect(list.getByRole("button")).toHaveCount(2);
    await list.getByRole("button", { name: /Work/ }).click();
    await expect(page.locator("#code")).toHaveValue("042195");
    expect(await approvals(browserApp)).toBe(2);
  });
}

test("in another tab the fill before does not count for the code", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  await fillLogin(browserApp, await browserApp.page("about:blank"));
  const other = await browserApp.context.newPage();
  await other.goto(`${SITE}/code.html`);
  const list = await openList(other, "#code");
  await expect(list.getByRole("button")).toHaveCount(2);
});

test("says when there is no code for the site", async ({ browserApp }) => {
  await browserApp.start({ records: [HOME] });
  const page = await browserApp.page(`${SITE}/code.html`);
  const list = await openList(page, "#code");
  await expect(list.getByRole("status")).toHaveText("No 2FA code is saved for this site.");
});

test("a code that comes after the page has changed is dropped", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS, approval: "wait" });
  const page = await browserApp.page(`${SITE}/code.html`);
  const list = await openList(page, "#code");
  await list.getByRole("button", { name: /Work/ }).click();
  await expect.poll(() => browserApp.sent("code")).toHaveLength(1);
  await page.reload();
  await expect(marks(page)).toHaveCount(1);
  await browserApp.fake(() => fake.settle("ok"));
  await page.waitForTimeout(500);
  await expect(page.locator("#code")).toHaveValue("");
});

test("a submitted code is not taken for a login", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/code.html`);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  // The test pages have no icon, which the browser reports as well.
  page.on("console", (message) =>
    message.type() === "error" && !message.text().startsWith("Failed to load resource") && errors.push(message.text()));
  await page.locator("#code").fill("042195");
  await page.locator("#code").press("Enter");
  await expect(page.getByRole("heading")).toHaveText("Welcome");
  await page.waitForTimeout(3500);
  expect(await browserApp.sent("check")).toHaveLength(0);
  expect(errors).toEqual([]);
});

test("a sign-up gets a strong password in both fields, and it is offered for saving", async ({ browserApp }) => {
  await browserApp.start();
  const page = await browserApp.page(`${SITE}/signup.html`);
  await expect(marks(page)).toHaveCount(1);
  await page.locator("#user").fill("arnold@mail.test");
  const list = await openList(page);
  await expect(list.getByRole("button")).toHaveText(["Use a strong password"]);
  // It does not exist before the user has chosen it.
  expect(await browserApp.fake(() => fake.requests)).toEqual([]);
  await list.getByRole("button", { name: "Use a strong password" }).click();
  const made = await browserApp.fake(async () => {
    while (fake.generated.length === 0) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    return fake.generated[0];
  });
  await expect(page.locator("#pass")).toHaveValue(made);
  await expect(page.locator("#again")).toHaveValue(made);
  await expect(page.locator("#user")).toHaveValue("arnold@mail.test");
  await noList(page);
  expect(await browserApp.sent("check")).toHaveLength(0);

  await page.getByRole("button", { name: "Create account" }).click();
  await expect.poll(() => browserApp.toolbarPopup(), { timeout: 15_000 }).toMatch(/Save this password/);
  const popup = await browserApp.openPopup();
  await popup.getByRole("button", { name: "Save", exact: true }).click();
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
  expect(await browserApp.sent("save")).toMatchObject([{ username: "arnold@mail.test", password: made }]);
  expect(await browserApp.stored()).not.toContain(made);
});

for (const [form, what] of [
  ["split", "six fields for one digit"],
  ["dots", "six fields that hide their digit"],
  ["first", "a first field that also takes the whole code"],
]) {
  test(`a code is spread over ${what}`, async ({ browserApp }) => {
    await browserApp.start({ records: RECORDS });
    const page = await browserApp.page(`${SITE}/code.html?form=${form}`);
    // One mark, beside the last field.
    await expect(marks(page)).toHaveCount(1);
    await expect(marks(page)).toBeVisible();
    const last = await page.locator(".box").last().boundingBox();
    const mark = await marks(page).boundingBox();
    expect(mark.x).toBeGreaterThanOrEqual(last.x + last.width);
    await page.mouse.click(mark.x + mark.width / 2, mark.y + mark.height / 2);
    const list = await listFrame(page);
    await list.getByRole("button", { name: /Work/ }).click();
    const values = () => page.locator(".box").evaluateAll((boxes) => boxes.map(({ value }) => value));
    await expect.poll(values).toEqual(["0", "4", "2", "1", "9", "5"]);
    expect(await page.evaluate(() => window.submits)).toBe(0);
  });
}

test("the shortcut works in any field of a split code", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/code.html?form=split`);
  await expect(marks(page)).toHaveCount(1);
  await page.locator(".box").nth(3).focus();
  await browserApp.fake(async () => {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    await fake.showList(tab);
  });
  await expect((await listFrame(page)).getByRole("button")).toHaveCount(2);
});

test("a few fields for one letter are not taken for a code", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/code.html?form=initials`);
  await page.waitForTimeout(1000);
  await expect(marks(page)).toHaveCount(0);
});

test("a strong password keeps to the length the site takes", async ({ browserApp }) => {
  await browserApp.start();
  const page = await browserApp.page(`${SITE}/signup.html?max=14`);
  const list = await openList(page);
  await list.getByRole("button", { name: "Use a strong password" }).click();
  await expect(page.locator("#pass")).toHaveValue(/^.{14}$/);
  expect((await browserApp.sent("generate")).map(({ maxLength }) => maxLength)).toEqual([14]);
});

test("a site that takes only short passwords is told so, without a weak one", async ({ browserApp }) => {
  await browserApp.start();
  const page = await browserApp.page(`${SITE}/signup.html?max=10`);
  const list = await openList(page);
  await list.getByRole("button", { name: "Use a strong password" }).click();
  await expect(list.getByRole("status")).toHaveText(
    "This site takes only short passwords, so Vaultwerk can't make a strong one. Choose one yourself.",
  );
  await expect(list.getByRole("button")).toHaveCount(0);
  await expect(page.locator("#pass")).toHaveValue("");
});

test("no length is sent for a field without one", async ({ browserApp }) => {
  await browserApp.start();
  const page = await browserApp.page(`${SITE}/signup.html`);
  const list = await openList(page);
  await list.getByRole("button", { name: "Use a strong password" }).click();
  await expect(page.locator("#pass")).toHaveValue(/made-up/);
  expect(await browserApp.fake(() => "maxLength" in fake.sent("generate")[0])).toBe(false);
});

const badge = (app) => app.fake(() => chrome.action.getBadgeText({}));

async function useStrongPassword(page, address) {
  await page.goto(address);
  await page.locator("#user").fill("arnold@mail.test");
  const list = await openList(page);
  await list.getByRole("button", { name: "Use a strong password" }).click();
  await expect(page.locator("#again")).toHaveValue(/made-up/);
}

test("a made password waits from the moment it is filled, also when the sign-up is refused", async ({ browserApp }) => {
  await browserApp.start();
  const page = await browserApp.page("about:blank");
  await useStrongPassword(page, `${SITE}/signup.html?to=/signup.html`);
  expect(await badge(browserApp)).toBe("1");
  expect(await browserApp.toolbarPopup()).toBeNull();
  await page.getByRole("button", { name: "Create account" }).click();
  await page.waitForTimeout(6000);
  expect(await badge(browserApp)).toBe("1");
  // Nothing was asked: Vaultwerk counts its answers.
  expect(await browserApp.sent("check")).toHaveLength(0);
  const popup = await browserApp.openPopup();
  await expect(popup.getByLabel("Username")).toHaveValue("arnold@mail.test");
  await popup.getByRole("button", { name: "Save", exact: true }).click();
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
  expect(await browserApp.fake(() => fake.records[0].password === fake.generated[0])).toBe(true);
});

test("a made password stays when a form without a user name is sent on the same site", async ({ browserApp }) => {
  await browserApp.start();
  const page = await browserApp.page("about:blank");
  await useStrongPassword(page, `${SITE}/signup.html`);
  await page.goto(`${SITE}/change.html?unnamed`);
  await page.locator("#old").fill("made-up-old-1");
  await page.locator("#pass").fill("made-up-other-2");
  await page.locator("#again").fill("made-up-other-2");
  await page.getByRole("button", { name: "Change password" }).click();
  await expect.poll(() => badge(browserApp), { timeout: 15_000 }).toBe("2");
});

test("a made password without a user name stays when another form without one is sent", async ({ browserApp }) => {
  await browserApp.start();
  const page = await browserApp.page(`${SITE}/signup.html?unnamed`);
  const list = await openList(page);
  await list.getByRole("button", { name: "Use a strong password" }).click();
  await expect(page.locator("#again")).toHaveValue(/made-up/);
  await page.goto(`${SITE}/change.html?unnamed`);
  await page.locator("#old").fill("made-up-old-1");
  await page.locator("#pass").fill("made-up-other-2");
  await page.locator("#again").fill("made-up-other-2");
  await page.getByRole("button", { name: "Change password" }).click();
  await expect.poll(() => browserApp.sent("check"), { timeout: 15_000 }).toHaveLength(1);
  await expect.poll(() => badge(browserApp)).toBe("2");
});

test("a made password stays when somebody else signs in on the same page", async ({ browserApp }) => {
  await browserApp.start();
  const page = await browserApp.page("about:blank");
  await useStrongPassword(page, `${SITE}/signup.html?login`);
  await page.locator("#known").fill("duo@mail.test");
  await page.locator("#secret").fill("made-up-other-2");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect.poll(() => browserApp.sent("check"), { timeout: 15_000 }).toHaveLength(1);
  await expect.poll(() => badge(browserApp)).toBe("2");
});

test("a made password gets the user name of the step before", async ({ browserApp }) => {
  await browserApp.start();
  const page = await browserApp.page(`${SITE}/username.html`);
  await page.locator("input").first().fill("arnold@mail.test");
  await page.locator("input").first().press("Enter");
  await page.waitForTimeout(500);
  await page.goto(`${SITE}/signup.html?unnamed`);
  const list = await openList(page);
  await list.getByRole("button", { name: "Use a strong password" }).click();
  await expect(page.locator("#again")).toHaveValue(/made-up/);
  await expect((await browserApp.openPopup()).getByLabel("Username")).toHaveValue("arnold@mail.test");
});

test("a made password is offered when its page has gone without a submission", async ({ browserApp }) => {
  await browserApp.start({ clock: true });
  const page = await browserApp.page("about:blank");
  await useStrongPassword(page, `${SITE}/signup.html`);
  // As long as the form is there, it only waits, however long that takes.
  await browserApp.fake(() => fake.advance(600_000));
  expect(await browserApp.toolbarPopup()).toBeNull();
  expect(await badge(browserApp)).toBe("1");
  await page.goto(`${SITE}/welcome.html`);
  await browserApp.fake(() => fake.advance(61_000));
  await expect.poll(() => browserApp.toolbarPopup(), { timeout: 15_000 }).toMatch(/Save this password/);
  const popup = await browserApp.openPopup();
  await popup.getByRole("button", { name: "Save", exact: true }).click();
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
});

test("a made password that ends on a login page is offered once, with its user name", async ({ browserApp }) => {
  await browserApp.start();
  const page = await browserApp.page("about:blank");
  await useStrongPassword(page, `${SITE}/signup.html?to=/login.html`);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect.poll(() => browserApp.toolbarPopup(), { timeout: 15_000 }).toMatch(/Save this password/);
  expect(await badge(browserApp)).toBe("1");
  const popup = await browserApp.openPopup();
  await expect(popup.getByLabel("Username")).toHaveValue("arnold@mail.test");
});

test("a page can't get a password or a code without the user's choice in the list", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/signup.html`);
  await expect(marks(page)).toHaveCount(1);
  await page.evaluate(() => {
    const mark = document.querySelector("vaultwerk-mark");
    mark.click();
    mark.dispatchEvent(new MouseEvent("click", { bubbles: true, composed: true }));
  });
  await page.waitForTimeout(300);
  await expect(page.locator("vaultwerk-list")).toHaveCount(0);
  // Not even with the page's process taken over.
  const got = await inContentScript(
    browserApp,
    page,
    `(async () => {
      const got = [];
      for (const wants of ["password", "code"]) {
        const { list } = await chrome.runtime.sendMessage({ type: "open", wants });
        got.push(await chrome.runtime.sendMessage({ type: "take", list }));
      }
      for (const type of ["generate", "code"]) {
        got.push(await Promise.race([
          chrome.runtime.sendMessage({ type, origin: "${SITE}", tab: 1 }).catch(() => null),
          new Promise((resolve) => setTimeout(resolve, 200, null)),
        ]));
      }
      return got.filter(Boolean);
    })()`,
  );
  expect(got).toEqual([]);
  expect(await browserApp.fake(() => fake.requests)).toEqual([]);
});

test("a locked vault can be unlocked for a suggestion", async ({ browserApp }) => {
  await browserApp.start({ state: "locked" });
  const page = await browserApp.page(`${SITE}/signup.html`);
  const list = await openList(page);
  await list.getByRole("button", { name: "Use a strong password" }).click();
  await expect(list.getByRole("status")).toHaveText("Vaultwerk is locked.");
  await list.getByRole("button", { name: "Unlock Vaultwerk" }).click();
  await expect.poll(() => browserApp.sent("unlock")).toHaveLength(1);
  await browserApp.fake(() => fake.emit("unlocked"));
  await list.getByRole("button", { name: "Use a strong password" }).click();
  await expect(page.locator("#pass")).toHaveValue(/made-up/);
});

test("the shortcut works in the field for a code", async ({ browserApp }) => {
  await browserApp.start({ records: RECORDS });
  const page = await browserApp.page(`${SITE}/code.html`);
  await expect(marks(page)).toHaveCount(1);
  await page.locator("#code").focus();
  await browserApp.fake(async () => {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    await fake.showList(tab);
  });
  await expect((await listFrame(page)).getByRole("button")).toHaveCount(2);
});
