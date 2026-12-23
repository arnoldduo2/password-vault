// SPDX-License-Identifier: GPL-3.0-only

const { test, expect } = require("./helpers.js");

const SITE = "https://www.example.test";
const HOST = "www.example.test";
const TYPED = "made-up-typed-9";
const WORK = { name: "Work", username: "arnold@mail.test", address: SITE, password: "made-up-work-1" };
const SHOP = { name: "Old shop", username: "arnold@mail.test", address: "https://shop.example.test", password: "made-up-2" };
const FORUM = { name: "Forum", username: "arnold@mail.test", address: "https://forum.example.test", password: "made-up-3" };

const SAVE_TITLE = "Save this password to Vaultwerk?";
const UPDATE_TITLE = "Update password for arnold@mail.test?";

async function signIn(page, address = `${SITE}/login.html`, username = "arnold@mail.test") {
  await page.goto(address);
  await page.locator("#user").fill(username);
  await page.locator("#pass").fill(TYPED);
  await page.getByRole("button", { name: "Sign in" }).click();
}

const start = async (app, setup) => {
  await app.start(setup);
  return app.page("about:blank");
};

// The prompt, after the toolbar popup has opened by itself.
async function prompt(app) {
  await expect.poll(() => app.toolbarPopup(), { timeout: 15_000 }).toMatch(/password/i);
  return app.openPopup();
}

const button = (popup, name) => popup.getByRole("button", { name, exact: true });
const saves = async (app) => (await app.sent("save")).map(({ username, password, asNew, handle }) => ({
  username, password, ...(asNew !== undefined && { asNew }), ...(handle !== undefined && { handle }),
}));

// No prompt, and nothing kept, some seconds after a page or form has gone.
async function expectNothing(app, page) {
  await page.waitForTimeout(7500);
  expect(await app.toolbarPopup()).toBeNull();
  expect(await app.fake(() => chrome.action.getBadgeText({}))).toBe("");
}

test("a login with a page load is offered, and one click saves it", async ({ browserApp }) => {
  const page = await start(browserApp);
  await signIn(page);
  const popup = await prompt(browserApp);
  await expect(popup.getByRole("heading")).toHaveText(SAVE_TITLE);
  await expect(popup.locator("#site")).toHaveText(HOST);
  await expect(popup.getByLabel("Username")).toHaveValue("arnold@mail.test");
  await expect(popup.getByRole("button")).toHaveText(["Save", "Not now", "Never here"]);
  // Vaultwerk is asked once, after the form has gone, and nothing is saved without a click.
  expect(await browserApp.sent("check")).toHaveLength(1);
  expect(await browserApp.sent("save")).toHaveLength(0);
  expect(await popup.content()).not.toContain(TYPED);

  await button(popup, "Save").click();
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
  expect(await saves(browserApp)).toEqual([{ username: "arnold@mail.test", password: TYPED }]);
  expect((await browserApp.sent("save"))[0].origin).toBe(SITE);
  expect(await browserApp.stored()).not.toMatch(/made-up|arnold|handle/);
});

test("the user name can be corrected before saving", async ({ browserApp }) => {
  const page = await start(browserApp);
  await signIn(page);
  const popup = await prompt(browserApp);
  await popup.getByLabel("Username").fill("arnold");
  await button(popup, "Save").click();
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
  expect((await saves(browserApp))[0].username).toBe("arnold");
});

test("a known login with another password is offered as an update", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [WORK] });
  await signIn(page);
  const popup = await prompt(browserApp);
  await expect(popup.getByRole("heading")).toHaveText(UPDATE_TITLE);
  await button(popup, "Update password").click();
  await expect(popup.locator("#note")).toHaveText("Password updated in Vaultwerk.");
});

test("a form that disappears without a page load is offered", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.goto(`${SITE}/app.html?then=gone`);
  await page.locator("#user").fill("arnold@mail.test");
  await page.locator("#pass").fill(TYPED);
  await page.locator("#show").click();
  await page.locator("#go").click();
  const popup = await prompt(browserApp);
  await expect(popup.getByRole("heading")).toHaveText(SAVE_TITLE);
  await expect(popup.getByLabel("Username")).toHaveValue("arnold@mail.test");
});

test("the Enter key counts as submitting", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.goto(`${SITE}/login.html`);
  await page.locator("#user").fill("arnold@mail.test");
  await page.locator("#pass").fill(TYPED);
  await page.locator("#pass").press("Enter");
  const popup = await prompt(browserApp);
  await expect(popup.getByRole("heading")).toHaveText(SAVE_TITLE);
});

test("a sign-up is offered", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.goto(`${SITE}/signup.html`);
  await page.locator("#user").fill("arnold@mail.test");
  await page.locator("#pass").fill(TYPED);
  await page.locator("#again").fill(TYPED);
  await page.getByRole("button", { name: "Create account" }).click();
  const popup = await prompt(browserApp);
  await expect(popup.getByRole("heading")).toHaveText(SAVE_TITLE);
  await button(popup, "Save").click();
  await expect.poll(() => saves(browserApp)).toEqual([{ username: "arnold@mail.test", password: TYPED }]);
});

test("a changed password is offered with the new one and the user name the page states", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [WORK] });
  await page.goto(`${SITE}/change.html`);
  await page.locator("#old").fill(WORK.password);
  await page.locator("#pass").fill(TYPED);
  await page.locator("#again").fill(TYPED);
  await page.getByRole("button", { name: "Change password" }).click();
  const popup = await prompt(browserApp);
  await expect(popup.getByRole("heading")).toHaveText(UPDATE_TITLE);
  await button(popup, "Update password").click();
  await expect.poll(() => saves(browserApp)).toEqual([{ username: "arnold@mail.test", password: TYPED }]);
});

test("a login that failed is not offered: the form stays", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.goto(`${SITE}/app.html?then=fail`);
  await page.locator("#user").fill("arnold@mail.test");
  await page.locator("#pass").fill(TYPED);
  await page.locator("#go").click();
  await expectNothing(browserApp, page);
  // Leaving the page later does not bring it back.
  await page.goto(`${SITE}/welcome.html`);
  await expectNothing(browserApp, page);
  expect(await browserApp.sent("check")).toHaveLength(0);
});

test("a login that failed is not offered: the page comes again", async ({ browserApp }) => {
  const page = await start(browserApp);
  await signIn(page, `${SITE}/login.html?to=/login.html`);
  await expectNothing(browserApp, page);
  expect(await browserApp.sent("check")).toHaveLength(0);
});

test("a mistyped password that is corrected at once is never offered", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.goto(`${SITE}/app.html?then=second`);
  await page.locator("#user").fill("arnold@mail.test");
  await page.locator("#pass").fill("made-up-mistake-0");
  await page.locator("#go").click();
  await page.locator("#pass").fill(TYPED);
  await page.locator("#go").click();
  await prompt(browserApp);
  await page.waitForTimeout(1500);
  expect((await browserApp.sent("check")).map(({ password }) => password)).toEqual([TYPED]);
});

test("a site that takes longer than 3 seconds to answer is still offered", async ({ browserApp }) => {
  const page = await start(browserApp);
  await signIn(page, `${SITE}/login.html?after=4500`);
  const popup = await prompt(browserApp);
  await expect(popup.getByRole("heading")).toHaveText(SAVE_TITLE);
});

test("a page can't make up a login by script", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.goto(`${SITE}/login.html`);
  await page.evaluate((typed) => {
    document.getElementById("user").value = "arnold@mail.test";
    document.getElementById("pass").value = typed;
    document.getElementById("login").requestSubmit();
  }, TYPED);
  await expectNothing(browserApp, page);
  expect(await browserApp.sent("check")).toHaveLength(0);
});

test("a login in a frame from another site is not offered", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.goto(`${SITE}/frame.html?src=https://www.other.test/login.html`);
  const frame = page.frameLocator("iframe");
  await frame.locator("#user").fill("arnold@mail.test");
  await frame.locator("#pass").fill(TYPED);
  await frame.getByRole("button").click();
  await expectNothing(browserApp, page);
});

for (const [what, first, second] of [
  ["on two pages", "username.html", "Sign in"],
  ["in one page", "app.html?then=swap", "Continue"],
]) {
  test(`the user name of the first step is kept, ${what}`, async ({ browserApp }) => {
    const page = await start(browserApp);
    await page.goto(`${SITE}/${first}`);
    await page.locator("#user").fill("arnold@mail.test");
    await page.getByRole("button", { name: "Next" }).click();
    await page.locator("#pass").fill(TYPED);
    await page.getByRole("button", { name: second }).click();
    const popup = await prompt(browserApp);
    await expect(popup.getByLabel("Username")).toHaveValue("arnold@mail.test");
  });
}

test("the user name of the first step is forgotten after 5 minutes, and on another site", async ({ browserApp }) => {
  const page = await start(browserApp, { clock: true });
  const offered = async (address, wait) => {
    await page.goto(`${SITE}/username.html`);
    await page.locator("#user").fill("arnold@mail.test");
    await page.getByRole("button", { name: "Next" }).click();
    await expect(page.locator("#pass")).toBeVisible();
    await browserApp.fake((ms) => fake.advance(ms), wait);
    await page.goto(address);
    await page.locator("#pass").fill(TYPED);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("heading")).toHaveText("Welcome");
    const before = (await browserApp.sent("check")).length;
    await expect
      .poll(async () => {
        await browserApp.fake(() => fake.advance(1000));
        return (await browserApp.sent("check")).length;
      })
      .toBe(before + 1);
    return (await browserApp.sent("check")).at(-1).username;
  };
  expect(await offered(`${SITE}/password.html`, 299_000)).toBe("arnold@mail.test");
  expect(await offered(`${SITE}/password.html`, 301_000)).toBe("");
  expect(await offered("https://www.other.test/password.html", 0)).toBe("");
});

test("one login of another host: save as new, or update it", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [SHOP] });
  await signIn(page);
  let popup = await prompt(browserApp);
  await expect(popup.getByRole("button")).toHaveText([
    "Save as a new login", "Update the saved one", "Not now", "Never here",
  ]);
  await expect(popup.locator("#choices")).toContainText("Old shop");
  await expect(popup.locator("#choices")).toContainText("shop.example.test");
  await button(popup, "Save as a new login").click();
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
  expect(await saves(browserApp)).toEqual([{ username: "arnold@mail.test", password: TYPED, asNew: true }]);
  expect(await browserApp.fake(() => fake.records.map(({ password }) => password))).toEqual(["made-up-2", TYPED]);
});

test("one login of another host is updated with its handle", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [SHOP] });
  await signIn(page);
  const popup = await prompt(browserApp);
  await button(popup, "Update the saved one").click();
  await expect(popup.locator("#note")).toHaveText("Password updated in Vaultwerk.");
  const [save] = await saves(browserApp);
  expect(save).toEqual({ username: "arnold@mail.test", password: TYPED, handle: expect.stringMatching(/^handle-/) });
  expect(await browserApp.fake(() => fake.records.map(({ password }) => password))).toEqual([TYPED]);
});

test("with several saved logins the user picks one first", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [SHOP, FORUM] });
  await signIn(page);
  const popup = await prompt(browserApp);
  await expect(button(popup, "Save as a new login")).toBeEnabled();
  await expect(button(popup, "Update the saved one")).toBeDisabled();
  await popup.getByRole("radio", { name: /Forum/ }).check();
  await button(popup, "Update the saved one").click();
  await expect(popup.locator("#note")).toHaveText("Password updated in Vaultwerk.");
  expect(await browserApp.fake(() => fake.records.map(({ password }) => password))).toEqual(["made-up-2", TYPED]);
});

test("several logins of this host can only be updated", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [WORK, { ...WORK, name: "Second" }] });
  await signIn(page);
  const popup = await prompt(browserApp);
  await expect(popup.getByRole("heading")).toHaveText(UPDATE_TITLE);
  await expect(popup.getByRole("button")).toHaveText(["Update the saved one", "Not now", "Never here"]);
  await expect(popup.getByRole("radio")).toHaveCount(2);
  await expect(popup.getByRole("radio", { name: /Second/ })).not.toBeChecked();
});

test("closing the prompt saves nothing, and it can be opened again", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [SHOP] });
  await signIn(page);
  let popup = await prompt(browserApp);
  await expect(button(popup, "Save as a new login")).toBeEnabled();
  await popup.close();
  expect(await browserApp.sent("save")).toHaveLength(0);
  expect(await browserApp.fake(() => chrome.action.getBadgeText({}))).toBe("1");
  popup = await browserApp.openPopup();
  await expect(button(popup, "Save as a new login")).toBeVisible();
  await button(popup, "Not now").click();
  await expect(popup.locator("#connection")).toBeVisible();
  expect(await browserApp.fake(() => chrome.action.getBadgeText({}))).toBe("");
  expect(await browserApp.sent("save")).toHaveLength(0);
});

test("a save that is answered with a choice shows it and keeps the password", async ({ browserApp }) => {
  const page = await start(browserApp);
  await signIn(page);
  const popup = await prompt(browserApp);
  await browserApp.fake((record) => fake.records.push(record), SHOP);
  await button(popup, "Save").click();
  await expect(popup.locator("#choices")).toContainText("shop.example.test");
  await button(popup, "Save as a new login").click();
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
  expect((await saves(browserApp)).map(({ password }) => password)).toEqual([TYPED, TYPED]);
});

test("a choice that took too long is offered again", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [SHOP] });
  await signIn(page);
  const popup = await prompt(browserApp);
  await browserApp.fake(() => fake.handles.clear());
  await button(popup, "Update the saved one").click();
  await expect(popup.locator("#note")).toHaveText("That took too long. Try again.");
  expect(await saves(browserApp)).toEqual([
    { username: "arnold@mail.test", password: TYPED, handle: expect.any(String) },
    { username: "arnold@mail.test", password: TYPED },
  ]);
  await button(popup, "Update the saved one").click();
  await expect(popup.locator("#note")).toHaveText("Password updated in Vaultwerk.");
});

test("an item with its own password is left to Vaultwerk", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [{ ...WORK, password: undefined, lacksOwn: true }] });
  await signIn(page);
  const popup = await prompt(browserApp);
  await button(popup, "Update password").click();
  await expect(popup.locator("#note")).toHaveText("Store this password in Vaultwerk itself.");
  await expect(popup.getByRole("button")).toHaveText(["Close"]);
  await button(popup, "Close").click();
  await expect(popup.locator("#connection")).toBeVisible();
});

test("nothing is shown for a stored password or a site to leave alone", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [{ ...WORK, password: TYPED }], never: ["www.other.test"] });
  await signIn(page);
  await expectNothing(browserApp, page);
  await signIn(page, "https://www.other.test/login.html");
  await expectNothing(browserApp, page);
  expect(await browserApp.sent("check")).toHaveLength(2);
});

test("Never here tells Vaultwerk and drops the password", async ({ browserApp }) => {
  const page = await start(browserApp);
  await signIn(page);
  const popup = await prompt(browserApp);
  await button(popup, "Never here").click();
  await expect(popup.locator("#connection")).toBeVisible();
  expect((await browserApp.sent("never")).map(({ origin }) => origin)).toEqual([SITE]);
  expect(await browserApp.sent("save")).toHaveLength(0);
});

test("a locked vault: unlock, then it is saved without another click", async ({ browserApp }) => {
  const page = await start(browserApp, { state: "locked" });
  await signIn(page);
  const popup = await prompt(browserApp);
  await expect(popup.getByRole("heading")).toHaveText(SAVE_TITLE);
  await button(popup, "Unlock and save").click();
  await expect.poll(() => browserApp.sent("unlock")).toHaveLength(1);
  expect(await browserApp.sent("save")).toHaveLength(0);
  await browserApp.fake(() => fake.emit("unlocked"));
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
  expect(await saves(browserApp)).toEqual([{ username: "arnold@mail.test", password: TYPED }]);
});

test("after an unlock a choice is still the user's", async ({ browserApp }) => {
  const page = await start(browserApp, { state: "locked", records: [SHOP] });
  await signIn(page);
  const popup = await prompt(browserApp);
  await button(popup, "Unlock and save").click();
  await expect.poll(() => browserApp.sent("unlock")).toHaveLength(1);
  await browserApp.fake(() => fake.emit("unlocked"));
  await expect(button(popup, "Update the saved one")).toBeVisible();
  expect(await browserApp.sent("save")).toHaveLength(0);
});

test("a vault that stays locked for 5 minutes drops the password and says so", async ({ browserApp }) => {
  const page = await start(browserApp, { state: "locked", clock: true });
  await signIn(page);
  await expect(page.getByRole("heading")).toHaveText("Welcome");
  await page.waitForTimeout(500);
  await browserApp.fake(() => fake.advance(3000));
  const popup = await prompt(browserApp);
  await expect(button(popup, "Unlock and save")).toBeVisible();
  await browserApp.fake(() => fake.advance(290_000));
  await expect(button(popup, "Unlock and save")).toBeVisible();
  await browserApp.fake(() => fake.advance(11_000));
  await expect(popup.locator("#note")).toHaveText(`The password for ${HOST} was not saved.`);
  await browserApp.fake(() => fake.emit("unlocked"));
  await page.waitForTimeout(500);
  expect(await browserApp.sent("save")).toHaveLength(0);
});

test("Vaultwerk that is not running can be started from the prompt", async ({ browserApp }) => {
  const page = await start(browserApp, { running: false, state: "locked" });
  await signIn(page);
  const popup = await prompt(browserApp);
  await button(popup, "Start Vaultwerk").click();
  await expect(button(popup, "Unlock and save")).toBeVisible();
  await browserApp.fake(() => fake.emit("unlocked"));
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
});

test("busy keeps the password for another try", async ({ browserApp }) => {
  const page = await start(browserApp, { windowBusy: true });
  await signIn(page);
  const popup = await prompt(browserApp);
  await button(popup, "Save").click();
  await expect(popup.locator("#note")).toHaveText("Close the open dialog in Vaultwerk and try again.");
  await browserApp.fake(() => (fake.windowBusy = false));
  await button(popup, "Save").click();
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
});

test("a choice can be tried again right after a cancelled PIN", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [SHOP], approval: "cancelled" });
  await signIn(page);
  const popup = await prompt(browserApp);
  await button(popup, "Update the saved one").click();
  await expect(popup.locator("#note")).toHaveText("Cancelled in Vaultwerk.");
  await browserApp.fake(() => (fake.approval = "ok"));
  await button(popup, "Update the saved one").click();
  await expect(popup.locator("#note")).toHaveText("Password updated in Vaultwerk.");
  // Each save was one click, with the user's choice.
  expect((await saves(browserApp)).map(({ handle }) => typeof handle)).toEqual(["string", "string"]);
});

test("a question Vaultwerk did not answer can be asked again, once at a time", async ({ browserApp }) => {
  const page = await start(browserApp, { clock: true, silent: ["check"] });
  await signIn(page);
  await expect(page.getByRole("heading")).toHaveText("Welcome");
  await page.waitForTimeout(500);
  await browserApp.fake(() => fake.advance(3000));
  await expect.poll(() => browserApp.sent("check")).toHaveLength(1);
  await browserApp.fake(() => fake.advance(121_000));
  const popup = await prompt(browserApp);
  await button(popup, "Try again").click();
  await expect.poll(() => browserApp.sent("check")).toHaveLength(2);
  // Nothing to press while it waits.
  await expect(popup.locator("#prompt")).toBeVisible();
  await expect(popup.getByRole("button")).toHaveCount(0);
  await browserApp.fake(() => {
    fake.silent = [];
    return fake.advance(121_000);
  });
  await button(popup, "Try again").click();
  await expect(button(popup, "Save")).toBeVisible();
  expect(await browserApp.sent("check")).toHaveLength(3);
});

test("an approval after the prompt has closed leaves nothing behind, a refusal brings it back", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [WORK], approval: "wait" });
  await signIn(page);
  let popup = await prompt(browserApp);
  await button(popup, "Update password").click();
  await expect(popup.locator("#note")).toHaveText("If Vaultwerk asks, approve it there.");
  // Vaultwerk's window comes to the front, which closes the real popup.
  await popup.close();
  await page.bringToFront();
  await page.mouse.click(300, 300);
  await browserApp.closeToolbarPopup();
  await browserApp.fake(() => fake.settle("cancelled"));
  popup = await prompt(browserApp);
  await expect(popup.locator("#note")).toHaveText("Cancelled in Vaultwerk.");

  await button(popup, "Update password").click();
  await expect.poll(() => browserApp.fake(() => fake.active !== null)).toBe(true);
  await popup.close();
  await browserApp.closeToolbarPopup();
  await browserApp.fake(() => fake.settle("ok"));
  await expect.poll(() => browserApp.fake(() => fake.records[0].password)).toBe(TYPED);
  await expect.poll(() => browserApp.fake(() => chrome.action.getBadgeText({}))).toBe("");
  expect(await browserApp.toolbarPopup()).toBeNull();
});

test("a cancelled PIN and a failed write change nothing and can be tried again", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [WORK], approval: "cancelled" });
  await signIn(page);
  const popup = await prompt(browserApp);
  await button(popup, "Update password").click();
  await expect(popup.locator("#note")).toHaveText("Cancelled in Vaultwerk.");
  await browserApp.fake(() => {
    fake.approval = "ok";
    fake.failWrites = true;
  });
  await button(popup, "Update password").click();
  await expect(popup.locator("#note")).toHaveText("Vaultwerk could not do this. Try again.");
  await browserApp.fake(() => (fake.failWrites = false));
  await button(popup, "Update password").click();
  await expect(popup.locator("#note")).toHaveText("Password updated in Vaultwerk.");
});

test("a browser that is not connected is left alone", async ({ browserApp }) => {
  const page = await start(browserApp, { connected: false, paired: false });
  await signIn(page);
  await expectNothing(browserApp, page);
});

test("a badge stands in where the popup can't open", async ({ browserApp }) => {
  const page = await start(browserApp);
  await browserApp.fake(() => {
    chrome.action.openPopup = () => Promise.reject(new Error("Could not find an active browser window."));
  });
  await signIn(page);
  await expect.poll(() => browserApp.fake(() => chrome.action.getBadgeText({})), { timeout: 15_000 }).toBe("1");
  const popup = await browserApp.openPopup();
  await button(popup, "Save").click();
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
});

test("a click that was meant for something else does not save", async ({ browserApp }) => {
  const page = await start(browserApp);
  await signIn(page);
  const popup = await prompt(browserApp);
  // As it appears, its buttons don't work yet.
  await popup.reload({ waitUntil: "commit" });
  await popup.locator("#prompt:not([hidden])").waitFor();
  expect(await popup.locator("#main").isDisabled()).toBe(true);
  await expect(button(popup, "Save")).toBeEnabled();
});
