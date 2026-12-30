// SPDX-License-Identifier: GPL-3.0-only

const { test, expect, inContentScript, openList } = require("./helpers.js");

const SITE = "https://www.example.test";
const HOST = "www.example.test";
const TYPED = "made-up-typed-9";
const WORK = { name: "Work", username: "arnold@mail.test", address: SITE, password: "made-up-work-1" };
const SHOP = { name: "Old shop", username: "arnold@mail.test", address: "https://shop.example.test", password: "made-up-2" };
const FORUM = { name: "Forum", username: "arnold@mail.test", address: "https://forum.example.test", password: "made-up-3" };

const SAVE_TITLE = "Save this password to Vaultwerk?";
const UPDATE_TITLE = "Update password for arnold@mail.test?";

async function signIn(page, address = `${SITE}/login.html`, username = "arnold@mail.test", password = TYPED) {
  await page.goto(address);
  await page.locator("#user").fill(username);
  await page.locator("#pass").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

async function signUp(page, address = `${SITE}/signup.html`) {
  await page.goto(address);
  await page.locator("#user").fill("arnold@mail.test");
  await page.locator("#pass").fill(TYPED);
  await page.locator("#again").fill(TYPED);
  await page.getByRole("button", { name: "Create account" }).click();
}

async function changePassword(page, address = `${SITE}/change.html`) {
  await page.goto(address);
  await page.locator("#old").fill(WORK.password);
  await page.locator("#pass").fill(TYPED);
  await page.locator("#again").fill(TYPED);
  await page.getByRole("button", { name: "Change password" }).click();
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

const badge = (app) => app.fake(() => chrome.action.getBadgeText({}));

// The same, where only the badge says so until the user opens the popup.
async function quietPrompt(app) {
  await expect.poll(() => badge(app), { timeout: 15_000 }).toBe("1");
  expect(await app.toolbarPopup()).toBeNull();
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
  const popup = await quietPrompt(browserApp);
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
  const popup = await quietPrompt(browserApp);
  await button(popup, "Update the saved one").click();
  await expect(popup.locator("#note")).toHaveText("Password updated in Vaultwerk.");
  const [save] = await saves(browserApp);
  expect(save).toEqual({ username: "arnold@mail.test", password: TYPED, handle: expect.stringMatching(/^handle-/) });
  expect(await browserApp.fake(() => fake.records.map(({ password }) => password))).toEqual([TYPED]);
});

test("with several saved logins the user picks one first", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [SHOP, FORUM] });
  await signIn(page);
  const popup = await quietPrompt(browserApp);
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
  let popup = await quietPrompt(browserApp);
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
  const popup = await quietPrompt(browserApp);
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
  const popup = await quietPrompt(browserApp);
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

// --- A sign-up or change that ends on a login form ---

for (const [what, run, title] of [
  ["a sign-up that ends on a login page", (page) => signUp(page, `${SITE}/signup.html?to=/login.html`), SAVE_TITLE],
  ["a sign-up that turns into a login form", (page) => signUp(page, `${SITE}/app.html?then=login`), SAVE_TITLE],
  ["a changed password that ends on a login page", (page) => changePassword(page, `${SITE}/change.html?to=/login.html`), UPDATE_TITLE],
]) {
  test(`${what} is offered`, async ({ browserApp }) => {
    const page = await start(browserApp, { records: title === UPDATE_TITLE ? [WORK] : [] });
    await run(page);
    const popup = await prompt(browserApp);
    await expect(popup.getByRole("heading")).toHaveText(title);
    await popup.locator("#main").click();
    await expect.poll(() => saves(browserApp)).toEqual([{ username: "arnold@mail.test", password: TYPED }]);
  });
}

// --- A sign-up or change whose form comes again: nobody can tell whether it worked ---

const UNSURE = "Save it only if the website accepted it.";

for (const [what, run, title] of [
  ["a changed password whose form is loaded again", (page) => changePassword(page, `${SITE}/change.html?to=/change.html`), UPDATE_TITLE],
  ["a changed password whose form is emptied", (page) => changePassword(page, `${SITE}/change.html?stay`), UPDATE_TITLE],
  ["a sign-up whose form is loaded again", (page) => signUp(page, `${SITE}/signup.html?to=/signup.html`), SAVE_TITLE],
]) {
  test(`${what} waits quietly`, async ({ browserApp }) => {
    const page = await start(browserApp, { records: title === UPDATE_TITLE ? [WORK] : [] });
    await run(page);
    const popup = await quietPrompt(browserApp);
    await expect(popup.getByRole("heading")).toHaveText(title);
    await expect(popup.locator("#note")).toHaveText(UNSURE);
    await popup.locator("#main").click();
    await expect.poll(() => saves(browserApp)).toEqual([{ username: "arnold@mail.test", password: TYPED }]);
  });
}

test("a choice of logins doesn't open the popup for an unsure password", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [WORK, { ...WORK, name: "Second" }] });
  await changePassword(page, `${SITE}/change.html?to=/change.html`);
  const popup = await quietPrompt(browserApp);
  await expect(popup.locator("#choices")).toContainText("Second");
  await expect(popup.locator("#note")).toHaveText(UNSURE);
});

for (const query of ["to=/change.html", "stay"]) {
  test(`a refused change that is corrected is offered once (${query})`, async ({ browserApp }) => {
    const page = await start(browserApp, { records: [WORK] });
    await page.goto(`${SITE}/change.html?${query}`);
    const send = async (password) => {
      await page.locator("#old").fill(WORK.password);
      await page.locator("#pass").fill(password);
      await page.locator("#again").fill(password);
      await page.getByRole("button", { name: "Change password" }).click();
    };
    await send("made-up-weak-0");
    await expect.poll(() => badge(browserApp), { timeout: 15_000 }).toBe("1");
    await send(TYPED);
    await expect.poll(() => browserApp.sent("check"), { timeout: 15_000 }).toHaveLength(2);
    await expect.poll(() => badge(browserApp)).toBe("1");
    const popup = await browserApp.openPopup();
    await button(popup, "Update password").click();
    await expect.poll(() => saves(browserApp)).toEqual([{ username: "arnold@mail.test", password: TYPED }]);
    await button(popup, "Close").click();
    await expect(popup.locator("#connection")).toBeVisible();
  });
}

test("a sign-up that a site has not answered after 60 seconds waits quietly", async ({ browserApp }) => {
  const page = await start(browserApp);
  await signUp(page, `${SITE}/signup.html?stay`);
  await page.waitForTimeout(1000);
  await inContentScript(browserApp, page, `{
    const now = performance.now.bind(performance);
    performance.now = () => now() + 60_000;
  }`);
  const popup = await quietPrompt(browserApp);
  await expect(popup.locator("#note")).toHaveText(UNSURE);
});

// --- A tab in the background, where the browser slows the page's timers down ---

for (const [address, isQuiet] of [["app.html?then=login", false], ["signup.html?stay", true]]) {
  test(`a sign-up is not lost when the page is too slow to report it (${address})`, async ({ browserApp }) => {
    const page = await start(browserApp, { clock: true });
    await page.goto(`${SITE}/${address}`);
    await inContentScript(browserApp, page, "globalThis.setInterval = () => 0");
    await page.locator("#user").fill("arnold@mail.test");
    await page.locator("#pass").fill(TYPED);
    await page.locator("#again").fill(TYPED);
    await page.getByRole("button", { name: "Create account" }).click();
    await page.waitForTimeout(1000);
    await browserApp.fake(() => fake.advance(66_000));
    const popup = await (isQuiet ? quietPrompt : prompt)(browserApp);
    await expect(button(popup, "Save")).toBeVisible();
  });
}

test("a page that can't be asked at first is asked once more", async ({ browserApp }) => {
  const page = await start(browserApp);
  await browserApp.fake(() => {
    const send = chrome.tabs.sendMessage.bind(chrome.tabs);
    globalThis.asked = 0;
    chrome.tabs.sendMessage = (tab, message, ...rest) =>
      message.type === "asksPassword" && ++globalThis.asked === 1
        ? Promise.reject(new Error("Could not establish connection."))
        : send(tab, message, ...rest);
  });
  await signIn(page, `${SITE}/login.html?to=/login.html`);
  await expectNothing(browserApp, page);
  await expect.poll(() => browserApp.fake(() => globalThis.asked)).toBe(2);
  await page.waitForTimeout(500);
  expect(await browserApp.sent("check")).toHaveLength(0);
});

// --- A login form the user closes ---

for (const [what, leave] of [
  ["closes the dialog", (page) => page.locator("#close").click()],
  ["presses Escape", (page) => page.keyboard.press("Escape")],
  ["opens the page for a forgotten password", (page) => page.locator("#forgot").click()],
]) {
  test(`a refused login is not offered when the user ${what}`, async ({ browserApp }) => {
    const page = await start(browserApp);
    await page.goto(`${SITE}/app.html?then=fail`);
    await page.locator("#user").fill("arnold@mail.test");
    await page.locator("#pass").fill(TYPED);
    await page.locator("#go").click();
    await page.waitForTimeout(2000);
    await leave(page);
    await expect(page.locator("#pass")).toHaveCount(0);
    await expectNothing(browserApp, page);
    expect(await browserApp.sent("check")).toHaveLength(0);
  });
}

for (const [then, where, click] of [
  ["slow", "beside the form", (page) => page.mouse.click(600, 400)],
  ["slow", "in a field", (page) => page.locator("#user").click()],
  ["slowlock", "on a button while the form is locked", (page) => page.locator("#show").click()],
]) {
  test(`a login that works is offered, also after a click ${where}`, async ({ browserApp }) => {
    const page = await start(browserApp);
    await page.goto(`${SITE}/app.html?then=${then}`);
    await page.locator("#user").fill("arnold@mail.test");
    await page.locator("#pass").fill(TYPED);
    await page.locator("#go").click();
    await page.waitForTimeout(4500);
    await click(page);
    await expect(page.locator("#view")).toHaveText("Signed in.");
    await prompt(browserApp);
  });
}

test("a double click on the button is not taken for closing the form", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.goto(`${SITE}/app.html?then=gone`);
  await page.locator("#user").fill("arnold@mail.test");
  await page.locator("#pass").fill(TYPED);
  await page.locator("#go").dblclick();
  await prompt(browserApp);
});

// --- Limits ---

// A page that sends made-up logins with each click on its button.
async function flood(page, count) {
  await page.goto(`${SITE}/plain.html`);
  await page.evaluate((each) => {
    let sent = 0;
    document.body.innerHTML = `<button id="flood" type="button">Play</button>`;
    document.getElementById("flood").onclick = () => {
      for (let i = 0; i < each; ++i) {
        const form = document.createElement("form");
        // Every other one is a sign-up, which a login after it does not make look refused.
        const password = `<input type="password" value="made-up-${++sent}">`;
        form.innerHTML = `<input name="username" value="user-${sent}">${password}${sent % 2 ? password : ""}`;
        form.onsubmit = (event) => event.preventDefault();
        document.body.append(form);
        form.requestSubmit();
        form.remove();
      }
    };
  }, count);
}

test("one click counts for one submission", async ({ browserApp }) => {
  const page = await start(browserApp);
  await flood(page, 5);
  await page.locator("#flood").click();
  await expect.poll(() => browserApp.sent("check"), { timeout: 15_000 }).toHaveLength(1);
  await page.waitForTimeout(4000);
  expect(await browserApp.sent("check")).toHaveLength(1);
});

test("one site has 3 offers at most, and one message for all others", async ({ browserApp }) => {
  const page = await start(browserApp);
  await browserApp.fake(() => {
    chrome.action.openPopup = () => Promise.reject(new Error("Could not find an active browser window."));
  });
  await flood(page, 1);
  for (let i = 0; i < 9; ++i) {
    await page.locator("#flood").click();
  }
  await expect.poll(() => badge(browserApp), { timeout: 15_000 }).toBe("4");
  await page.waitForTimeout(4000);
  expect(await badge(browserApp)).toBe("4");
  expect(await browserApp.sent("check")).toHaveLength(3);
});

test("a message goes away by itself and does not keep the worker awake", async ({ browserApp }) => {
  const page = await start(browserApp, { clock: true });
  await browserApp.fake(() => {
    chrome.action.openPopup = () => Promise.reject(new Error("Could not find an active browser window."));
    const info = chrome.runtime.getPlatformInfo.bind(chrome.runtime);
    globalThis.calls = 0;
    chrome.runtime.getPlatformInfo = () => {
      ++globalThis.calls;
      return info();
    };
  });
  await signIn(page);
  await expect(page.getByRole("heading")).toHaveText("Welcome");
  await page.waitForTimeout(500);
  await browserApp.fake(() => fake.advance(3000));
  await expect.poll(() => browserApp.sent("check")).toHaveLength(1);
  // Past the 5 minutes of the user name too.
  await browserApp.fake(() => fake.advance(301_000));
  expect(await badge(browserApp)).toBe("1");
  expect(await browserApp.fake(() => globalThis.calls)).toBeGreaterThan(0);
  await browserApp.fake(() => {
    globalThis.calls = 0;
    return fake.advance(120_000);
  });
  expect(await browserApp.fake(() => globalThis.calls)).toBe(0);
  expect(await badge(browserApp)).toBe("1");
  await browserApp.fake(() => fake.advance(181_000));
  expect(await badge(browserApp)).toBe("");
});

test("after an unlock the waiting passwords are asked about one after the other", async ({ browserApp }) => {
  const page = await start(browserApp, { state: "locked", checkMs: 300 });
  await signIn(page);
  await expect.poll(() => badge(browserApp), { timeout: 15_000 }).toBe("1");
  await signIn(page, undefined, "duo@mail.test", "made-up-second-8");
  await expect.poll(() => badge(browserApp), { timeout: 15_000 }).toBe("2");
  const popup = await browserApp.openPopup();
  await browserApp.fake(() => fake.emit("unlocked"));
  await expect(button(popup, "Save")).toBeEnabled();
  await button(popup, "Not now").click();
  await expect(popup.getByLabel("Username")).toHaveValue("duo@mail.test");
  await expect(button(popup, "Save")).toBeEnabled();
  await expect(popup.locator("#note")).toHaveText("");
});

// --- Sites that take their time without loading a page ---

test("a login without a page load that works after 5 seconds is offered", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.goto(`${SITE}/app.html?then=slow`);
  await page.locator("#user").fill("arnold@mail.test");
  await page.locator("#pass").fill(TYPED);
  await page.locator("#go").click();
  const popup = await prompt(browserApp);
  await expect(page.locator("#view")).toHaveText("Signed in.");
  await expect(popup.getByLabel("Username")).toHaveValue("arnold@mail.test");
});

test("a login that works after 5 seconds and then loads a page is offered", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.goto(`${SITE}/app.html?then=slowload`);
  await page.locator("#user").fill("arnold@mail.test");
  await page.locator("#pass").fill(TYPED);
  await page.locator("#go").click();
  const popup = await prompt(browserApp);
  await expect(popup.getByLabel("Username")).toHaveValue("arnold@mail.test");
});

test("a login that failed is not offered when the user follows a link", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.goto(`${SITE}/app.html?then=fail`);
  await page.locator("#user").fill("arnold@mail.test");
  await page.locator("#pass").fill(TYPED);
  await page.locator("#go").click();
  await page.waitForTimeout(2000);
  await page.locator("#help").click();
  await expect(page.getByRole("heading")).toHaveText("Welcome");
  await expectNothing(browserApp, page);
  expect(await browserApp.sent("check")).toHaveLength(0);
});

for (const [then, what] of [["slowfail", "after 5 seconds with its fields disabled"], ["blink", "after hiding the form"]]) {
  test(`a login without a page load that is refused ${what} is not offered`, async ({ browserApp }) => {
    const page = await start(browserApp);
    await page.goto(`${SITE}/app.html?then=${then}`);
    await page.locator("#user").fill("arnold@mail.test");
    await page.locator("#pass").fill(TYPED);
    await page.locator("#go").click();
    await expect(page.locator("#view")).toContainText("Wrong password.", { timeout: 8000 });
    await expectNothing(browserApp, page);
    expect(await browserApp.sent("check")).toHaveLength(0);
  });
}

// --- More than one offer ---

test("two logins with different user names are both offered", async ({ browserApp }) => {
  const page = await start(browserApp);
  await signIn(page);
  await expect.poll(() => badge(browserApp), { timeout: 15_000 }).toBe("1");
  await signIn(page, undefined, "duo@mail.test", "made-up-second-8");
  await expect.poll(() => badge(browserApp), { timeout: 15_000 }).toBe("2");
  const popup = await browserApp.openPopup();
  await expect(popup.getByLabel("Username")).toHaveValue("arnold@mail.test");
  await button(popup, "Save").click();
  await expect(popup.locator("#note")).toHaveText("Saved in Vaultwerk.");
  await button(popup, "Close").click();
  await expect(popup.getByLabel("Username")).toHaveValue("duo@mail.test");
  await button(popup, "Save").click();
  await expect.poll(() => saves(browserApp)).toEqual([
    { username: "arnold@mail.test", password: TYPED }, { username: "duo@mail.test", password: "made-up-second-8" },
  ]);
});

test("a second login with the same user name takes the place of the first", async ({ browserApp }) => {
  const page = await start(browserApp);
  await signIn(page);
  await expect.poll(() => badge(browserApp), { timeout: 15_000 }).toBe("1");
  await signIn(page, undefined, "Arnold@mail.test", "made-up-second-8");
  await expect.poll(() => browserApp.sent("check"), { timeout: 15_000 }).toHaveLength(2);
  const popup = await browserApp.openPopup();
  await button(popup, "Save").click();
  await expect.poll(() => saves(browserApp)).toEqual([{ username: "Arnold@mail.test", password: "made-up-second-8" }]);
  await button(popup, "Close").click();
  await expect(popup.locator("#connection")).toBeVisible();
});

test("an offer nobody answers says after 5 minutes that it was not saved", async ({ browserApp }) => {
  const page = await start(browserApp, { clock: true });
  await signIn(page);
  await expect(page.getByRole("heading")).toHaveText("Welcome");
  await page.waitForTimeout(500);
  await browserApp.fake(() => fake.advance(3000));
  const popup = await prompt(browserApp);
  await expect(button(popup, "Save")).toBeVisible();
  await browserApp.fake(() => fake.advance(301_000));
  await expect(popup.locator("#note")).toHaveText(`The password for ${HOST} was not saved.`);
  expect(await browserApp.sent("save")).toHaveLength(0);
});

// --- Vaultwerk is not there, or the connection is off ---

test("a waiting password goes on when Vaultwerk was started by hand", async ({ browserApp }) => {
  const page = await start(browserApp, { clock: true, running: false });
  // The browser is not in front: no popup, which would ask for the status itself.
  await browserApp.fake(() => {
    chrome.action.openPopup = () => Promise.reject(new Error("Could not find an active browser window."));
  });
  await signIn(page);
  await expect(page.getByRole("heading")).toHaveText("Welcome");
  await page.waitForTimeout(500);
  await browserApp.fake(() => fake.advance(3000));
  await expect.poll(() => badge(browserApp)).toBe("1");
  await browserApp.fake(() => {
    fake.running = true;
    return fake.advance(31_000);
  });
  await expect.poll(() => browserApp.sent("check")).toHaveLength(2);
  await expect(button(await browserApp.openPopup(), "Save")).toBeVisible();
});

test("an answered offer says so when the connection turns out to be off", async ({ browserApp }) => {
  const page = await start(browserApp, { state: "locked" });
  await signIn(page);
  const popup = await prompt(browserApp);
  await button(popup, "Unlock and save").click();
  await expect.poll(() => browserApp.sent("unlock")).toHaveLength(1);
  // What is opened is a restored vault without a PIN.
  await browserApp.fake(() => {
    fake.hasPin = false;
    fake.emit("locked");
  });
  await expect(popup.locator("#note")).toHaveText(`The password for ${HOST} was not saved.`);
  await button(popup, "Close").click();
  await expect(popup.locator("#status")).toContainText("Vaultwerk's Settings");
});

test("an answered offer says so when this browser was removed", async ({ browserApp }) => {
  const page = await start(browserApp);
  await signIn(page);
  const popup = await prompt(browserApp);
  await browserApp.fake(() => (fake.paired = false));
  await button(popup, "Save").click();
  await expect(popup.locator("#note")).toHaveText(`The password for ${HOST} was not saved.`);
  await expect(popup.getByRole("button")).toHaveText(["Close"]);
});

// --- A page without a user name, and items with their own password ---

test("a change without a user name lets the user choose among the logins of the host", async ({ browserApp }) => {
  const page = await start(browserApp, { records: [WORK, SHOP] });
  await changePassword(page, `${SITE}/change.html?unnamed`);
  const popup = await prompt(browserApp);
  await expect(popup.locator("#question")).toHaveText("Saved login for this site");
  await expect(popup.locator("#choices")).toContainText("arnold@mail.test");
  await expect(popup.locator("#choices")).not.toContainText("Old shop");
  await expect(popup.getByRole("button")).toHaveText([
    "Save as a new login", "Update the saved one", "Not now", "Never here",
  ]);
  await button(popup, "Update the saved one").click();
  await expect(popup.locator("#note")).toHaveText("Password updated in Vaultwerk.");
  expect(await saves(browserApp)).toEqual([{ username: "", password: TYPED, handle: expect.stringMatching(/^handle-/) }]);
});

test("signing in with what was filled for an item with its own password offers nothing", async ({ browserApp }) => {
  await browserApp.start({ records: [{ ...WORK, own: true }] });
  const page = await browserApp.page(`${SITE}/login.html`);
  const list = await openList(page);
  await list.getByRole("button", { name: /Work/ }).click();
  await expect(page.locator("#pass")).toHaveValue(WORK.password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expectNothing(browserApp, page);
  expect(await browserApp.sent("check")).toHaveLength(1);
});

test("the security code of a card is not taken for a password", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.goto("https://shop.test/card-shop.html");
  // No whole card, so that nothing else is offered either.
  await page.locator("#holder").fill("A Dummy Holder");
  await page.locator("#cvv").fill("123");
  await page.getByRole("button", { name: "Pay" }).click();
  await expectNothing(browserApp, page);
  expect(await browserApp.sent("check")).toHaveLength(0);
});

test("a login with the number of a card is saved with it", async ({ browserApp }) => {
  const page = await start(browserApp);
  // A published test number.
  await signIn(page, "https://shop.test/card-variants.html?form=bankLogin", "4242424242424242");
  const popup = await prompt(browserApp);
  await button(popup, "Save").click();
  await expect.poll(() => saves(browserApp)).toEqual([{ username: "4242424242424242", password: TYPED }]);
  expect(await browserApp.sent("checkCard")).toHaveLength(0);
});

test("a login beside a card form is still offered", async ({ browserApp }) => {
  const page = await start(browserApp);
  await page.goto("https://shop.test/card-shop.html?login");
  await page.locator("#user").fill("arnold@mail.test");
  await page.locator("#pass").fill(TYPED);
  await page.getByRole("button", { name: "Sign in" }).click();
  const popup = await prompt(browserApp);
  await button(popup, "Save").click();
  expect(await saves(browserApp)).toEqual([{ username: "arnold@mail.test", password: TYPED }]);
});

test("a click that was meant for something else does not save",async ({ browserApp }) => {
  const page = await start(browserApp);
  await signIn(page);
  const popup = await prompt(browserApp);
  // As it appears, its buttons don't work yet.
  await popup.reload({ waitUntil: "commit" });
  await popup.locator("#prompt:not([hidden])").waitFor();
  expect(await popup.locator("#main").isDisabled()).toBe(true);
  await expect(button(popup, "Save")).toBeEnabled();
});
