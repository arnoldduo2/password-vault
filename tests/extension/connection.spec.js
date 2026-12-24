// SPDX-License-Identifier: GPL-3.0-only

const { test, expect, EXTENSION_ID } = require("./helpers.js");

test("the extension keeps its ID", async ({ browserApp }) => {
  await browserApp.start();
  expect(new URL(browserApp.worker.url()).host).toBe(EXTENSION_ID);
});

test("the toolbar popup opens and shows the state", async ({ browserApp }) => {
  await browserApp.start({ state: "locked" });
  await browserApp.fake(() => chrome.action.openPopup());
  await expect.poll(() => browserApp.toolbarPopup()).toMatch(/Vaultwerk is locked\.\s+Unlock Vaultwerk/);
});

test("offers to start Vaultwerk when it is not running", async ({ browserApp }) => {
  await browserApp.start({ running: false });
  const popup = await browserApp.openPopup();
  await expect(popup.getByRole("status")).toHaveText("Vaultwerk is not running.");
  await expect(popup.getByRole("button")).toHaveText(["Start Vaultwerk"]);

  await popup.getByRole("button", { name: "Start Vaultwerk" }).click();
  // It looks again by itself until Vaultwerk answers.
  await expect(popup.getByRole("status")).toHaveText("Connected. Vaultwerk is unlocked.");
  expect(await browserApp.sent("launch")).toHaveLength(1);
});

test("connects a new browser and keeps only the token", async ({ browserApp }) => {
  await browserApp.start({ connected: false, paired: false });
  const popup = await browserApp.openPopup();
  await expect(popup.getByRole("status")).toHaveText("This browser is not connected to your vault yet.");
  await popup.getByRole("button", { name: "Connect this browser" }).click();
  await expect(popup.getByRole("status")).toHaveText("Connected. Vaultwerk is unlocked.");

  const [request] = await browserApp.sent("pair");
  expect(request.browser).toBe("Chromium");
  expect(await browserApp.stored()).toBe('[{"token":"dGVzdC10b2tlbi1ub3QtYS1zZWNyZXQ="},{}]');
});

test("a refused connection says so and stores nothing", async ({ browserApp }) => {
  await browserApp.start({ connected: false, paired: false, approval: "cancelled" });
  const popup = await browserApp.openPopup();
  await popup.getByRole("button", { name: "Connect this browser" }).click();
  await expect(popup.getByRole("status")).toHaveText("Cancelled in Vaultwerk.");
  await expect(popup.getByRole("button", { name: "Connect this browser" })).toBeVisible();
  expect(await browserApp.stored()).toBe("[{},{}]");
});

test("offers to unlock, and follows the vault", async ({ browserApp }) => {
  await browserApp.start({ state: "locked" });
  const popup = await browserApp.openPopup();
  await expect(popup.getByRole("status")).toHaveText("Vaultwerk is locked.");
  await popup.getByRole("button", { name: "Unlock Vaultwerk" }).click();
  await expect.poll(() => browserApp.sent("unlock")).toHaveLength(1);

  await browserApp.fake(() => fake.emit("unlocked"));
  await expect(popup.getByRole("status")).toHaveText("Connected. Vaultwerk is unlocked.");
  await browserApp.fake(() => fake.emit("locked"));
  await expect(popup.getByRole("status")).toHaveText("Vaultwerk is locked.");
});

test("a browser that is not connected is not offered an unlock it can't ask for", async ({ browserApp }) => {
  await browserApp.start({ connected: false, paired: false, state: "locked" });
  const popup = await browserApp.openPopup();
  await expect(popup.getByRole("status")).toHaveText(
    "Vaultwerk is locked. Unlock it in its own window, then connect this browser here.",
  );
  await expect(popup.getByRole("button")).toHaveCount(0);
});

const OFF = "This browser must be connected in Vaultwerk's Settings. Turn on the browser connection there.";

test("with the connection off there is no unlock to ask for", async ({ browserApp }) => {
  await browserApp.start({ hasPin: false });
  const popup = await browserApp.openPopup();
  await expect(popup.getByRole("status")).toHaveText(OFF);
  await expect(popup.getByRole("button")).toHaveText(["Try again"]);
  expect(await browserApp.fake(() => fake.connections)).toBe(1);

  // Turned on, and this browser is still known.
  await browserApp.fake(() => (fake.hasPin = true));
  await popup.getByRole("button", { name: "Try again" }).click();
  await expect(popup.getByRole("status")).toHaveText("Connected. Vaultwerk is unlocked.");
});

test("an unlock that opens a vault without a connection says so", async ({ browserApp }) => {
  await browserApp.start({ state: "locked" });
  const popup = await browserApp.openPopup();
  await popup.getByRole("button", { name: "Unlock Vaultwerk" }).click();
  await expect.poll(() => browserApp.sent("unlock")).toHaveLength(1);
  await browserApp.fake(() => {
    fake.hasPin = false;
    fake.emit("locked");
  });
  await expect(popup.getByRole("status")).toHaveText(OFF);
  await expect(popup.getByRole("button", { name: "Unlock Vaultwerk" })).toHaveCount(0);
});

test("turned off between the look and the click, it says so instead of an error", async ({ browserApp }) => {
  await browserApp.start({ state: "locked" });
  const popup = await browserApp.openPopup();
  await expect(popup.getByRole("status")).toHaveText("Vaultwerk is locked.");
  await browserApp.fake(() => (fake.hasPin = false));
  await popup.getByRole("button", { name: "Unlock Vaultwerk" }).click();
  await expect(popup.getByRole("status")).toHaveText(OFF);
});

test("says when the browser connection is not set up", async ({ browserApp }) => {
  await browserApp.start({ hostMissing: true });
  const popup = await browserApp.openPopup();
  await expect(popup.getByRole("status")).toHaveText(
    "Vaultwerk is not set up for this browser. Turn on the browser connection in Vaultwerk's settings.",
  );
  await expect(popup.getByRole("button")).toHaveText(["Try again"]);
});

const SWITCH = "Stop the browser offering to save passwords";
const CARD_SWITCH = "Stop the browser saving and filling cards";
const settingOf = (app, name) => app.fake((wanted) => chrome.privacy.services[wanted].get({}), name);
const FREE = { value: true, levelOfControl: "controllable_by_this_extension" };
const STOPPED = { value: false, levelOfControl: "controlled_by_this_extension" };

for (const [name, setting, other] of [
  [SWITCH, "passwordSavingEnabled", "autofillCreditCardEnabled"],
  [CARD_SWITCH, "autofillCreditCardEnabled", "passwordSavingEnabled"],
]) {
  test(`a switch works, gives it back, and leaves the other alone: ${name}`, async ({ browserApp }) => {
    await browserApp.start();
    let popup = await browserApp.openPopup();
    const toggle = () => popup.getByRole("checkbox", { name });
    await expect(toggle()).toBeEnabled();
    await expect(toggle()).not.toBeChecked();
    // Nothing changes before the user's click.
    expect(await settingOf(browserApp, setting)).toMatchObject(FREE);
    await toggle().click();
    await expect(toggle()).toBeChecked();
    await expect.poll(() => settingOf(browserApp, setting)).toMatchObject(STOPPED);
    expect(await settingOf(browserApp, other)).toMatchObject(FREE);
    await expect(popup.getByRole("checkbox", { checked: true })).toHaveCount(1);

    await popup.close();
    popup = await browserApp.openPopup();
    await expect(toggle()).toBeChecked();
    await toggle().click();
    await expect(toggle()).not.toBeChecked();
    await expect.poll(() => settingOf(browserApp, setting)).toMatchObject(FREE);
    expect(await settingOf(browserApp, other)).toMatchObject(FREE);
  });

  const off =
    name === SWITCH
      ? "The browser does not offer to save passwords. Vaultwerk can't change this."
      : "The browser does not save or fill cards. Vaultwerk can't change this.";
  for (const [levelOfControl, value, text] of [
    ["not_controllable", true, "The browser's settings don't let Vaultwerk change this. Turn it off there yourself."],
    ["controlled_by_other_extensions", true, "Another extension decides this, so Vaultwerk can't change it."],
    ["not_controllable", false, off],
  ]) {
    test(`a switch is locked and says why: ${name}, ${levelOfControl}, ${value}`, async ({ browserApp }) => {
      await browserApp.start();
      const popup = await browserApp.context.newPage();
      // Only a policy or another extension could cause this for real.
      await popup.addInitScript(({ wanted, details }) => {
        window.changes = 0;
        const own = chrome.privacy.services[wanted];
        own.get = async () => details;
        own.set = own.clear = async () => ++window.changes;
      }, { wanted: setting, details: { levelOfControl, value } });
      await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
      const toggle = popup.getByRole("checkbox", { name });
      await expect(toggle).toBeDisabled();
      await expect(toggle).toBeChecked({ checked: !value });
      await expect(toggle).toHaveAccessibleDescription(text);
      await expect(popup.getByRole("checkbox", { name: name === SWITCH ? CARD_SWITCH : SWITCH })).toBeEnabled();
      expect(await popup.evaluate(() => window.changes)).toBe(0);
    });
  }
}

test("a status that does not come shows an error after 5 seconds", async ({ browserApp }) => {
  await browserApp.start({ clock: true, silent: ["status"] });
  const popup = await browserApp.openPopup();
  await expect.poll(() => browserApp.sent("status")).toHaveLength(1);
  await browserApp.fake(() => fake.advance(4900));
  await expect(popup.getByRole("status")).toHaveText("Checking the connection.");
  await browserApp.fake(() => fake.advance(200));
  await expect(popup.getByRole("status")).toHaveText("Vaultwerk did not answer.");
});

test("an approval has 2 minutes, and its prompt is taken back after that", async ({ browserApp }) => {
  await browserApp.start({ connected: false, paired: false, clock: true, approval: "wait" });
  const popup = await browserApp.openPopup();
  await popup.getByRole("button", { name: "Connect this browser" }).click();
  await expect(popup.getByRole("status")).toHaveText("Approve it in Vaultwerk.");
  await browserApp.fake(() => fake.advance(119_000));
  await expect(popup.getByRole("status")).toHaveText("Approve it in Vaultwerk.");
  expect(await browserApp.fake(() => fake.active !== null)).toBe(true);
  await browserApp.fake(() => fake.advance(2000));
  await expect(popup.getByRole("status")).toHaveText("Vaultwerk did not answer.");
  expect(await browserApp.fake(() => fake.active)).toBe(null);
});

test("what waits for the user or the vault gets 2 minutes, the short requests 5 seconds", async ({ browserApp }) => {
  const long = ["pair", "fill", "code", "save", "fillCard", "checkCard", "saveCard"];
  const short = ["find", "never", "findCards"];
  await browserApp.start({ clock: true, silent: [...long, ...short] });
  const answers = await browserApp.fake(async (types) => {
    const { request } = fake;
    const seen = {};
    for (const type of types) {
      (async () => (seen[type] = (await request(type)).error))();
    }
    await fake.advance(5000);
    const early = { ...seen };
    await fake.advance(115_000);
    return { early, late: seen };
  }, [...long, ...short]);
  const timedOut = (types) => Object.fromEntries(types.map((type) => [type, "timeout"]));
  expect(answers.early).toEqual(timedOut(short));
  expect(answers.late).toEqual(timedOut([...long, ...short]));
});

test("after the helper leaves, it tries again after 30 seconds", async ({ browserApp }) => {
  await browserApp.start({ clock: true });
  const popup = await browserApp.openPopup();
  await expect(popup.getByRole("status")).toHaveText("Connected. Vaultwerk is unlocked.");
  await browserApp.fake(() => fake.leave());
  await expect(popup.getByRole("status")).toHaveText("The connection to Vaultwerk was lost.");
  await browserApp.fake(() => fake.advance(29_000));
  expect(await browserApp.fake(() => fake.connections)).toBe(1);
  await browserApp.fake(() => fake.advance(1500));
  expect(await browserApp.fake(() => fake.connections)).toBe(2);
  await expect(popup.getByRole("status")).toHaveText("Connected. Vaultwerk is unlocked.");
});

test("after the helper leaves, the user's next action connects at once", async ({ browserApp }) => {
  await browserApp.start({ clock: true });
  const popup = await browserApp.openPopup();
  await expect(popup.getByRole("status")).toHaveText("Connected. Vaultwerk is unlocked.");
  await browserApp.fake(() => fake.leave());
  await popup.getByRole("button", { name: "Try again" }).click();
  await expect(popup.getByRole("status")).toHaveText("Connected. Vaultwerk is unlocked.");
  expect(await browserApp.fake(() => fake.connections)).toBe(2);
});

test("a helper that leaves in the middle of a request ends it", async ({ browserApp }) => {
  await browserApp.start({ silent: ["find"] });
  const error = await browserApp.fake(async () => {
    const { request } = fake;
    const reply = request("find");
    await new Promise((resolve) => setTimeout(resolve, 20));
    fake.leave();
    return (await reply).error;
  });
  expect(error).toBe("disconnected");
});

test("the browser is still connected after the worker restarts", async ({ browserApp }) => {
  // Vaultwerk knows the token this browser is about to get.
  await browserApp.start({ connected: false, paired: true });
  let popup = await browserApp.openPopup();
  await popup.getByRole("button", { name: "Connect this browser" }).click();
  await expect(popup.getByRole("status")).toHaveText("Connected. Vaultwerk is unlocked.");
  await browserApp.restart();
  popup = await browserApp.openPopup();
  await expect(popup.getByRole("status")).toHaveText("Connected. Vaultwerk is unlocked.");
});

test("a choice is a normal reply, ownVault an error", async ({ browserApp }) => {
  await browserApp.start({
    records: [
      { name: "Work", username: "arnold", address: "https://a.example.test", password: "made-up-one" },
      { name: "Shop", username: "vault", address: "https://shop.test", lacksOwn: true },
    ],
  });
  const [choice, own] = await browserApp.fake(async () => {
    const { request } = fake;
    const token = "dGVzdC10b2tlbi1ub3QtYS1zZWNyZXQ=";
    const login = { token, password: "made-up-two" };
    return [
      await request("save", { ...login, origin: "https://b.example.test", username: "arnold" }),
      await request("save", { ...login, origin: "https://shop.test", username: "vault" }),
    ];
  });
  expect(choice).toMatchObject({
    ok: true,
    result: "choose",
    canAdd: true,
    accounts: [{ name: "Work", username: "arnold", host: "a.example.test", sameHost: false }],
  });
  expect(own).toMatchObject({ ok: false, error: "ownVault" });
});
