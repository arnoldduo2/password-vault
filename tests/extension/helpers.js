// SPDX-License-Identifier: GPL-3.0-only

// Starts Playwright's own Chromium with a copy of the extension. In the copy only transport.js differs: the fake helper
// of fake-native.js is loaded before it.

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test: base, chromium, expect } = require("@playwright/test");
const { startServer } = require("./server.js");

const EXTENSION = path.join(__dirname, "..", "..", "extension");
const EXTENSION_ID = "agnnphjoeifpghfioeffabcnmheopjng";

function copyExtension(folder, setup) {
  const copy = path.join(folder, "extension");
  fs.cpSync(EXTENSION, copy, { recursive: true });
  const transport = path.join(copy, "transport.js");
  fs.writeFileSync(path.join(copy, "fake-setup.js"), `globalThis.fakeSetup = ${JSON.stringify(setup)};\n`);
  fs.copyFileSync(path.join(__dirname, "fake-native.js"), path.join(copy, "fake-native.js"));
  fs.writeFileSync(
    transport,
    `import "./fake-setup.js";\nimport "./fake-native.js";\n${fs.readFileSync(transport, "utf8")}\nfake.request = request;\n`,
  );
  return copy;
}

class Browser {
  constructor(folder, server) {
    this.folder = folder;
    this.server = server;
  }

  // `setup` changes what the fake Vaultwerk starts with. `connected: false` leaves the browser without a token.
  async start({ connected = true, ...setup } = {}) {
    this.setup = setup;
    const copy = copyExtension(this.folder, setup);
    this.context = await chromium.launchPersistentContext(path.join(this.folder, "profile"), {
      channel: "chromium",
      headless: true,
      ignoreHTTPSErrors: true,
      args: [
        `--disable-extensions-except=${copy}`,
        `--load-extension=${copy}`,
        `--host-resolver-rules=${this.server.hostRules}`,
      ],
    });
    this.worker = this.context.serviceWorkers()[0] ?? (await this.context.waitForEvent("serviceworker"));
    if (connected) {
      await this.worker.evaluate(
        (token) => chrome.storage.local.set({ token }),
        "dGVzdC10b2tlbi1ub3QtYS1zZWNyZXQ=",
      );
    }
    return this;
  }

  // Ends the worker and everything it knew, and starts a new one with a new fake Vaultwerk. The browser restarts with it:
  // when only the worker is stopped, this Chromium no longer answers Playwright.
  async restart() {
    await this.context.close();
    // The same setup: the browser keeps the worker's files of an extension whose version did not change.
    return this.start({ ...this.setup, connected: false });
  }

  // The popup's page in a tab of its own: Playwright can't reach into the real toolbar popup.
  async openPopup() {
    const popup = await this.context.newPage();
    await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
    return popup;
  }

  async closeToolbarPopup() {
    const session = await this.context.newCDPSession(this.context.pages()[0]);
    const { targetInfos } = await session.send("Target.getTargets");
    for (const { url, attached, targetId } of targetInfos) {
      if (url.endsWith("/popup.html") && !attached) {
        await session.send("Target.closeTarget", { targetId });
      }
    }
    await session.detach();
    await expect.poll(() => this.toolbarPopup()).toBeNull();
  }

  // What the real toolbar popup shows, or null while it is not open.
  async toolbarPopup() {
    const session = await this.context.newCDPSession(this.context.pages()[0]);
    try {
      const { targetInfos } = await session.send("Target.getTargets");
      const target = targetInfos.find(({ url, attached }) => url.endsWith("/popup.html") && !attached);
      if (!target) {
        return null;
      }
      const { sessionId } = await session.send("Target.attachToTarget", { targetId: target.targetId });
      const answer = new Promise((resolve) => session.once("Target.receivedMessageFromTarget", resolve));
      const params = { expression: "document.body.innerText", returnByValue: true };
      await session.send("Target.sendMessageToTarget", {
        sessionId,
        message: JSON.stringify({ id: 1, method: "Runtime.evaluate", params }),
      });
      return JSON.parse((await answer).message).result.result.value;
    } finally {
      await session.detach();
    }
  }

  // Runs in the worker, where `fake` is the fake Vaultwerk.
  fake(callback, argument) {
    return this.worker.evaluate(callback, argument);
  }

  sent(type) {
    return this.worker.evaluate((wanted) => fake.sent(wanted), type);
  }

  // Everything the extension has stored.
  stored() {
    return this.worker.evaluate(async () =>
      JSON.stringify([await chrome.storage.local.get(null), await chrome.storage.session.get(null)]),
    );
  }

  async page(url) {
    const page = this.context.pages().find((open) => open.url() === "about:blank") ?? (await this.context.newPage());
    await page.goto(url);
    return page;
  }

  async stop() {
    await this.context?.close();
  }
}

const test = base.extend({
  server: [
    // eslint-disable-next-line no-empty-pattern
    async ({}, use) => {
      const server = await startServer();
      await use(server);
      await server.stop();
    },
    { scope: "worker" },
  ],
  browserApp: async ({ server }, use) => {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), "vaultwerk-extension-"));
    const app = new Browser(folder, server);
    try {
      await use(app);
    } finally {
      await app.stop();
      fs.rmSync(folder, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    }
  },
});

// --- The mark and the list in a page ---

const marks = (page) => page.locator("vaultwerk-mark");

// Clicks the mark in a field with the mouse: it is in a closed shadow root, out of reach for selectors. `frame`: the one
// the field is in, when that is not the page's own.
async function clickMark(page, field, frame = page) {
  const input = frame.locator(field);
  await expect
    .poll(async () => {
      const box = await input.boundingBox();
      for (const mark of await marks(frame).all()) {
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

// Runs code where the content script runs, as an attacker would who has taken over the page's process. `page` can also be
// a frame of another site, which has a process of its own.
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

module.exports = { test, expect, EXTENSION_ID, marks, clickMark, listFrame, openList, noList, inContentScript };
