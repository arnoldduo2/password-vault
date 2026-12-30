// SPDX-License-Identifier: GPL-3.0-only

// The connection to Vaultwerk, through the helper the browser starts for this extension. Worker only.

const HOST = "com.vaultwerk.bridge";
const VERSION = 1;

const SHORT_LIMIT = 5000;
const LONG_LIMIT = 2 * 60 * 1000;
// These wait for the user, or for the vault to be decrypted.
const LONG = new Set(["pair", "unlock", "fill", "code", "check", "save", "fillCard", "checkCard", "saveCard"]);

let port = null;
let lastId = 0;
const waiting = new Map();
const stateCallbacks = [];

function finish(id, reply) {
  const request = waiting.get(id);
  if (request) {
    waiting.delete(id);
    clearTimeout(request.timer);
    request.resolve(reply);
  }
}

function tell(state) {
  for (const callback of stateCallbacks) {
    callback(state);
  }
}

function connect() {
  const opened = chrome.runtime.connectNative(HOST);
  opened.onMessage.addListener((message) => {
    if (port !== opened || message?.v !== VERSION) {
      return;
    }
    if (message.event === "state") {
      tell(message.state);
      return;
    }
    finish(message.id, message);
    if (message.error === "notRunning") {
      // Without Vaultwerk the helper has nothing to do, and an open one would stand in the way of an update.
      disconnect();
    }
  });
  opened.onDisconnect.addListener(() => {
    // The browser's own reason; it never holds anything from the vault.
    const reason = chrome.runtime.lastError?.message ?? "";
    if (port !== opened) {
      return;
    }
    port = null;
    const error = /not found|forbidden|failed to start/i.test(reason) ? "hostMissing" : "disconnected";
    for (const id of [...waiting.keys()]) {
      finish(id, { ok: false, error });
    }
    tell(error);
  });
  return opened;
}

function disconnect() {
  if (port && waiting.size === 0) {
    const old = port;
    port = null;
    old.disconnect();
  }
}

// Resolves with Vaultwerk's reply, or with { ok: false, error } when there is none.
export function request(type, fields = {}) {
  return new Promise((resolve) => {
    const id = ++lastId;
    const timer = setTimeout(
      () => {
        finish(id, { ok: false, error: "timeout" });
        // Also closes the prompt that is still open in Vaultwerk, so that nothing is approved for nobody.
        disconnect();
      },
      LONG.has(type) ? LONG_LIMIT : SHORT_LIMIT,
    );
    waiting.set(id, { resolve, timer });
    try {
      port ??= connect();
      port.postMessage({ ...fields, v: VERSION, id, type });
    } catch {
      finish(id, { ok: false, error: "disconnected" });
    }
  });
}

// `callback` is told "locked" or "unlocked" by Vaultwerk, and "disconnected" or "hostMissing" when the helper is gone.
export function onState(callback) {
  stateCallbacks.push(callback);
}
