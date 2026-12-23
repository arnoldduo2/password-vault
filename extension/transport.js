// SPDX-License-Identifier: GPL-3.0-only

// The connection to Vaultwerk, through the helper the browser starts for this extension. Worker only.

const HOST = "com.vaultwerk.bridge";
const VERSION = 1;

let port = null;
let lastId = 0;
const waiting = new Map();
const stateCallbacks = [];

function fail(error) {
  const requests = [...waiting.values()];
  waiting.clear();
  for (const { resolve } of requests) {
    resolve({ ok: false, error });
  }
}

function connect() {
  const opened = chrome.runtime.connectNative(HOST);
  opened.onMessage.addListener((message) => {
    if (message?.v !== VERSION) {
      return;
    }
    if (message.event === "state") {
      for (const callback of stateCallbacks) {
        callback(message.state);
      }
      return;
    }
    const request = waiting.get(message.id);
    waiting.delete(message.id);
    request?.resolve(message);
    if (message.error === "notRunning") {
      // Without Vaultwerk the helper has nothing to do, and an open one would stand in the way of an update.
      disconnect(opened);
    }
  });
  opened.onDisconnect.addListener(() => {
    // The browser's own reason, such as a helper it can't find; it never holds anything from the vault.
    const reason = chrome.runtime.lastError?.message;
    if (port === opened) {
      port = null;
      fail(reason ? `disconnected: ${reason}` : "disconnected");
    }
  });
  return opened;
}

function disconnect(opened) {
  if (port === opened && waiting.size === 0) {
    port = null;
    opened.disconnect();
  }
}

// Resolves with Vaultwerk's reply, or with { ok: false, error } when there is none.
export function request(type, fields = {}) {
  return new Promise((resolve) => {
    const id = ++lastId;
    waiting.set(id, { resolve });
    port ??= connect();
    port.postMessage({ v: VERSION, id, type, ...fields });
  });
}

export function onState(callback) {
  stateCallbacks.push(callback);
}
