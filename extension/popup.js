// SPDX-License-Identifier: GPL-3.0-only

import { showPrompt } from "./prompt.js";
import { errorText } from "./texts.js";

const element = (id) => document.getElementById(id);

const STATES = {
  checking: { text: "Checking the connection." },
  starting: { text: "Vaultwerk is starting." },
  approving: { text: "Approve it in Vaultwerk." },
  connected: { text: "Connected. Vaultwerk is unlocked." },
  connect: { text: errorText("notPaired"), button: "pair" },
  locked: { text: errorText("locked"), button: "unlock" },
  lockedUnpaired: {
    text: "Vaultwerk is locked. Unlock it in its own window, then connect this browser here.",
  },
  notRunning: { text: errorText("notRunning"), button: "launch" },
};
const BUTTONS = ["launch", "pair", "unlock", "refresh"];

const port = chrome.runtime.connect({ name: "popup" });

function showConnection({ state, note }) {
  const { text, button } = STATES[state] ?? { text: errorText(state), button: "refresh" };
  element("status").textContent = note ? errorText(note) : text;
  for (const id of BUTTONS) {
    element(id).hidden = id !== button;
  }
  element("shortcut").hidden = state !== "connected";
}

port.onMessage.addListener(({ connection, prompt }) => {
  element("connection").hidden = prompt !== null;
  showConnection(connection);
  showPrompt(prompt, (message) => port.postMessage(message));
});

for (const id of BUTTONS) {
  element(id).addEventListener("click", () => port.postMessage({ do: id }));
}

// The user can change or remove the keys in the browser's settings.
const { shortcut } = (await chrome.commands.getAll()).find(({ name }) => name === "show-logins") ?? {};
if (shortcut) {
  element("shortcut").textContent = `In a login field, press ${shortcut} to see your logins.`;
}
