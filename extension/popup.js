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
  off: {
    text: "This browser must be connected in Vaultwerk's Settings. Turn on the browser connection there.",
    button: "refresh",
  },
  notRunning: { text: errorText("notRunning"), button: "launch" },
};
const BUTTONS = ["launch", "pair", "unlock", "refresh"];

const port = chrome.runtime.connect({ name: "popup" });

function showConnection({ state, note }) {
  const { text, button } = STATES[state] ?? { text: errorText(state), button: "refresh" };
  element("connection").dataset.state = state === "connected" ? "on" : state === "checking" ? "wait" : "off";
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

// --- What the browser itself saves ---

// The switch `id` turns the browser's `setting` off. `offText` is for a browser that has it off by itself.
async function connectSwitch(id, setting, offText) {
  const toggle = element(id);

  async function show() {
    const { value, levelOfControl } = await setting.get({});
    const ours = ["controllable_by_this_extension", "controlled_by_this_extension"].includes(levelOfControl);
    toggle.checked = !value;
    toggle.disabled = !ours;
    let note = "";
    if (!ours && !value) {
      note = `${offText} Vaultwerk can't change this.`;
    } else if (levelOfControl === "controlled_by_other_extensions") {
      note = "Another extension decides this, so Vaultwerk can't change it.";
    } else if (!ours) {
      note = "The browser's settings don't let Vaultwerk change this. Turn it off there yourself.";
    }
    element(`${id}-note`).textContent = note;
  }

  toggle.addEventListener("change", async () => {
    try {
      // Given back, not turned on: the browser then does what the user had chosen there.
      await (toggle.checked ? setting.set({ value: false }) : setting.clear({}));
    } finally {
      // Shows what the browser made of it.
      await show();
    }
  });
  await show();
}

const { passwordSavingEnabled, autofillCreditCardEnabled } = chrome.privacy.services;
// One that fails does not keep the other from working.
await Promise.allSettled([
  connectSwitch("saving", passwordSavingEnabled, "The browser does not offer to save passwords."),
  connectSwitch("cards", autofillCreditCardEnabled, "The browser does not save or fill cards."),
]);

// The user can change or remove the keys in the browser's settings.
const { shortcut } = (await chrome.commands.getAll()).find(({ name }) => name === "show-logins") ?? {};
if (shortcut) {
  element("shortcut").textContent = `In a login field, press ${shortcut} to see your logins.`;
}
