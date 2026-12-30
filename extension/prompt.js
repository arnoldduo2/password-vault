// SPDX-License-Identifier: GPL-3.0-only

// The part of the popup that offers to save a password or a card. The password itself is not here, only in the worker,
// and neither are the card's number and security code.

import { errorText } from "./texts.js";

// The popup can open while the user is clicking or typing elsewhere.
const GUARD_MS = 500;

const element = (id) => document.getElementById(id);

const NOTES = {
  saved: () => "Saved in Vaultwerk.",
  updated: () => "Password updated in Vaultwerk.",
  notSaved: ({ host }) => `The password for ${host} was not saved.`,
  starting: () => "Vaultwerk is starting.",
  unlocking: () => "Unlock Vaultwerk. The password is saved after that.",
};
const FINAL_BUTTONS = { later: "Close" };
const UNSURE = "Save it only if the website accepted it.";
const SAVE_TITLE ="Save this password to Vaultwerk?";
const updateTitle = ({ username, host }) => `Update password for ${username || host}?`;

// By phase: the title, a note, whether the user name can be changed, and the buttons with what they ask for.
const PHASES = {
  held: () => ({
    title: SAVE_TITLE, note: "Vaultwerk made it for this site. It asks again when you have sent the form.", named: true,
    main: ["Save", { do: "save" }],
  }),
  new: () => ({ title: SAVE_TITLE, named: true, main: ["Save", { do: "save" }] }),
  changed: (view) => ({ title: updateTitle(view), main: ["Update password", { do: "save" }] }),
  choose: (view) => {
    const update = ["Update the saved one", { do: "save", choice: null }];
    return view.canAdd
      ? { title: SAVE_TITLE, main: ["Save as a new login", { do: "save", choice: "new" }], second: update }
      : { title: updateTitle(view), main: update };
  },
  locked: () => ({
    title: SAVE_TITLE, note: errorText("locked"), named: true, main: ["Unlock and save", { do: "unlock" }],
  }),
  notRunning: () => ({
    title: SAVE_TITLE, note: errorText("notRunning"), named: true, main: ["Start Vaultwerk", { do: "launch" }],
  }),
  retry: () => ({ title: SAVE_TITLE, named: true, main: ["Try again", { do: "retry" }] }),
  checking: () => ({ title: SAVE_TITLE, note: "Asking Vaultwerk.", silent: true }),
  saving: () => ({ title: "Saving the password", note: "If Vaultwerk asks, approve it there.", silent: true }),
  message: () => ({ title: "Vaultwerk", final: true }),
};

// The same for a card. `parts`: its own fields that can be changed.
const CARD_NOTES = {
  ...NOTES,
  same: () => "This card is already in Vaultwerk.",
  updated: () => "Card updated in Vaultwerk.",
  notSaved: () => "The card was not saved.",
  unlocking: () => "Unlock Vaultwerk. The card is saved after that.",
  badExpiry: () => "Enter the expiry as MM/YYYY.",
  limit: () => "Vaultwerk no longer compares cards with the same last four digits until the next unlock.",
};
const CARD_TITLE = "Save this card to Vaultwerk?";
const CARD_PARTS = ["name", "expires", "code"];
const CARD_PHASES = {
  new: () => ({ title: CARD_TITLE, parts: CARD_PARTS, main: ["Save", { do: "save" }] }),
  // The name stays as it is stored.
  changed: ({ hasCode }) => ({
    title: "Update this card?",
    note: `The stored security code is removed${hasCode ? " unless you save the new one" : ""}.`,
    parts: ["expires", "code"],
    main: ["Update card", { do: "save" }],
  }),
  locked: () => ({
    title: CARD_TITLE, note: errorText("locked"), parts: CARD_PARTS, main: ["Unlock and save", { do: "unlock" }],
  }),
  notRunning: () => ({
    title: CARD_TITLE, note: errorText("notRunning"), parts: CARD_PARTS, main: ["Start Vaultwerk", { do: "launch" }],
  }),
  retry: () => ({ title: CARD_TITLE, parts: CARD_PARTS, main: ["Try again", { do: "retry" }] }),
  checking: () => ({ title: CARD_TITLE, note: "Asking Vaultwerk.", silent: true }),
  saving: () => ({ title: "Saving the card", note: "If Vaultwerk asks, approve it there.", silent: true }),
  message: () => ({ title: "Vaultwerk", final: true }),
};

let shown = "";
let view = null;
let actions = {};
let send = () => {};

const picked = () => element("choices").querySelector("input:checked");

function addChoice({ name, username, host }, index, only) {
  const label = document.createElement("label");
  const text = document.createElement("span");
  for (const [className, line] of [["name", name], ["quiet", username], ["host", host]]) {
    const part = document.createElement("span");
    part.className = className;
    part.textContent = line;
    text.append(part);
  }
  if (!only) {
    const radio = document.createElement("input");
    radio.type = "radio";
    radio.name = "account";
    radio.value = String(index);
    radio.addEventListener("change", enable);
    label.append(radio);
  }
  label.append(text);
  element("choices").append(label);
}

const needsPick = ([, message]) => message.choice === null && view.accounts.length > 1 && !picked();

let guarded = false;
function enable() {
  for (const id of ["main", "second"]) {
    element(id).disabled = guarded || Boolean(actions[id] && needsPick(actions[id]));
  }
  for (const id of ["later", "never"]) {
    element(id).disabled = guarded;
  }
}

export function showPrompt(next, callback) {
  send = callback;
  view = next;
  element("prompt").hidden = view === null;
  if (view === null) {
    shown = "";
    return;
  }
  const isCard = view.subject === "card";
  const { title, note = "", named, parts = [], main, second, silent, final } = (isCard ? CARD_PHASES : PHASES)[view.phase](view);
  element("title").textContent = title;
  element("site").textContent = view.host;
  const said = view.note ? ((isCard ? CARD_NOTES : NOTES)[view.note]?.(view) ?? errorText(view.note)) : note;
  element("note").textContent = view.unsure && !silent && !final ? `${said} ${UNSURE}`.trim() : said;
  // The same prompt with another note keeps what the user has typed or picked.
  const what = JSON.stringify([view.id, view.phase, view.accounts]);
  if (what === shown) {
    return;
  }
  shown = what;
  element("name").hidden = !named;
  element("username").value = view.username ?? "";
  element("card-name").hidden = !parts.includes("name");
  element("card").value = view.name ?? "";
  element("card-expires").hidden = !parts.includes("expires");
  element("expires").value = view.expires ?? "";
  element("code-label").hidden = !(parts.includes("code") && view.hasCode);
  element("code").checked = Boolean(view.savesCode);
  const isChoice = view.phase === "choose";
  element("choices").hidden = !isChoice;
  element("choices").replaceChildren(element("question"));
  if (isChoice) {
    // Without a user name any login of the site can be meant.
    const which = view.username ? "with this user name" : "for this site";
    element("question").textContent = `${view.accounts.length > 1 ? "Saved logins" : "Saved login"} ${which}`;
    view.accounts.forEach((account, index) => addChoice(account, index, view.accounts.length === 1));
  }
  actions = { main, second };
  for (const id of ["main", "second"]) {
    element(id).hidden = !actions[id];
    element(id).textContent = actions[id]?.[0] ?? "";
  }
  element("later").hidden = Boolean(silent);
  element("later").textContent = final ? FINAL_BUTTONS.later : "Not now";
  // A card is not tied to a site.
  element("never").hidden = Boolean(silent || final || isCard);
  guarded = true;
  enable();
  setTimeout(() => {
    if (shown === what) {
      guarded = false;
      enable();
    }
  }, GUARD_MS);
}

function act(message) {
  const named = element("name").hidden ? {} : { username: element("username").value };
  const card = {
    ...(!element("card-name").hidden && { name: element("card").value }),
    ...(!element("card-expires").hidden && { expires: element("expires").value }),
    ...(!element("code-label").hidden && { savesCode: element("code").checked }),
  };
  const choice = message.choice === null ? { choice: Number(picked()?.value ?? 0) } : {};
  send({ id: view.id, ...message, ...named, ...card, ...choice });
}

for (const id of ["main", "second"]) {
  element(id).addEventListener("click", () => act(actions[id][1]));
}
for (const id of ["later", "never"]) {
  element(id).addEventListener("click", () => act({ do: id }));
}
