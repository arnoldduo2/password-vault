// SPDX-License-Identifier: GPL-3.0-only

// The part of the popup that offers to save a password. The password itself is not here, only in the worker.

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
  const { title, note = "", named, main, second, silent, final } = PHASES[view.phase](view);
  element("title").textContent = title;
  element("site").textContent = view.host;
  const said = view.note ? (NOTES[view.note]?.(view) ?? errorText(view.note)) : note;
  element("note").textContent = view.unsure && !silent && !final ? `${said} ${UNSURE}`.trim() : said;
  // The same prompt with another note keeps what the user has typed or picked.
  const what = JSON.stringify([view.id, view.phase, view.accounts]);
  if (what === shown) {
    return;
  }
  shown = what;
  element("name").hidden = !named;
  element("username").value = view.username;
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
  element("never").hidden = Boolean(silent || final);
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
  const choice = message.choice === null ? { choice: Number(picked()?.value ?? 0) } : {};
  send({ id: view.id, ...message, ...named, ...choice });
}

for (const id of ["main", "second"]) {
  element(id).addEventListener("click", () => act(actions[id][1]));
}
for (const id of ["later", "never"]) {
  element(id).addEventListener("click", () => act({ do: id }));
}
