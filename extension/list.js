// SPDX-License-Identifier: GPL-3.0-only

// The list of logins or cards, in a frame over the page. The page can't read it, but could lay something over it to mislead the
// user. So a button works only after the browser has seen it uncovered for a moment.

import { errorText } from "./texts.js";

const SETTLE_MS = 300;

const STATES = {
  choose: "Choose a login to fill.",
  empty: "No logins are saved for this site.",
  chooseCode: "Choose a login to fill its 2FA code.",
  emptyCode: "No 2FA code is saved for this site.",
  chooseCard: "Choose a card to fill.",
  emptyCard: "No cards are saved in Vaultwerk.",
  suggest: "Vaultwerk offers to save it after you have sent the form.",
  making: "Making a password.",
  approving: "Approve it in Vaultwerk.",
  starting: "Vaultwerk is starting.",
  notPaired: "Connect this browser first: click the Vaultwerk icon in the toolbar.",
};
const ACTIONS = {
  locked: ["unlock", "Unlock Vaultwerk"],
  notRunning: ["launch", "Start Vaultwerk"],
  suggest: ["suggest", "Use a strong password"],
};
const NO_ACTION = [
  "choose", "empty", "chooseCode", "emptyCode", "chooseCard", "emptyCard", "making", "approving", "starting",
  "notPaired", "tooShort",
];
const COVERED = "The page covers this list, so it can't be used here.";

const status = document.getElementById("status");
const rows = document.getElementById("rows");
const port = chrome.runtime.connect({ name: "list" });

let text = status.textContent;
// Buttons the browser says are fully visible and uncovered, with the time since when.
const clear = new Map();

const isUsable = (button) => clear.has(button) && performance.now() - clear.get(button) >= SETTLE_MS;

function update() {
  let covered = false;
  for (const button of rows.querySelectorAll("button")) {
    button.setAttribute("aria-disabled", String(!isUsable(button)));
    covered ||= button.dataset.covered === "true";
  }
  const wanted = covered ? COVERED : text;
  if (status.textContent !== wanted) {
    status.textContent = wanted;
  }
}

const observer = new IntersectionObserver(
  (entries) => {
    for (const { target, isIntersecting, isVisible, intersectionRatio } of entries) {
      // A row that is only scrolled away is not covered.
      target.dataset.covered = String(isIntersecting && !isVisible);
      if (isVisible && intersectionRatio >= 0.9) {
        if (!clear.has(target)) {
          clear.set(target, performance.now());
          setTimeout(update, SETTLE_MS);
        }
      } else {
        clear.delete(target);
      }
    }
    update();
  },
  { threshold: [0, 0.9, 1], trackVisibility: true, delay: 100 },
);

function addButton(lines, message) {
  const button = document.createElement("button");
  button.type = "button";
  button.setAttribute("aria-disabled", "true");
  for (const [className, line] of lines) {
    const span = document.createElement("span");
    span.className = className;
    span.textContent = line;
    button.append(span);
  }
  button.addEventListener("click", (event) => {
    if (event.isTrusted && isUsable(button)) {
      port.postMessage(message);
    }
  });
  rows.append(button);
  observer.observe(button);
}

const linesOfLogin = ({ name, username, host }) => [
  ["name", name], ["quiet", username], ["host", host && `Saved for ${host}`],
];
const linesOfCard = ({ name, bank, lastFour, expired }) => [
  ["name", name], ["quiet", `${bank} ... ${lastFour}`.trim()], ["host", expired && "Expired"],
];

// `cards` for a card, else `accounts`.
function show({ state, note, accounts, cards }) {
  observer.disconnect();
  clear.clear();
  rows.replaceChildren();
  text = note ? errorText(note) : (STATES[state] ?? errorText(state));
  rows.setAttribute("aria-label", cards ? "Your cards" : "Logins for this site");
  (cards?.map(linesOfCard) ?? accounts.map(linesOfLogin)).forEach((lines, index) => {
    addButton(lines.filter(([, line]) => line), { do: "choose", index });
  });
  if (!NO_ACTION.includes(state)) {
    const [action, label] = ACTIONS[state] ?? ["refresh", "Try again"];
    addButton([["name", label]], { do: action });
  }
  update();
  // Not a row: a page could get the user to press Enter just when the list opens.
  rows.focus();
}

port.onMessage.addListener(show);
port.postMessage({ list: location.hash.slice(1) });

addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    port.postMessage({ do: "close" });
    return;
  }
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
  if (step) {
    const buttons = [...rows.querySelectorAll("button")];
    const current = buttons.indexOf(document.activeElement);
    const next = current < 0 && step < 0 ? -1 : current + step;
    buttons[(next + buttons.length) % buttons.length]?.focus();
    event.preventDefault();
  }
});
