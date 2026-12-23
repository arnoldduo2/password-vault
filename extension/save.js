// SPDX-License-Identifier: GPL-3.0-only

// Passwords the user has just submitted, from the page to the prompt in the popup to Vaultwerk. Worker only.
//
// They are kept in variables here and nowhere else, for 5 minutes at most. If the browser stops the worker they are gone
// and nothing is saved.

import { launch, refresh, unlock, watchConnection } from "./connection.js";
import { isWholeSite, pageOf } from "./pages.js";
import { ask } from "./vault.js";

const KEEP_MS = 5 * 60 * 1000;
const SETTLE_MS = 3000;
const ANSWER_MS = 60 * 1000;
const AWAKE_MS = 20 * 1000;
const MAX_OFFERS = 10;

// User names by tab and origin, from the first step of a login or from a fill: { username, timer }.
const usernames = new Map();
// Submitted, and not known yet whether it worked.
const pending = new Set();
// What the prompt is about, the first one now:
// { id, page, username, password, phase, note, accounts, canAdd, wanted, asked }.
// `phase` is "checking", "new", "changed", "choose", "locked", "notRunning", "retry", "saving", or "message" at the end.
// `wanted`: the user has said to save it, and only the lock is in the way. `asked`: the user knows of it.
let offers = [];
let changed = () => {};

// --- Staying awake ---

let awake = null;
function stayAwake() {
  const needed = usernames.size + pending.size + offers.length > 0;
  if (needed && awake === null) {
    // The browser stops an idle worker after 30 seconds, unless it calls the browser now and then.
    awake = setInterval(() => chrome.runtime.getPlatformInfo(), AWAKE_MS);
  } else if (!needed && awake !== null) {
    clearInterval(awake);
    awake = null;
  }
}

// --- The user name of an earlier step ---

const keyOf = (page) => `${page.tab} ${page.origin}`;

export function rememberUsername(page, username) {
  const key = keyOf(page);
  clearTimeout(usernames.get(key)?.timer);
  const timer = setTimeout(() => {
    usernames.delete(key);
    stayAwake();
  }, KEEP_MS);
  usernames.set(key, { username, timer });
  stayAwake();
}

export async function onUsername(sender, username) {
  const page = pageOf(sender);
  if (page && typeof username === "string" && username && (await isWholeSite(page))) {
    rememberUsername(page, username);
  }
}

// --- From a submission to an offer ---

// Whether the page that is in the tab now asks for a password again, as after a login that failed.
async function asksPassword(page) {
  let limit;
  // A page that never finishes loading must not keep the password here.
  const tooLong = new Promise((resolve) => {
    limit = setTimeout(() => resolve(true), ANSWER_MS);
  });
  try {
    const answer = chrome.tabs.sendMessage(page.tab, { type: "asksPassword" }, { frameId: page.frame });
    return (await Promise.race([answer, tooLong])) === true;
  } catch {
    return false;
  } finally {
    clearTimeout(limit);
  }
}

// The page's script opens a port when a form is submitted. It says whether the form went away; or else the port closes
// because the page did.
export function serveSubmission(port) {
  const page = pageOf(port.sender);
  const submission = { login: null };
  const allowed = isWholeSite(page);
  pending.add(submission);
  stayAwake();
  let decided = false;

  const decide = async (worked) => {
    if (decided) {
      return;
    }
    decided = true;
    clearTimeout(limit);
    const { login } = submission;
    if (login && (await allowed) && (await worked())) {
      offer(page, login);
    }
    submission.login = null;
    pending.delete(submission);
    stayAwake();
  };
  const limit = setTimeout(() => {
    decide(() => false);
    port.disconnect();
  }, ANSWER_MS);

  port.onMessage.addListener((message) => {
    if (typeof message?.password === "string" && typeof message.username === "string" && !submission.login) {
      const username = message.username || (usernames.get(keyOf(page))?.username ?? "");
      submission.login = { username, password: message.password };
    } else if (typeof message?.gone === "boolean") {
      decide(() => message.gone);
      port.disconnect();
    }
  });
  port.onDisconnect.addListener(() =>
    decide(async () => {
      await new Promise((resolve) => setTimeout(resolve, SETTLE_MS));
      return !(await asksPassword(page));
    }),
  );
}

function offer(page, { username, password }) {
  const one = {
    id: crypto.randomUUID(),
    page,
    username,
    password,
    phase: "checking",
    note: "",
    accounts: [],
    canAdd: false,
    wanted: false,
    asked: false,
  };
  // A second try on the same site replaces the first.
  offers.filter(({ page: other, phase }) => phase !== "saving" && keyOf(other) === keyOf(page)).forEach(drop);
  if (offers.length >= MAX_OFFERS) {
    return;
  }
  offers.push(one);
  setTimeout(() => expire(one), KEEP_MS);
  stayAwake();
  check(one);
}

const isLive = (one) => offers.includes(one) && one.password !== null;

function drop(one) {
  one.password = null;
  one.accounts = [];
  offers = offers.filter((other) => other !== one);
  stayAwake();
  update();
}

// The last thing said about it; the password is gone. `isNews`: the user has to hear of it, also with the popup closed.
function finish(one, note, isNews) {
  if (!isNews && !popupOpen()) {
    drop(one);
    return;
  }
  one.password = null;
  one.accounts = [];
  one.phase = "message";
  one.note = note;
  update();
  if (isNews) {
    open();
  }
}

function present(one, phase, note = "") {
  one.asked = true;
  one.phase = phase;
  one.note = note;
  update();
  open();
}

function expire(one) {
  if (!isLive(one)) {
    return;
  }
  if (["locked", "notRunning"].includes(one.phase) || (one.phase === "checking" && one.wanted)) {
    finish(one, "notSaved", true);
  } else if (one.phase === "saving") {
    // Vaultwerk has it already. Whatever it answers, there is no other try.
    one.password = null;
  } else {
    drop(one);
  }
}

// Asks Vaultwerk what is known about the login.
async function check(one) {
  const { page, username, password, wanted } = one;
  one.phase = "checking";
  one.note = "";
  update();
  const reply = await ask("check", { origin: page.origin, username, password });
  if (!isLive(one)) {
    return;
  }
  if (reply.ok) {
    if (reply.result === "same" || reply.result === "never") {
      drop(one);
    } else if (reply.result === "choose") {
      showChoice(one, reply);
    } else if (wanted) {
      save(one, {});
    } else {
      present(one, reply.result);
    }
  } else if (["locked", "notRunning"].includes(reply.error)) {
    present(one, reply.error);
  } else if (reply.error === "limit") {
    // Vaultwerk no longer compares, but it can still save.
    present(one, "changed", "limit");
  } else if (["notPaired", "badRequest", "hostMissing"].includes(reply.error)) {
    drop(one);
  } else {
    present(one, "retry", reply.error);
  }
}

function showChoice(one, { accounts, canAdd }, note = "") {
  one.accounts = accounts;
  one.canAdd = canAdd;
  one.wanted = false;
  present(one, "choose", note);
}

// `choice`: "new", the number of one of the accounts, or nothing.
async function save(one, { choice }) {
  const before = one.phase;
  const fields = { origin: one.page.origin, username: one.username, password: one.password };
  if (choice === "new") {
    fields.asNew = true;
  } else if (choice !== undefined) {
    fields.handle = one.accounts[choice].handle;
  }
  one.phase = "saving";
  one.note = "";
  update();
  let reply = await ask("save", fields);
  let note = "";
  if (reply.error === "expired" && isLive(one)) {
    // The handles are too old. Without a choice Vaultwerk gives new ones.
    note = "expired";
    delete fields.asNew;
    delete fields.handle;
    reply = await ask("save", fields);
  }
  if (!offers.includes(one)) {
    return;
  }
  if (reply.ok && reply.result !== "choose") {
    // Nobody has to be told again after approving it in Vaultwerk.
    finish(one, reply.result, false);
  } else if (reply.error === "ownVault") {
    finish(one, "ownVault", true);
  } else if (one.password === null) {
    // The 5 minutes were over in the meantime.
    finish(one, "notSaved", true);
  } else if (reply.ok) {
    showChoice(one, reply, note);
  } else if (reply.error === "locked" || reply.error === "notRunning") {
    present(one, reply.error);
  } else if (fields.handle !== undefined) {
    // The handle is used up. Only a `check` gives new ones without saving anything.
    const { error } = reply;
    const again = await ask("check", { origin: fields.origin, username: fields.username, password: fields.password });
    if (isLive(one) && again.result === "choose") {
      showChoice(one, again, error);
    } else if (isLive(one)) {
      present(one, "retry", error);
    } else if (offers.includes(one)) {
      finish(one, "notSaved", true);
    }
  } else {
    present(one, before === "checking" ? "retry" : before, reply.error);
  }
}

// --- The prompt ---

let popupOpen = () => false;

async function open() {
  if (popupOpen()) {
    return;
  }
  try {
    await chrome.action.openPopup();
  } catch {
    // For example while the browser is not in front. The badge says that something waits.
  }
}

// Those the user has to be asked about, or has answered.
const visible = () => offers.filter(({ asked }) => asked);

function update() {
  const { length } = visible();
  chrome.action.setBadgeText({ text: length > 0 ? String(length) : "" });
  changed();
}

// What the popup shows: never the password or a handle.
export function promptView() {
  const [one] = visible();
  if (!one) {
    return null;
  }
  return {
    id: one.id,
    phase: one.phase,
    note: one.note,
    host: new URL(one.page.origin).host,
    username: one.username,
    canAdd: one.canAdd,
    accounts: one.accounts.map(({ name, username, host }) => ({ name, username, host })),
  };
}

export function watchPrompt(callback, isPopupOpen) {
  changed = callback;
  popupOpen = isPopupOpen;
}

export function popupClosed() {
  // A message has been read.
  offers.filter(({ phase }) => phase === "message").forEach(drop);
}

const ACTIONS = {
  async save(one, { choice }) {
    const isKnown =
      choice === undefined ||
      (choice === "new" && one.canAdd) ||
      (Number.isInteger(choice) && one.accounts[choice] !== undefined);
    if (isKnown && (one.phase === "choose" ? choice !== undefined : ["new", "changed"].includes(one.phase))) {
      await save(one, { choice });
    }
  },
  async retry(one) {
    await check(one);
  },
  async unlock(one) {
    one.wanted = true;
    const reply = await unlock();
    if (isLive(one) && one.phase === "locked") {
      one.note = reply.ok ? "unlocking" : reply.error;
      update();
      if (reply.ok) {
        // It can have been unlocked before this.
        await refresh();
      }
    }
  },
  async launch(one) {
    one.wanted = true;
    one.note = "starting";
    update();
    if ((await launch()) === "notRunning" && isLive(one)) {
      present(one, "notRunning", "startFailed");
    }
  },
  async never(one) {
    const reply = await ask("never", { origin: one.page.origin });
    if (reply.ok) {
      drop(one);
    } else if (isLive(one)) {
      present(one, one.phase, reply.error);
    }
  },
  later: drop,
};

// `message` names the offer it is about: another one can have taken its place.
export function answerPrompt(message) {
  const one = offers.find(({ id }) => id === message.id);
  if (!one || ["saving", "checking"].includes(one.phase) || (!isLive(one) && message.do !== "later")) {
    return;
  }
  if (typeof message.username === "string" && one.phase !== "changed" && one.phase !== "choose") {
    one.username = message.username.trim();
  }
  ACTIONS[message.do](one, message);
}

export const isPromptAction = (name) => Object.hasOwn(ACTIONS, name);

// A badge from before the browser stopped the worker is about something that is gone.
update();

// Goes on with what waits as soon as Vaultwerk is there and unlocked.
watchConnection(
  ({ state }) => {
    for (const one of offers.filter(isLive)) {
      if (state === "connected" && ["locked", "notRunning"].includes(one.phase)) {
        check(one);
      } else if (state === "locked" && one.phase === "notRunning") {
        present(one, "locked");
      }
    }
  },
  () => offers.some(({ phase }) => ["locked", "notRunning"].includes(phase)),
);
