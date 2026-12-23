// SPDX-License-Identifier: GPL-3.0-only

// Passwords the user has just submitted, from the page to the prompt in the popup to Vaultwerk. Worker only.
//
// They are kept in variables here and nowhere else, for 5 minutes at most. A password Vaultwerk has made is kept from the
// moment it goes to the page, and those 5 minutes begin when its form is gone. If the browser stops the worker they are
// gone and nothing is saved.

import { connectionView, launch, refresh, unlock, watchConnection } from "./connection.js";
import { isWholeSite, pageOf } from "./pages.js";
import { ask } from "./vault.js";

const KEEP_MS = 5 * 60 * 1000;
const SETTLE_MS = 3000;
const ANSWER_MS = 60 * 1000;
// A little longer than the page's script watches the form.
const SUBMISSION_MS = 65 * 1000;
const HELD_MS = 60 * 1000;
const MAX_USERNAME = 1024;
const KINDS = ["login", "signup", "change"];
const AWAKE_MS = 20 * 1000;
const MAX_OFFERS = 10;

// User names by tab and origin, from the first step of a login or from a fill: { username, timer }.
const usernames = new Map();
// Submitted, and not known yet whether it worked.
const pending = new Set();
// What the prompt is about, the first one now:
// { id, page, username, password, phase, note, accounts, canAdd, made, wanted, asked, answered, quiet, timer }.
// `phase` is "held" for a made password whose form is not sent yet, "checking", "new", "changed", "choose", "locked",
// "notRunning", "retry", "saving", or "message" at the end.
// `made`: by Vaultwerk. `wanted`: the user has said to save it, and only the lock is in the way. `asked`: the user knows
// of it. `answered`: and has pressed a button. `quiet`: only the badge tells of it.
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

// Whether a page asks for the same again, as after a login that failed. `target`: the page that is in the frame now, or
// one certain document.
async function asksAgain(page, kind, target) {
  let limit;
  // A page that never finishes loading must not keep the password here.
  const tooLong = new Promise((resolve) => {
    limit = setTimeout(() => resolve(true), ANSWER_MS);
  });
  try {
    const answer = chrome.tabs.sendMessage(page.tab, { type: "asksPassword", kind }, target);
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
  const submission = { tab: page.tab, login: null };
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
  }, SUBMISSION_MS);

  port.onMessage.addListener((message) => {
    if (typeof message?.password === "string" && typeof message.username === "string" && !submission.login) {
      const username = message.username || (usernames.get(keyOf(page))?.username ?? "");
      const kind = KINDS.includes(message.kind) ? message.kind : "login";
      submission.login = { kind, username, password: message.password };
    } else if (typeof message?.gone === "boolean") {
      decide(() => message.gone);
      port.disconnect();
    }
  });
  port.onDisconnect.addListener(() => {
    const kind = submission.login?.kind;
    decide(async () => {
      await new Promise((resolve) => setTimeout(resolve, SETTLE_MS));
      return !(await asksAgain(page, kind, { frameId: page.frame }));
    });
  });
}

const isSameName = (one, other) => one.trim().toLowerCase() === other.trim().toLowerCase();

// Whether a new offer takes the place of one that waits. One for another user name must not make it vanish.
function replaces(next, old) {
  if (!isLive(old) || old.phase === "saving" || keyOf(old.page) !== keyOf(next.page)) {
    return false;
  }
  if (old.phase === "held" && old.page.document === next.page.document) {
    // The user has changed the made password in the form, or asked for another.
    return true;
  }
  return (
    (old.password === next.password && (old.username === "" || next.username === "")) ||
    isSameName(old.username, next.username) ||
    // Nobody but this worker knows a made password.
    (next.username === "" && !old.made)
  );
}

// Puts a password with the others. Null when there are too many, which the user is told.
function add(page, { username, password }, made) {
  const one = {
    id: crypto.randomUUID(),
    page,
    username,
    password,
    phase: "checking",
    note: "",
    accounts: [],
    canAdd: false,
    made,
    wanted: false,
    asked: false,
    answered: false,
    quiet: false,
    timer: null,
  };
  for (const old of offers.filter((other) => replaces(one, other))) {
    if (old.password === password) {
      // The same once more, perhaps now without its user name.
      one.made ||= old.made;
      one.username ||= old.username;
    }
    drop(old);
  }
  const hasRoom = offers.length < MAX_OFFERS;
  offers.push(one);
  if (!hasRoom) {
    finish(one, "notSaved", true);
    return null;
  }
  stayAwake();
  return one;
}

// Asks about it, and forgets it after 5 minutes.
function consider(one) {
  clearTimeout(one.timer);
  one.timer = setTimeout(() => expire(one), KEEP_MS);
  check(one);
}

function offer(page, login) {
  const one = add(page, login, false);
  if (one) {
    consider(one);
  }
}

// A password Vaultwerk has just made for a form in this page. It waits, on the badge only, until that form is sent.
// Vaultwerk is not asked about it yet: it counts its answers.
export function holdPassword(page, username, password) {
  const name = typeof username === "string" ? username.slice(0, MAX_USERNAME) : "";
  const one = add(page, { username: name, password }, true);
  if (one) {
    one.asked = true;
    one.phase = "held";
    watchHeld(one);
    update();
  }
}

// A form can be sent in a way that is not noticed. So once it is gone, the made password is offered in any case.
function watchHeld(one) {
  one.timer = setTimeout(async () => {
    const isWaiting =
      [...pending].some(({ tab }) => tab === one.page.tab) ||
      (await asksAgain(one.page, "signup", { documentId: one.page.document }));
    if (!isLive(one) || one.phase !== "held") {
      return;
    }
    if (isWaiting) {
      watchHeld(one);
    } else {
      consider(one);
    }
  }, HELD_MS);
}

const isLive = (one) => offers.includes(one) && one.password !== null;

function drop(one) {
  clearTimeout(one.timer);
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
  clearTimeout(one.timer);
  one.password = null;
  one.accounts = [];
  one.asked = true;
  one.phase = "message";
  one.note = note;
  update();
  if (isNews && !one.quiet) {
    open();
  }
}

function present(one, phase, note = "") {
  one.asked = true;
  one.phase = phase;
  one.note = note;
  update();
  if (!one.quiet) {
    open();
  }
  if (phase === "notRunning" && connectionView().state !== "starting") {
    // From now on somebody waits for Vaultwerk, so it is looked for again and again.
    refresh();
  }
}

function expire(one) {
  if (!isLive(one)) {
    return;
  }
  if (one.phase === "saving") {
    // Vaultwerk has it already. Whatever it answers, there is no other try.
    one.password = null;
  } else {
    finish(one, "notSaved", true);
  }
}

// This browser is not connected, so nothing can come of it. Only one the user has not heard of goes without a word.
function giveUp(one) {
  if (one.asked || one.made) {
    finish(one, "notSaved", true);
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
    const { result, accounts } = reply;
    if (result === "same" || (result === "never" && !one.made)) {
      drop(one);
    } else if (result === "choose") {
      // A page of one host must not bring up by itself what is saved for another.
      one.quiet = !one.answered && accounts.every(({ sameHost }) => !sameHost);
      showChoice(one, reply);
    } else if (wanted) {
      save(one, {});
    } else {
      // The user asked for a made password, so it is offered on a site to leave alone too.
      present(one, result === "never" ? "new" : result);
    }
  } else if (["locked", "notRunning"].includes(reply.error)) {
    present(one, reply.error);
  } else if (reply.error === "limit") {
    // Vaultwerk no longer compares, but it can still save.
    present(one, "changed", "limit");
  } else if (["notPaired", "badRequest", "hostMissing"].includes(reply.error)) {
    giveUp(one);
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
  } else if (one.password === null || reply.error === "notPaired") {
    // The 5 minutes were over in the meantime, or this browser is no longer connected.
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

// Those the user has to be asked about, or has answered. One that still waits for its form comes last.
const visible = () =>
  offers.filter(({ asked }) => asked).sort((one, other) => (one.phase === "held") - (other.phase === "held"));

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
    if (one.phase === "held") {
      // What is known about it decides whether there is a choice to make first.
      one.wanted = true;
      consider(one);
      return;
    }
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
    } else if (isLive(one) && reply.error === "notPaired") {
      giveUp(one);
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
  one.answered = true;
  one.quiet = false;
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
      } else if (["off", "connect", "lockedUnpaired"].includes(state) && ["locked", "notRunning"].includes(one.phase)) {
        giveUp(one);
      }
    }
  },
  () => offers.some(({ phase }) => ["locked", "notRunning"].includes(phase)),
);
