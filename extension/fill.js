// SPDX-License-Identifier: GPL-3.0-only

// The lists that are open in pages, and the one login, 2FA code or new password that goes from Vaultwerk to a page.
// Worker only.
//
// The page's script asks for a list and gets a one-use name for it. Only a list.html of this extension can redeem the
// name. After the user's choice the worker tells the very document that asked, and hands the values over in the answer to
// that document's own request, whose sender it compares once more.

import { launch, unlock } from "./connection.js";
import { isOwnPage, isSamePage, isWholeSite, pageOf } from "./pages.js";
import { holdPassword, rememberUsername } from "./save.js";
import { onState } from "./transport.js";
import { ask } from "./vault.js";

const CLAIM_MS = 10 * 1000;
const TAKE_MS = 5 * 1000;
// As long as Vaultwerk knows a handle. Within the first minute it gives the code without asking again.
const CODE_MS = 2 * 60 * 1000;

// By name: { page, wants, maxLength, port, accounts, busy, values }. `wants`: "login", "username", "code" or "password".
const lists = new Map();
// By tab: the account that was filled last, with the handle for its code: { origin, account, timer }.
const codes = new Map();

function forgetCode(tab) {
  clearTimeout(codes.get(tab)?.timer);
  codes.delete(tab);
}

function rememberCode({ tab, origin }, account) {
  forgetCode(tab);
  codes.set(tab, { origin, account, timer: setTimeout(() => codes.delete(tab), CODE_MS) });
}

function show(list, view) {
  list.port?.postMessage({ note: "", accounts: [], ...view });
}

async function load(name, note = "") {
  const list = lists.get(name);
  if (!list || list.busy) {
    return;
  }
  const { page, wants } = list;
  if (wants === "password") {
    // Vaultwerk makes one when the user has chosen it.
    show(list, { state: "suggest", note });
    return;
  }
  list.accounts = [];
  const filled = codes.get(page.tab);
  if (wants === "code" && filled?.origin === page.origin) {
    list.accounts = [filled.account];
  } else {
    // Vaultwerk forgets the handles it gave this tab before.
    forgetCode(page.tab);
    const reply = await ask("find", { origin: page.origin, tab: page.tab });
    if (lists.get(name) !== list || list.busy) {
      return;
    }
    if (!reply.ok) {
      show(list, { state: reply.error, note });
      return;
    }
    list.accounts = reply.accounts.filter(({ hasCode }) => hasCode || wants !== "code");
  }
  // The handles stay here.
  const accounts = list.accounts.map((account) => ({
    name: account.name, username: account.username, host: account.sameHost ? "" : account.host,
  }));
  const state = accounts.length > 0 ? "choose" : "empty";
  show(list, { state: wants === "code" ? `${state}Code` : state, note, accounts });
}

// Offers what is to be filled to the document that asked for the list. It is dropped if that document does not take it at
// once.
async function deliver(name, values) {
  const list = lists.get(name);
  if (!list) {
    return;
  }
  list.values = values;
  setTimeout(() => {
    list.values = null;
  }, TAKE_MS);
  try {
    await chrome.tabs.sendMessage(list.page.tab, { type: "ready", list: name }, { documentId: list.page.document });
  } catch {
    // The page is gone.
    list.values = null;
  }
}

// Asks Vaultwerk for something to fill, and hands it over as what `valuesOf` makes of the reply.
async function fetchValues(name, type, fields, state, valuesOf) {
  const list = lists.get(name);
  list.busy = true;
  show(list, { state });
  const reply = await ask(type, fields);
  list.busy = false;
  if (lists.get(name) !== list) {
    return;
  }
  if (reply.ok) {
    await deliver(name, valuesOf(reply));
  } else if (type === "generate") {
    show(list, { state: reply.error });
  } else {
    // The handle is used up, so the logins are asked for again.
    await load(name, reply.error);
  }
}

async function choose(name, index) {
  const list = lists.get(name);
  const account = list?.accounts[index];
  if (!account || list.busy) {
    return;
  }
  const { page, wants } = list;
  const { handle } = account;
  if (wants === "username") {
    // The page has no password field yet, so there is nothing to approve.
    await deliver(name, { username: account.username });
  } else if (wants === "code") {
    forgetCode(page.tab);
    await fetchValues(name, "code", { handle, origin: page.origin, tab: page.tab }, "approving", ({ code }) => ({ code }));
  } else if (wants === "login") {
    await fetchValues(name, "fill", { handle }, "approving", ({ username, password, codeHandle }) => {
      if (codeHandle) {
        rememberCode(page, { ...account, handle: codeHandle });
      }
      return { username, password };
    });
  }
}

async function suggest(name) {
  const { wants, busy, maxLength } = lists.get(name);
  if (wants === "password" && !busy) {
    const fields = maxLength === undefined ? {} : { maxLength };
    await fetchValues(name, "generate", fields, "making", ({ password }) => ({ newPassword: password }));
  }
}

// --- From the page's script ---

// `maxLength`: of the field for a new password, if it has one.
export async function openList(sender, { wants, maxLength }) {
  const page = pageOf(sender);
  if (!page || !["login", "username", "code", "password"].includes(wants) || !(await isWholeSite(page))) {
    return null;
  }
  const name = crypto.randomUUID();
  lists.set(name, {
    page, wants, maxLength: Number.isSafeInteger(maxLength) && maxLength >= 0 ? maxLength : undefined, port: null,
    accounts: [], busy: false, values: null,
  });
  setTimeout(() => !lists.get(name)?.port && lists.delete(name), CLAIM_MS);
  return { list: name };
}

// `username`: what the form with the new password says so far.
export async function takeLogin(sender, { list: name, username }) {
  const list = lists.get(name);
  const page = pageOf(sender);
  if (!list?.values || !isSamePage(page, list.page) || !(await isWholeSite(page)) || lists.get(name) !== list) {
    return null;
  }
  const { values } = list;
  lists.delete(name);
  list.values = null;
  if (values.username !== undefined) {
    // For a page that later asks for the password, or a new one, without saying whose it is.
    rememberUsername(page, values.username);
  }
  if (values.newPassword !== undefined) {
    // Nobody else knows it, so it must not depend on the form being noticed.
    holdPassword(page, username, values.newPassword);
  }
  return values;
}

// --- From the list ---

export function serveList(port) {
  let name = null;
  const own = () => name !== null && lists.get(name)?.port === port;
  port.onMessage.addListener(async (message) => {
    if (name === null) {
      const list = lists.get(message?.list);
      if (!list || list.port || list.page.tab !== port.sender.tab?.id) {
        port.disconnect();
        return;
      }
      name = message.list;
      list.port = port;
      load(name);
    } else if (!own()) {
      return;
    } else if (message?.do === "choose") {
      choose(name, message.index);
    } else if (message?.do === "suggest") {
      suggest(name);
    } else if (message?.do === "refresh") {
      load(name);
    } else if (message?.do === "launch") {
      show(lists.get(name), { state: "starting" });
      await launch();
      load(name);
    } else if (message?.do === "unlock") {
      const reply = await unlock();
      if (!reply.ok) {
        load(name, reply.error);
      }
    } else if (message?.do === "close") {
      const { page } = lists.get(name);
      chrome.tabs
        .sendMessage(page.tab, { type: "close", list: name }, { documentId: page.document })
        .catch(() => {});
    }
  });
  // Also when the page closes the list or goes away: a login that comes later is dropped.
  port.onDisconnect.addListener(() => own() && lists.delete(name));
}

export const isList = (sender) => isOwnPage(sender, "list.html", true);

// The handles are gone after a lock, and there are new ones after an unlock.
onState((state) => {
  [...codes.keys()].forEach(forgetCode);
  for (const [name, list] of lists) {
    if (state === "locked" || state === "unlocked") {
      load(name);
    } else if (!list.busy && list.wants !== "password") {
      // The helper is gone. Asking at once would start it again, over and over if it can't stay.
      show(list, { state });
    }
  }
});
