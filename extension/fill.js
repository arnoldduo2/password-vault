// SPDX-License-Identifier: GPL-3.0-only

// The lists that are open in pages, and the one login that goes from Vaultwerk to a page. Worker only.
//
// The page's script asks for a list and gets a one-use name for it. Only a list.html of this extension can redeem the
// name. After the user's choice the worker tells the very document that asked, and hands the login over in the answer to
// that document's own request, whose sender it compares once more.

import { launch, unlock } from "./connection.js";
import { isOwnPage, isSamePage, isWholeSite, pageOf } from "./pages.js";
import { rememberUsername } from "./save.js";
import { onState } from "./transport.js";
import { ask } from "./vault.js";

const CLAIM_MS = 10 * 1000;
const TAKE_MS = 5 * 1000;

// By name: { page, wants, port, accounts, busy, login }.
const lists = new Map();

function show(list, view) {
  list.port?.postMessage({ note: "", accounts: [], ...view });
}

async function load(name, note = "") {
  const list = lists.get(name);
  if (!list || list.busy) {
    return;
  }
  list.accounts = [];
  const reply = await ask("find", { origin: list.page.origin, tab: list.page.tab });
  if (lists.get(name) !== list || list.busy) {
    return;
  }
  if (!reply.ok) {
    show(list, { state: reply.error, note });
    return;
  }
  list.accounts = reply.accounts;
  // The handles stay here.
  const accounts = reply.accounts.map((account) => ({
    name: account.name, username: account.username, host: account.sameHost ? "" : account.host,
  }));
  show(list, { state: accounts.length > 0 ? "choose" : "empty", note, accounts });
}

// Offers a login to the document that asked for the list. It is dropped if that document does not take it at once.
async function deliver(name, login) {
  const list = lists.get(name);
  if (!list) {
    return;
  }
  list.login = login;
  setTimeout(() => {
    list.login = null;
  }, TAKE_MS);
  try {
    await chrome.tabs.sendMessage(list.page.tab, { type: "ready", list: name }, { documentId: list.page.document });
  } catch {
    // The page is gone.
    list.login = null;
  }
}

async function choose(name, index) {
  const list = lists.get(name);
  const account = list?.accounts[index];
  if (!account || list.busy) {
    return;
  }
  if (list.wants === "username") {
    // The page has no password field yet, so there is nothing to approve.
    await deliver(name, { username: account.username });
    return;
  }
  list.busy = true;
  show(list, { state: "approving" });
  const reply = await ask("fill", { handle: account.handle });
  list.busy = false;
  if (lists.get(name) !== list) {
    return;
  }
  if (reply.ok) {
    await deliver(name, { username: reply.username, password: reply.password });
  } else {
    // The handle is used up, so the logins are asked for again.
    await load(name, reply.error);
  }
}

// --- From the page's script ---

export async function openList(sender, wants) {
  const page = pageOf(sender);
  if (!page || !["login", "username"].includes(wants) || !(await isWholeSite(page))) {
    return null;
  }
  const name = crypto.randomUUID();
  lists.set(name, { page, wants, port: null, accounts: [], busy: false, login: null });
  setTimeout(() => !lists.get(name)?.port && lists.delete(name), CLAIM_MS);
  return { list: name };
}

export async function takeLogin(sender, name) {
  const list = lists.get(name);
  const page = pageOf(sender);
  if (!list?.login || !isSamePage(page, list.page) || !(await isWholeSite(page)) || lists.get(name) !== list) {
    return null;
  }
  const { login } = list;
  lists.delete(name);
  list.login = null;
  if (login) {
    // For a page that later asks for the password, or a new one, without saying whose it is.
    rememberUsername(page, login.username);
  }
  return login;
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
onState(() => {
  for (const name of lists.keys()) {
    load(name);
  }
});
