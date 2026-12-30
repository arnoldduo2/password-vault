// SPDX-License-Identifier: GPL-3.0-only

// The lists that are open in pages, and the one login, 2FA code, new password or card that goes from Vaultwerk to a page.
// Worker only.
//
// The page's script asks for a list and gets a one-use name for it. Only a list.html of this extension can redeem the
// name. After the user's choice the worker tells the very document that asked, and hands the values over in the answer to
// that document's own request, whose sender it compares once more.

import { CARD_PARTS, cardPages, partsFor } from "./checkout.js";
import { launch, unlock } from "./connection.js";
import { isOwnPage, isSamePage, isWholeSite, pageOf, topPage } from "./pages.js";
import { holdPassword, rememberUsername } from "./save.js";
import { onState } from "./transport.js";
import { ask } from "./vault.js";

const CLAIM_MS = 10 * 1000;
const TAKE_MS = 5 * 1000;
// As long as Vaultwerk knows a handle. Within the first minute it gives the code without asking again.
const CODE_MS = 2 * 60 * 1000;
// As many as Vaultwerk takes.
const MAX_FRAMES = 50;

// By name: { page, top, wants, maxLength, port, accounts, busy, values }. `wants`: "login", "username", "code",
// "password" or "card". `page`: the document the list was asked for in. `top`: only for a card, the shop's page then.
const lists = new Map();
// By document: the parts of a card that wait there to be taken: { page, top, values }.
const cardParts = new Map();
// How often Vaultwerk was locked or went away. An approval doesn't outlast that.
let locks = 0;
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
  if (wants === "card") {
    await loadCards(name, note);
    return;
  }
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

async function loadCards(name, note) {
  const list = lists.get(name);
  const { page, top } = list;
  // Vaultwerk forgets the handles it gave this tab before.
  forgetCode(page.tab);
  const reply = await ask("findCards", { origin: top.origin, payee: page.origin, tab: page.tab });
  if (lists.get(name) !== list || list.busy) {
    return;
  }
  if (!reply.ok) {
    show(list, { state: reply.error, note });
    return;
  }
  list.accounts = reply.cards;
  const cards = reply.cards.map(({ name: card, bank, lastFour, expired }) => ({ name: card, bank, lastFour, expired }));
  show(list, { state: cards.length > 0 ? "chooseCard" : "emptyCard", note, cards });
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

// --- A card ---

const closeIn = (page, name) =>
  chrome.tabs.sendMessage(page.tab, { type: "close", list: name }, { documentId: page.document }).catch(() => {});

// Has one document fill its parts of a card. They are dropped if it does not take them at once.
async function giveCard(page, top, values) {
  const share = { page, top, values };
  cardParts.set(page.document, share);
  const forget = () => cardParts.get(page.document) === share && cardParts.delete(page.document);
  const tooLong = new Promise((resolve) => setTimeout(resolve, TAKE_MS));
  // It answers when it is done, so that two documents don't take the focus from each other.
  const done = chrome.tabs.sendMessage(page.tab, { type: "readyCard" }, { documentId: page.document }).catch(() => {});
  await Promise.race([done, tooLong]);
  forget();
}

// Gives each document its parts of an approved card. Which documents there are is asked again: a payment company can have
// added or replaced a frame. An error to show, or nothing.
async function deliverCard(name, reply) {
  const list = lists.get(name);
  const { page, top } = list;
  const approvedAt = locks;
  const documents = await cardPages(page.tab);
  const isSameShop = isSamePage(await topPage(page.tab), top);
  if (lists.get(name) !== list || !isSameShop || locks !== approvedAt) {
    return "expired";
  }
  const shares = documents
    .map((one) => ({ page: one.page, values: partsFor(one, reply, { shop: top.origin }) }))
    .filter(({ values }) => Object.keys(values).length > 0)
    // The shop's own page last, as it can be the one that goes on by itself.
    .sort((one, other) => Number(one.page.frame === 0) - Number(other.page.frame === 0));
  if (shares.length === 0) {
    const asksCode = documents.some(({ page: one, parts }) => parts.includes("cvv") && reply.secretFrames.includes(one.origin));
    return asksCode && !reply.cvv ? "noCode" : "noFields";
  }
  // The list goes away first: it has the focus.
  lists.delete(name);
  await closeIn(top, name);
  for (const { page: one, values } of shares) {
    // A document can take its time, and Vaultwerk can be locked meanwhile.
    if (locks !== approvedAt) {
      break;
    }
    await giveCard(one, top, values);
  }
  return "";
}

async function chooseCard(name, handle) {
  const list = lists.get(name);
  const { page } = list;
  list.busy = true;
  show(list, { state: "approving" });
  const documents = await cardPages(page.tab);
  if (lists.get(name) !== list) {
    return;
  }
  const parts = CARD_PARTS.filter((part) => documents.some((one) => one.parts.includes(part)));
  const frames = [...new Set([page.origin, ...documents.map((one) => one.page.origin)])].slice(0, MAX_FRAMES);
  const reply = parts.length > 0 ? await ask("fillCard", { handle, parts, frames }) : { ok: false, error: "noFields" };
  if (lists.get(name) !== list) {
    return;
  }
  const error = reply.ok ? await deliverCard(name, reply) : reply.error;
  list.busy = false;
  if (error) {
    // The handle is used up, so the cards are asked for again.
    await load(name, error);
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
  if (wants === "card") {
    await chooseCard(name, handle);
  } else if (wants === "username") {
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
  if (page && wants === "card") {
    return openCards(page);
  }
  if (!page || !["login", "username", "code", "password"].includes(wants) || !(await isWholeSite(page))) {
    return null;
  }
  return { list: addList(page, wants, { maxLength: Number.isSafeInteger(maxLength) && maxLength >= 0 ? maxLength : undefined }) };
}

function addList(page, wants, more) {
  const name = crypto.randomUUID();
  lists.set(name, { page, wants, port: null, accounts: [], busy: false, values: null, ...more });
  setTimeout(() => !lists.get(name)?.port && lists.delete(name), CLAIM_MS);
  return name;
}

// A card isn't tied to a site. The shop is the page of the tab, whatever the document that asks says.
async function openCards(page) {
  // Its field can be in the frame of a payment company; the list is then drawn in the shop's page.
  const top = await topPage(page.tab);
  if (!top) {
    return null;
  }
  const name = addList(page, "card", { top });
  if (page.frame !== 0) {
    chrome.tabs.sendMessage(top.tab, { type: "draw", list: name }, { documentId: top.document }).catch(() => {});
    return null;
  }
  return { list: name };
}

// The user has clicked in a frame, so the list for a card in its tab goes away. Whether it was that frame's own.
export function closeCards(sender) {
  const page = pageOf(sender);
  const open = [...lists].filter(([, list]) => list.wants === "card" && list.port && list.page.tab === page.tab);
  for (const [name, list] of open) {
    closeIn(list.top, name);
  }
  return open.some(([, list]) => isSamePage(list.page, page));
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

// The sender is compared once more, and the shop's page too: an approval is void once the tab has moved on.
export async function takeCard(sender) {
  const page = pageOf(sender);
  const share = cardParts.get(page?.document);
  if (!share || !isSamePage(page, share.page)) {
    return null;
  }
  const isThere = isSamePage(await topPage(page.tab), share.top);
  if (cardParts.get(page.document) !== share) {
    return null;
  }
  cardParts.delete(page.document);
  return isThere ? share.values : null;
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
      const { page, top } = lists.get(name);
      closeIn(top ?? page, name);
    }
  });
  // Also when the page closes the list or goes away: a login that comes later is dropped.
  port.onDisconnect.addListener(() => own() && lists.delete(name));
}

export const isList = (sender) => isOwnPage(sender, "list.html", true);

// The handles are gone after a lock, and there are new ones after an unlock.
onState((state) => {
  [...codes.keys()].forEach(forgetCode);
  if (state !== "unlocked") {
    ++locks;
    cardParts.clear();
  }
  for (const [name, list] of lists) {
    if (state === "locked" || state === "unlocked") {
      load(name);
    } else if (!list.busy && list.wants !== "password") {
      // The helper is gone. Asking at once would start it again, over and over if it can't stay.
      show(list, { state });
    }
  }
});
