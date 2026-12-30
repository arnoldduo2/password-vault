// SPDX-License-Identifier: GPL-3.0-only

// The documents of one checkout: which of them have fields for a card, what each may have of it, and what the user has
// typed in them. Worker only.

import { isSamePage, pageOf, topPage } from "./pages.js";
import { offerCard, stayAwakeFor } from "./save.js";

// How long the documents of a tab have to say which fields they have, and how long one that never answers is waited for.
const ANSWER_MS = 400;
const GIVE_UP_MS = 2000;

export const CARD_PARTS = ["number", "cvv", "cardholder", "expires"];
const SECRET_PARTS = ["number", "cvv"];

// Waiting for the documents of a tab, by tab: sets of { found }, with what each document said, by document.
const asking = new Map();

// A document has said which fields for a card it has. Only what the browser says about the sender tells which one it is.
export function onCardFields(page, parts) {
  if (!page || !Array.isArray(parts)) {
    return;
  }
  const known = CARD_PARTS.filter((part) => parts.includes(part));
  for (const { found } of asking.get(page.tab) ?? []) {
    found.set(page.document, { page, parts: known });
  }
}

const wait = (time) => new Promise((resolve) => setTimeout(resolve, time));

// The documents with card fields in a tab now: [{ page, parts }].
export async function cardPages(tab) {
  const question = { found: new Map() };
  asking.set(tab, (asking.get(tab) ?? new Set()).add(question));
  // To all frames. It is settled once each has heard it.
  const heard = chrome.tabs.sendMessage(tab, { type: "tellCards" }).catch(() => {});
  await Promise.all([wait(ANSWER_MS), Promise.race([heard, wait(GIVE_UP_MS)])]);
  asking.get(tab).delete(question);
  if (asking.get(tab).size === 0) {
    asking.delete(tab);
  }
  return [...question.found.values()].filter(({ parts }) => parts.length > 0);
}

// What a document may have of the reply to `fillCard`, and has a field for. The number and the code go only where
// Vaultwerk says; the name and the expiry also to the shop's own page, as many shops ask for them there.
export function partsFor({ page, parts }, reply, { shop }) {
  const isPayee = reply.secretFrames.includes(page.origin);
  const isShop = page.frame === 0 && page.origin === shop;
  const allowed = parts.filter((part) => reply[part] && (isPayee || (isShop && !SECRET_PARTS.includes(part))));
  return Object.fromEntries(allowed.map((part) => [part, reply[part]]));
}

// --- A card the user types ---

// A page that comes back with other fields within this time was only drawn again.
const SETTLE_MS = 3000;
// How long what was typed is kept while its page is open.
const KEEP_MS = 10 * 60 * 1000;
const MAX_HOLDER = 255;

// By document of the top page: { top, typed, holder, timer }. `typed`: what each document has, by document:
// { page, card }. `holder`: the document with the number, or null.
const visits = new Map();

function forgetVisit(visit) {
  clearTimeout(visit.timer);
  visit.typed.clear();
  visits.delete(visit.top.document);
  stayAwakeFor(visit, false);
}

function visitOf(top) {
  const visit = visits.get(top.document) ?? { top, typed: new Map(), holder: null, timer: null };
  visits.set(top.document, visit);
  clearTimeout(visit.timer);
  visit.timer = setTimeout(forgetVisit, KEEP_MS, visit);
  return visit;
}

// What a script says of its fields, with everything left out that can't be part of a card.
function cardFrom({ number, expires, cardholder, cvv }) {
  const text = (value, pattern) => (typeof value === "string" && pattern.test(value) ? value : "");
  return {
    number: text(number, /^\d{12,19}$/),
    expires: text(expires, /^20\d\d-(0[1-9]|1[0-2])$/),
    cardholder: text(cardholder, /\S/).trim().slice(0, MAX_HOLDER),
    cvv: text(cvv, /^\d{3,4}$/),
  };
}

function noteTyped(visit, page, card) {
  visit.typed.set(page.document, { page, card });
  if (card.number) {
    visit.holder = page.document;
  } else if (visit.holder === page.document) {
    visit.holder = null;
  }
  stayAwakeFor(visit, visit.holder !== null);
}

// Puts the parts together. Those of other frames count only when they are of the same origin as the number; the shop's
// page often has the name.
function offerTyped(visit) {
  const { page, card } = visit.typed.get(visit.holder);
  const others = [...visit.typed.values()]
    .filter((one) => one.page.document !== page.document && (one.page.origin === page.origin || one.page.frame === 0))
    .map((one) => one.card);
  const whole = { ...card };
  for (const part of ["expires", "cardholder", "cvv"]) {
    whole[part] ||= others.map((other) => other[part]).find(Boolean) ?? "";
  }
  forgetVisit(visit);
  offerCard(visit.top, whole);
}

const isHolder = (visit, page) => visits.get(visit.top.document) === visit && visit.holder === page.document;

// The document with the number is gone. While the shop's page is still there and has a field for a number again, the
// payment company has only drawn its frame again.
async function onHolderGone(visit, page) {
  const { top } = visit;
  let isOpen = true;
  while (isOpen && isHolder(visit, page)) {
    await wait(SETTLE_MS);
    isOpen =
      isSamePage(await topPage(top.tab), top) &&
      (await cardPages(top.tab)).some((one) => one.page.origin === page.origin && one.parts.includes("number"));
  }
  if (isHolder(visit, page)) {
    offerTyped(visit);
  }
}

// The script of a page with card fields opens a port once the user types in one. It says what is in them, and when they
// are gone; or else the port closes because the page did.
export function serveCard(port) {
  const page = pageOf(port.sender);
  const top = page.frame === 0 ? Promise.resolve(page) : topPage(page.tab);
  port.onMessage.addListener(async (message) => {
    const shop = await top;
    if (!shop || !message) {
      return;
    }
    if (message.gone !== true) {
      noteTyped(visitOf(shop), page, cardFrom(message));
    } else if (visits.get(shop.document)?.holder === page.document) {
      offerTyped(visits.get(shop.document));
    }
  });
  port.onDisconnect.addListener(async () => {
    const visit = visits.get((await top)?.document);
    if (visit?.holder === page.document) {
      onHolderGone(visit, page);
    }
  });
}
