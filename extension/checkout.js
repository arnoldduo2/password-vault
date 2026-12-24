// SPDX-License-Identifier: GPL-3.0-only

// The documents of one checkout: which of them have fields for a card, and what each may have of it. Worker only.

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
