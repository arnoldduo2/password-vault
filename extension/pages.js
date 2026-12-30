// SPDX-License-Identifier: GPL-3.0-only

// Which page a message comes from. All of it is what the browser says about the sender, never what the message says.
// Worker only.

const TOP_MS = 2000;

const OWN_ORIGIN = `chrome-extension://${chrome.runtime.id}`;

// Waiting for the top frame of a tab, by tab.
const asked = new Map();

// The page behind a message of a content script, or null when Vaultwerk has nothing to do with it.
export function pageOf(sender) {
  if (
    sender?.id !== chrome.runtime.id ||
    !Number.isInteger(sender.tab?.id) ||
    !Number.isInteger(sender.frameId) ||
    !sender.documentId ||
    sender.documentLifecycle !== "active" ||
    // "null" for a sandboxed page.
    !sender.origin?.startsWith("https://")
  ) {
    return null;
  }
  return {
    tab: sender.tab.id,
    frame: sender.frameId,
    document: sender.documentId,
    origin: sender.origin,
  };
}

export const isSamePage = (one, other) =>
  Boolean(one && other) &&
  ["tab", "frame", "document", "origin"].every((field) => one[field] === other[field]);

// Whether a port comes from a document of this extension. `framed`: in a page, or else on its own.
export function isOwnPage(sender, file, framed) {
  return (
    sender?.id === chrome.runtime.id &&
    sender.origin === OWN_ORIGIN &&
    // The toolbar popup has no frame number at all.
    Boolean(sender.frameId) === framed &&
    new URL(sender.url).pathname === `/${file}`
  );
}

// The top frame has introduced itself.
export function onTop(page) {
  if (page?.frame === 0) {
    asked.get(page.tab)?.forEach((resolve) => resolve(page));
    asked.delete(page.tab);
  }
}

// The page in the top frame of a tab at this moment, or null.
export function topPage(tab) {
  return new Promise((resolve) => {
    asked.set(tab, [...(asked.get(tab) ?? []), resolve]);
    setTimeout(resolve, TOP_MS, null);
    // There is no script to answer in a page without https.
    chrome.tabs.sendMessage(tab, { type: "introduce" }, { frameId: 0 }).catch(() => resolve(null));
  });
}

// A form in a frame counts only when the whole page is of the same origin.
export async function isWholeSite(page) {
  return page.frame === 0 || (await topPage(page.tab))?.origin === page.origin;
}
