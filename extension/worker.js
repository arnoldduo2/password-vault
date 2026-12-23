// SPDX-License-Identifier: GPL-3.0-only

import { connectBrowser, connectionView, launch, refresh, unlock, watchConnection } from "./connection.js";
import { isList, openList, serveList, takeLogin } from "./fill.js";
import { isOwnPage, onTop, pageOf } from "./pages.js";

// --- The popup ---

const popups = new Set();

const POPUP_ACTIONS = { launch, unlock, pair: connectBrowser, refresh: () => refresh() };

function showInPopups() {
  for (const port of popups) {
    port.postMessage({ connection: connectionView() });
  }
}

watchConnection(showInPopups, () => popups.size > 0);

function servePopup(port) {
  popups.add(port);
  port.onDisconnect.addListener(() => popups.delete(port));
  port.onMessage.addListener((message) => {
    if (Object.hasOwn(POPUP_ACTIONS, message?.do)) {
      POPUP_ACTIONS[message.do]();
    }
  });
  showInPopups();
  if (!["approving", "starting"].includes(connectionView().state)) {
    refresh();
  }
}

// Pages of this extension only; a content script or anything else is turned away.
chrome.runtime.onConnect.addListener((port) => {
  if (port.name === "popup" && isOwnPage(port.sender, "popup.html", false)) {
    servePopup(port);
  } else if (port.name === "list" && isList(port.sender)) {
    serveList(port);
  } else {
    port.disconnect();
  }
});

// --- The script in the pages ---

// All a content script may ask for. Each looks at the sender itself.
const PAGE_MESSAGES = {
  open: (message, sender) => openList(sender, message.wants),
  take: (message, sender) => takeLogin(sender, message.list),
  top: (message, sender) => onTop(pageOf(sender)),
};

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!pageOf(sender) || !Object.hasOwn(PAGE_MESSAGES, message?.type)) {
    return false;
  }
  (async () => sendResponse((await PAGE_MESSAGES[message.type](message, sender)) ?? null))();
  return true;
});

chrome.commands.onCommand.addListener(async (command, tab) => {
  if (command === "show-logins" && tab?.id !== undefined) {
    try {
      // To all frames; the one with the focus opens its list.
      await chrome.tabs.sendMessage(tab.id, { type: "show" });
    } catch {
      // A page without our script.
    }
  }
});

// Closes the storage to content scripts as soon as the browser starts (see vault.js).
chrome.runtime.onStartup.addListener(() => {});
