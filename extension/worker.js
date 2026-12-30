// SPDX-License-Identifier: GPL-3.0-only

import { onCardFields, serveCard } from "./checkout.js";
import { connectBrowser, connectionView, launch, refresh, unlock, watchConnection } from "./connection.js";
import { closeCards, isList, openList, serveList, takeCard, takeLogin } from "./fill.js";
import { isOwnPage, onTop, pageOf } from "./pages.js";
import {
  answerPrompt, isPromptAction, onUsername, popupClosed, promptView, serveSubmission, watchPrompt,
} from "./save.js";

// --- The popup ---

const popups = new Set();

const POPUP_ACTIONS = { launch, unlock, pair: connectBrowser, refresh: () => refresh() };

function showInPopups() {
  for (const port of popups) {
    port.postMessage({ connection: connectionView(), prompt: promptView() });
  }
}

watchConnection(showInPopups, () => popups.size > 0);
watchPrompt(showInPopups, () => popups.size > 0);

function servePopup(port) {
  popups.add(port);
  port.onDisconnect.addListener(() => {
    popups.delete(port);
    if (popups.size === 0) {
      popupClosed();
    }
  });
  port.onMessage.addListener((message) => {
    // A button of the prompt names the offer it belongs to, one of the connection does not.
    if (message?.id !== undefined) {
      if (isPromptAction(message.do)) {
        answerPrompt(message);
      }
    } else if (Object.hasOwn(POPUP_ACTIONS, message?.do)) {
      POPUP_ACTIONS[message.do]();
    }
  });
  showInPopups();
  if (!["approving", "starting"].includes(connectionView().state)) {
    refresh();
  }
}

// The popup and the list are pages of this extension; a content script may only report a submitted form or a
// typed card.
chrome.runtime.onConnect.addListener((port) => {
  if (port.name === "popup" && isOwnPage(port.sender, "popup.html", false)) {
    servePopup(port);
  } else if (port.name === "list" && isList(port.sender)) {
    serveList(port);
  } else if (port.name === "submitted" && pageOf(port.sender)) {
    serveSubmission(port);
  } else if (port.name === "card" && pageOf(port.sender)) {
    serveCard(port);
  } else {
    port.disconnect();
  }
});

// --- The script in the pages ---

// All a content script may ask for. Each looks at the sender itself.
const PAGE_MESSAGES = {
  open: (message, sender) => openList(sender, message),
  take: (message, sender) => takeLogin(sender, message),
  closeCards: (message, sender) => closeCards(sender),
  takeCard: (message, sender) => takeCard(sender),
  cardFields: (message, sender) => onCardFields(pageOf(sender), message.parts),
  top: (message, sender) => onTop(pageOf(sender)),
  username: (message, sender) => onUsername(sender, message.username),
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
