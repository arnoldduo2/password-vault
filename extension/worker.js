// SPDX-License-Identifier: GPL-3.0-only

import { connectBrowser, connectionView, launch, refresh, unlock, watchConnection } from "./connection.js";

const popups = new Set();

const POPUP_ACTIONS = { launch, unlock, pair: connectBrowser, refresh: () => refresh() };

function showInPopups() {
  for (const port of popups) {
    port.postMessage({ connection: connectionView() });
  }
}

watchConnection(showInPopups, () => popups.size > 0);

// Only a document of this extension, by the address the browser gives for it.
function isOwnPage(sender, file) {
  return (
    sender?.id === chrome.runtime.id &&
    sender.origin === `chrome-extension://${chrome.runtime.id}` &&
    // The toolbar popup has none; a frame in another page has one that is not 0.
    !sender.frameId &&
    sender.url === chrome.runtime.getURL(file)
  );
}

function servePopup(port) {
  popups.add(port);
  port.onDisconnect.addListener(() => popups.delete(port));
  port.onMessage.addListener((message) => {
    if (Object.hasOwn(POPUP_ACTIONS, message?.do)) {
      POPUP_ACTIONS[message.do]();
    }
  });
  showInPopups();
  refreshUnlessApproving();
}

function refreshUnlessApproving() {
  if (!["approving", "starting"].includes(connectionView().state)) {
    refresh();
  }
}

chrome.runtime.onConnect.addListener((port) => {
  if (port.name === "popup" && isOwnPage(port.sender, "popup.html")) {
    servePopup(port);
  } else {
    port.disconnect();
  }
});

// Closes the storage to content scripts as soon as the browser starts (see vault.js).
chrome.runtime.onStartup.addListener(() => {});
