// SPDX-License-Identifier: GPL-3.0-only

import { request } from "./transport.js";

const FROM_POPUP = ["status", "launch", "unlock"];

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Only this extension's own popup, never a page.
  if (sender.id !== chrome.runtime.id || sender.tab || !FROM_POPUP.includes(message?.type)) {
    return false;
  }
  (async () => sendResponse(await request(message.type)))();
  return true;
});
