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

// Temporary, for the trial of plan Task 1: whether the worker may open the popup after a page load. The popup arms it
// for one page load. Remove it together with the "Trial" part of the popup.
chrome.tabs.onUpdated.addListener(async (_tabId, change) => {
  if (change.status !== "complete") {
    return;
  }
  const { openPopupTrial } = await chrome.storage.session.get("openPopupTrial");
  if (openPopupTrial !== "armed") {
    return;
  }
  await chrome.storage.session.set({ openPopupTrial: "opened by the worker" });
  try {
    await chrome.action.openPopup();
  } catch (error) {
    await chrome.storage.session.set({ openPopupTrial: `failed: ${error.message}` });
    await chrome.action.setBadgeText({ text: "!" });
  }
});
