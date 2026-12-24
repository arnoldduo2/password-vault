// SPDX-License-Identifier: GPL-3.0-only

// What is said about an answer from Vaultwerk. For the popup and the list.

const TEXTS = {
  badRequest: "Vaultwerk did not accept this. Update Vaultwerk and the extension to the same version.",
  busy: "Close the open dialog in Vaultwerk and try again.",
  cancelled: "Cancelled in Vaultwerk.",
  disconnected: "The connection to Vaultwerk was lost.",
  expired: "That took too long. Try again.",
  hostMissing: "Vaultwerk is not set up for this browser. Turn on the browser connection in Vaultwerk's settings.",
  limit: "Vaultwerk no longer compares passwords for this login until the next unlock.",
  locked: "Vaultwerk is locked.",
  noCode: "No security code is stored for this card.",
  noFields: "This page has no field that this card can be filled in.",
  notPaired: "This browser is not connected to your vault yet.",
  notRunning: "Vaultwerk is not running.",
  ownVault: "Store this password in Vaultwerk itself.",
  startFailed: "Vaultwerk could not be started.",
  timeout: "Vaultwerk did not answer.",
  tooShort: "This site takes only short passwords, so Vaultwerk can't make a strong one. Choose one yourself.",
};

export const errorText = (error) => TEXTS[error] ?? "Vaultwerk could not do this. Try again.";
