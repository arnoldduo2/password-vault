// SPDX-License-Identifier: GPL-3.0-only

// Requests to Vaultwerk with the pairing token. Worker only: no other part of the extension sees the token.

import { request } from "./transport.js";

const BRANDS = [
  ["Brave", "Brave"],
  ["Microsoft Edge", "Edge"],
  ["Google Chrome", "Chrome"],
  ["Chromium", "Chromium"],
];

// Before the first read or write. Without this, content scripts could read the token.
const closed = chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });

async function readToken() {
  await closed;
  const { token } = await chrome.storage.local.get("token");
  return typeof token === "string" ? token : "";
}

export async function ask(type, fields = {}) {
  return request(type, { ...fields, token: await readToken() });
}

// Asks for the master password in Vaultwerk. The token is not part of the answer.
export async function pair() {
  const names = (navigator.userAgentData?.brands ?? []).map(({ brand }) => brand);
  const [, browser] = BRANDS.find(([brand]) => names.includes(brand)) ?? [null, "This browser"];
  const reply = await request("pair", { browser });
  if (!reply.ok) {
    return { ok: false, error: reply.error };
  }
  await closed;
  await chrome.storage.local.set({ token: reply.token });
  return { ok: true };
}

// "connected", "connect" (not paired yet), "locked", "lockedUnpaired", or the error that kept Vaultwerk from answering.
export async function readConnection() {
  const token = await readToken();
  const reply = await request("status", { token });
  if (!reply.ok) {
    return reply.error;
  }
  const paired = reply.paired ?? token !== "";
  if (reply.state === "unlocked") {
    return paired ? "connected" : "connect";
  }
  return paired ? "locked" : "lockedUnpaired";
}
