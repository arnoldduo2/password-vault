// SPDX-License-Identifier: GPL-3.0-only

// What the popup shows about the connection to Vaultwerk, and when to look again. Worker only.

import { onState } from "./transport.js";
import { ask, pair, readConnection } from "./vault.js";

const RETRY_MS = 30 * 1000;
const START_TRIES = 10;
const START_MS = 3000;
const DOWN = new Set(["notRunning", "disconnected", "hostMissing", "timeout"]);

// `note` is said instead of the state, after something the user did.
let view = { state: "checking", note: "" };
let retry = null;
let starting = false;
const watchers = [];
const interests = [];

function show(next) {
  view = { note: "", ...next };
  clearTimeout(retry);
  retry = null;
  if (DOWN.has(view.state) && !starting) {
    // Only for someone who is waiting: each attempt starts the helper.
    retry = setTimeout(() => interests.some((wanted) => wanted()) && refresh(), RETRY_MS);
  }
  for (const watcher of watchers) {
    watcher(view);
  }
}

export const connectionView = () => view;

export async function refresh(note = "") {
  show({ state: await readConnection(), note });
  return view.state;
}

// `callback` gets each new view; `wanted` says whether somebody waits for Vaultwerk to come back.
export function watchConnection(callback, wanted) {
  watchers.push(callback);
  interests.push(wanted);
}

// Starts Vaultwerk and looks for it for half a minute. Resolves with the state at the end.
export async function launch() {
  if (starting) {
    return view.state;
  }
  starting = true;
  show({ state: "starting" });
  const reply = await ask("launch");
  if (reply.ok) {
    for (let i = 0; i < START_TRIES; ++i) {
      await new Promise((resolve) => setTimeout(resolve, START_MS));
      const state = await readConnection();
      if (state !== "notRunning") {
        starting = false;
        show({ state });
        return state;
      }
    }
  }
  starting = false;
  show({ state: "notRunning", note: "startFailed" });
  return view.state;
}

// The state itself says best what "notPaired" means now.
const noteOf = ({ ok, error }) => (ok || error === "notPaired" ? "" : error);

export async function connectBrowser() {
  show({ state: "approving" });
  await refresh(noteOf(await pair()));
}

// Vaultwerk shows its unlock page; what comes of it is told by an "unlocked" event.
export async function unlock() {
  const reply = await ask("unlock");
  if (!reply.ok) {
    await refresh(noteOf(reply));
  }
  return reply;
}

onState((state) => {
  if (DOWN.has(state)) {
    if (!starting) {
      show({ state });
    }
  } else if (view.state !== "approving") {
    refresh();
  }
});
