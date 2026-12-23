// SPDX-License-Identifier: GPL-3.0-only

const element = (id) => document.getElementById(id);
const ask = (type) => chrome.runtime.sendMessage({ type });

async function refresh() {
  const reply = await ask("status");
  element("launch").hidden = reply?.error !== "notRunning";
  element("unlock").hidden = reply?.state !== "locked";
  if (reply?.ok) {
    element("status").textContent = `Vaultwerk is ${reply.state}.`;
  } else if (reply?.error === "notRunning") {
    element("status").textContent = "Vaultwerk is not running.";
  } else {
    element("status").textContent = `No connection to Vaultwerk (${reply?.error ?? "no answer"}).`;
  }
}

element("launch").addEventListener("click", async () => {
  const reply = await ask("launch");
  element("status").textContent = reply?.ok ? "Vaultwerk is starting." : "Vaultwerk could not be started.";
});

element("unlock").addEventListener("click", async () => {
  const reply = await ask("unlock");
  if (!reply?.ok) {
    element("status").textContent = "Vaultwerk could not be opened.";
  }
});

// Temporary, see worker.js.
element("arm").addEventListener("click", async () => {
  await chrome.storage.session.set({ openPopupTrial: "armed" });
  window.close();
});
const { openPopupTrial } = await chrome.storage.session.get("openPopupTrial");
element("trial").textContent = openPopupTrial ?? "not run";
await chrome.action.setBadgeText({ text: "" });

await refresh();
