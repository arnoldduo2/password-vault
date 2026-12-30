// SPDX-License-Identifier: GPL-3.0-only

// Tells the worker of a card the user types, and when its fields go away. Nobody can tell whether the payment went
// through. A checkout can have a document for each field, so each tells only what it has. A content script, loaded after
// card-forms.js and forms.js.

(() => {
  if (!isCardPage) {
    return;
  }

  const LOOK_MS = 500;
  // A site can take the fields away for a moment, as while it draws the page again.
  const GONE_MS = 3000;

  // Whether the user has typed in the field for the number.
  let typed = false;
  let port = null;
  // What the worker was told last.
  let told = null;
  let watching = null;
  let goneSince = null;

  function post(message) {
    if (!port) {
      try {
        port = chrome.runtime.connect({ name: "card" });
      } catch {
        // The extension was updated; this page has to be loaded again.
        return;
      }
      // The browser stops an idle worker, and what it knew is gone.
      port.onDisconnect.addListener(() => {
        port = null;
      });
      if (told && message !== told) {
        port.postMessage(told);
      }
    }
    port.postMessage(message);
  }

  function tell(card) {
    if (told && Object.keys(card).every((part) => card[part] === told[part])) {
      return;
    }
    told = card;
    post(card);
  }

  function stopWatching() {
    clearInterval(watching);
    watching = null;
    goneSince = null;
    typed = false;
    told = null;
  }

  function look() {
    lookForRoots();
    const field = findCardFields(isThere)?.number;
    if (field) {
      goneSince = null;
      if (field.value === "") {
        // By the site, which then has no use for it any more, or by the user.
        tell({ ...told, number: "" });
        stopWatching();
      }
      return;
    }
    goneSince ??= performance.now();
    if (performance.now() - goneSince >= GONE_MS) {
      post({ gone: true });
      stopWatching();
    }
  }

  function read() {
    const fields = findCardFields(isThere);
    if (!fields || (told?.number && !fields.number)) {
      // The click that sent the form was also the end of typing, and the form is gone already.
      return;
    }
    const card = readCard();
    if (!typed || isFilled(card.number)) {
      card.number = "";
    }
    tell(card);
    if (card.number) {
      watching ??= setInterval(look, LOOK_MS);
    } else if (watching) {
      clearInterval(watching);
      watching = null;
    }
  }

  function onInput(event) {
    const [field] = event.composedPath();
    // Not what a script of the page or Vaultwerk itself has put in.
    if (!event.isTrusted || !["input", "select"].includes(field?.localName) || !isCardField(field)) {
      return;
    }
    typed ||= findCardFields(isThere)?.number === field;
    // After the page's own listeners: some put spaces between the digits.
    setTimeout(read);
  }

  addEventListener("input", onInput, true);
  addEventListener("change", onInput, true);
})();
