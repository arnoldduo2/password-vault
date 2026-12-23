// SPDX-License-Identifier: GPL-3.0-only

// Notices that the user has submitted a login, a sign-up or a new password, and whether it seems to have worked: then
// the form goes away. A content script, loaded after forms.js.

(() => {
  if (!isAllowedPage) {
    return;
  }

  const LOOK_MS = 500;
  // A site can take a form away while it works, and show it again when the login was refused.
  const GONE_MS = 3000;
  const WATCH_MS = 60 * 1000;
  // A click on a button and the submission that follows it are one.
  const SAME_MS = 1000;
  const ACTION_MS = 30 * 1000;
  const MAX_USERNAME = 1024;
  const MAX_PASSWORD = 4096;
  const OTHER_BUTTON = /show|hide|reveal|forg[oe]t|reset|cancel|back|clear|close|resend|generate/i;

  // The submitted login that is not decided yet:
  // { kind, username, password, field, port, timer, since, goneSince, moved, leaving }.
  let pending = null;

  const typedPassword = (form) => form.newPassword ?? form.password;

  // --- Which form ---

  const isButton = (node) =>
    node instanceof Element && node.matches("button, input[type=submit], input[type=image], input[type=button], [role=button]");

  const isSubmitButton = (button) =>
    button.form && (button.type === "submit" || button.type === "image");

  const textOf = (button) =>
    [button.textContent, button.value, button.getAttribute("aria-label"), button.id].join(" ");

  // Whether a button sends this form. Without a form element or a submit button, it is the first one after the fields
  // that doesn't say it is for something else.
  function sends(button, form) {
    const field = typedPassword(form) ?? form.username;
    if (isSubmitButton(button)) {
      return button.form === field.form;
    }
    const place = field.form ?? field.getRootNode();
    const buttons = [...place.querySelectorAll("button, input[type=submit], input[type=image], input[type=button], [role=button]")];
    if (field.form && buttons.some(isSubmitButton)) {
      return false;
    }
    const last = form.repeated ?? field;
    const first = buttons.find(
      (other) =>
        last.compareDocumentPosition(other) & Node.DOCUMENT_POSITION_FOLLOWING && !OTHER_BUTTON.test(textOf(other)),
    );
    return first === button;
  }

  function submittedForm(event) {
    const button = event.type === "click" && event.composedPath().find(isButton);
    if (event.type === "click" && !button) {
      return null;
    }
    lookForRoots();
    const forms = findForms(document).filter(({ kind }) => kind !== "code");
    const [target] = event.composedPath();
    if (event.type === "submit") {
      return forms.find((form) => (typedPassword(form) ?? form.username).form === target);
    }
    if (event.type === "keydown") {
      return forms.find((form) => [form.username, form.password, form.newPassword, form.repeated].includes(target));
    }
    return forms.find((form) => sends(button, form));
  }

  // --- What becomes of it ---

  async function send(message) {
    try {
      await chrome.runtime.sendMessage(message);
    } catch {
      // The extension was updated; this page has to be loaded again.
    }
  }

  // Whether the page asks for the same again, also with fields it has locked while it works. After a login any form with
  // a password means that it failed. A sign-up or change often ends on the login form, so there only the same kind does.
  function asksAgain(kind) {
    lookForRoots();
    return findForms(document, isThere).some((form) => (kind === "login" ? typedPassword(form) : form.kind === kind));
  }

  function decide(gone) {
    const { port, timer } = pending;
    clearInterval(timer);
    pending = null;
    port.postMessage({ gone });
  }

  function look() {
    const { kind, password, field, since, leaving } = pending;
    const now = performance.now();
    const isLast = now - since >= WATCH_MS;
    // A form can look like another kind while its button says "Please wait".
    const isThereYet = asksAgain(kind) || (!isLast && isThere(field) && field.value === password);
    if (isThereYet) {
      pending.goneSince = null;
      if (isLast) {
        decide(false);
      }
      return;
    }
    pending.goneSince ??= now;
    // With another page on its way, that page decides: the worker sees that the port closes.
    if (isLast || (!leaving && now - pending.goneSince >= GONE_MS)) {
      decide(true);
    }
  }

  // A page can submit a form by itself, and the browser calls that event trusted too. So the user must have clicked or
  // pressed a key not long before.
  let lastAction = -Infinity;
  function act(event) {
    if (event.isTrusted) {
      lastAction = performance.now();
    }
  }

  function notice(event) {
    if (!event.isTrusted || performance.now() - lastAction > ACTION_MS) {
      return;
    }
    const form = submittedForm(event);
    if (!form) {
      return;
    }
    const username = (form.username?.value.trim() || form.account).slice(0, MAX_USERNAME);
    const password = typedPassword(form)?.value;
    if (form.kind === "username") {
      if (username) {
        send({ type: "username", username });
      }
      return;
    }
    if (!password || password.length > MAX_PASSWORD || (form.repeated?.value && form.repeated.value !== password)) {
      return;
    }
    const { kind } = form;
    const since = performance.now();
    if (pending) {
      if (pending.username === username && pending.password === password && since - pending.since < SAME_MS) {
        return;
      }
      // The one before this has failed, unless this is the login after a sign-up.
      decide(!asksAgain(pending.kind));
    }
    let port;
    try {
      port = chrome.runtime.connect({ name: "submitted" });
    } catch {
      return;
    }
    // The worker has waited long enough, or is gone.
    port.onDisconnect.addListener(() => {
      if (pending?.port === port) {
        clearInterval(pending.timer);
        pending = null;
      }
    });
    pending = {
      kind, username, password, field: typedPassword(form), port, timer: setInterval(look, LOOK_MS), since,
      goneSince: null, moved: false, leaving: false,
    };
    port.postMessage({ kind, username, password });
  }

  // First, so that a click or key counts for its own event too.
  for (const type of ["pointerdown", "keydown", "click"]) {
    addEventListener(type, act, true);
  }
  addEventListener("submit", notice, true);
  addEventListener("click", notice, true);
  addEventListener("keydown", (event) => event.key === "Enter" && !event.isComposing && notice(event), true);
  // Another page is about to be loaded, by this page: not by a link or the address bar, which the user goes to.
  navigation.addEventListener("navigate", (event) => {
    if (pending && !event.destination.sameDocument) {
      pending.moved = !event.userInitiated || event.formData !== null || performance.now() - pending.since < SAME_MS;
    }
  });
  addEventListener("beforeunload", () => {
    if (!pending) {
      return;
    }
    if (pending.kind === "login" && !pending.moved && asksAgain("login")) {
      // The user gives up and leaves.
      decide(false);
    } else {
      pending.leaving = true;
    }
  });

  // The worker asks the page that came after a submission, or the one a made password was filled in.
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id || message.type !== "asksPassword") {
      return false;
    }
    const answer = () => sendResponse(asksAgain(message.kind));
    if (document.readyState === "loading") {
      // Its scripts may still have to draw the form.
      document.addEventListener("DOMContentLoaded", () => setTimeout(answer, GONE_MS), { once: true });
      return true;
    }
    answer();
    return false;
  });
})();
