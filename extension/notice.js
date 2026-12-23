// SPDX-License-Identifier: GPL-3.0-only

// Notices that the user has submitted a login, a sign-up or a new password, and whether it seems to have worked: then
// the form goes away. A content script, loaded after forms.js.

(() => {
  if (!isAllowedPage) {
    return;
  }

  const SETTLE_MS = 3000;
  const ACTION_MS = 30 * 1000;
  const MAX_USERNAME = 1024;
  const MAX_PASSWORD = 4096;
  const OTHER_BUTTON = /show|hide|reveal|forg[oe]t|reset|cancel|back|clear|close|resend|generate/i;

  // The submitted login that is not decided yet: { username, password, port, timer, leaving }.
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
    const forms = findForms(document).filter(({ kind }) => kind !== "code");
    const [target] = event.composedPath();
    if (event.type === "submit") {
      return forms.find((form) => (typedPassword(form) ?? form.username).form === target);
    }
    if (event.type === "keydown") {
      return forms.find((form) => [form.username, form.password, form.newPassword, form.repeated].includes(target));
    }
    const button = event.composedPath().find(isButton);
    return button && forms.find((form) => sends(button, form));
  }

  // --- What becomes of it ---

  async function send(message) {
    try {
      await chrome.runtime.sendMessage(message);
    } catch {
      // The extension was updated; this page has to be loaded again.
    }
  }

  function settle() {
    if (!pending || pending.leaving) {
      // The site is still thinking about its answer. When the page goes, the worker sees that the port closes.
      return;
    }
    const { port } = pending;
    pending = null;
    port.postMessage({ gone: !findForms(document).some(typedPassword) });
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
    // A click on the button and the submission that follows it are one.
    if (pending?.username !== username || pending.password !== password) {
      // The one before this can't have worked.
      pending?.port.postMessage({ gone: false });
      clearTimeout(pending?.timer);
      pending = null;
      let port;
      try {
        port = chrome.runtime.connect({ name: "submitted" });
      } catch {
        return;
      }
      // The worker has waited long enough, or is gone.
      port.onDisconnect.addListener(() => {
        if (pending?.port === port) {
          clearTimeout(pending.timer);
          pending = null;
        }
      });
      pending = { username, password, port, leaving: false };
      port.postMessage({ username, password });
    }
    clearTimeout(pending.timer);
    pending.timer = setTimeout(settle, SETTLE_MS);
  }

  // First, so that a click or key counts for its own event too.
  for (const type of ["pointerdown", "keydown", "click"]) {
    addEventListener(type, act, true);
  }
  addEventListener("submit", notice, true);
  addEventListener("click", notice, true);
  addEventListener("keydown", (event) => event.key === "Enter" && !event.isComposing && notice(event), true);
  // The browser has begun to load another page. That can take longer than the form is watched for.
  addEventListener("beforeunload", () => {
    if (pending) {
      pending.leaving = true;
    }
  });

  // The worker asks the page that came after a submission.
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id || message.type !== "asksPassword") {
      return false;
    }
    const answer = () => sendResponse(findForms(document).some((form) => Boolean(typedPassword(form))));
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", answer, { once: true });
      return true;
    }
    answer();
    return false;
  });
})();
