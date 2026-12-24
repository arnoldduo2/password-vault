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
  const DISMISS_MS = 1000;
  const WATCH_MS = 60 * 1000;
  // A click on a button and the submission that follows it are one.
  const SAME_MS = 1000;
  const ACTION_MS = 30 * 1000;
  const MAX_USERNAME = 1024;
  const MAX_PASSWORD = 4096;
  const OTHER_BUTTON = /show|hide|reveal|forg[oe]t|reset|cancel|back|clear|close|resend|generate/i;

  // The submitted login that is not decided yet:
  // { kind, username, password, field, port, timer, since, goneSince, emptiedSince, dismissed, moved, leaving }.
  // `dismissed`: when the user last did something that can close the form.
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

  // The forms that ask for the same again. After a login that is any form with a password. A sign-up or change often ends
  // on the login form, so there it is only the same kind. `counts`: isThere also takes fields the site has locked while
  // it works.
  function formsAgain(kind, counts) {
    lookForRoots();
    return findForms(document, counts).filter((form) => (kind === "login" ? typedPassword(form) : form.kind === kind));
  }

  const asksAgain = (kind) => formsAgain(kind, isThere).length > 0;

  // `outcome`: "worked", "refused", or "unclear".
  function decide(outcome) {
    const { port, timer } = pending;
    clearInterval(timer);
    pending = null;
    port.postMessage({ outcome });
  }

  // The form is still there, or the user has put it away. A login has failed then. After a sign-up or change some sites
  // show the same form again although it worked.
  const giveUp = () => decide(pending.kind === "login" ? "refused" : "unclear");

  function look() {
    const { kind, password, field, since, leaving, dismissed } = pending;
    const now = performance.now();
    const isLast = now - since >= WATCH_MS;
    const again = formsAgain(kind, isThere);
    // A form can look like another kind while its button says "Please wait".
    if (again.length > 0 || (!isLast && isThere(field) && field.value === password)) {
      pending.goneSince = null;
      const isEmptied = kind !== "login" && again.length > 0 && again.every((form) => typedPassword(form).value === "");
      pending.emptiedSince = isEmptied ? (pending.emptiedSince ?? now) : null;
      if (isLast || (isEmptied && !leaving && now - pending.emptiedSince >= GONE_MS)) {
        giveUp();
      }
      return;
    }
    if (pending.goneSince === null && now - dismissed <= DISMISS_MS + 100) {
      giveUp();
      return;
    }
    pending.goneSince ??= now;
    // With another page on its way, that page decides: the worker sees that the port closes.
    if (isLast || (!leaving && now - pending.goneSince >= GONE_MS)) {
      decide("worked");
    }
  }

  // Whether a click can close the form or open another in its place. Others, such as one in a field or on the empty page
  // while the user waits, say nothing.
  function canDismiss(event) {
    const path = event.composedPath();
    const [target] = path;
    if (!(target instanceof Element) || target.closest("label, select, textarea")) {
      return false;
    }
    if (path.some((node) => isButton(node) || (node instanceof Element && node.matches("a, [role=link], [role=tab]")))) {
      return true;
    }
    if (target.localName === "input") {
      return false;
    }
    const dialog = pending.field.closest("dialog, [role=dialog], [role=alertdialog], [aria-modal=true]");
    // Beside the dialog; or something that is made to look like a button.
    return (dialog && (target === dialog || !path.includes(dialog))) || getComputedStyle(target).cursor === "pointer";
  }

  // The user does something while the form can be used, so the site is probably not working on it any more. If the form
  // goes away right after that, the user has put it away.
  function noteDismissal(event) {
    const submission = pending;
    if (!submission || !event.isTrusted || (event.type === "keydown" ? event.key !== "Escape" : !canDismiss(event))) {
      return;
    }
    if (formsAgain(submission.kind, isShown).length > 0) {
      submission.dismissed = performance.now();
      setTimeout(() => pending === submission && look(), DISMISS_MS);
    }
  }

  // A page can submit a form by itself, and the browser calls that event trusted too. So the user must have clicked or
  // pressed a key not long before, and each time counts for one submission.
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
    lastAction = -Infinity;
    if (pending) {
      if (pending.username === username && pending.password === password && since - pending.since < SAME_MS) {
        pending.dismissed = -Infinity;
        return;
      }
      if (!asksAgain(pending.kind)) {
        // This is the login after a sign-up, for example.
        decide("worked");
      } else if (pending.kind === kind) {
        // The user corrects it.
        decide("refused");
      } else {
        giveUp();
      }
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
      goneSince: null, emptiedSince: null, dismissed: -Infinity, moved: false, leaving: false,
    };
    port.postMessage({ kind, username, password });
  }

  // First, so that a click or key counts for its own event too.
  for (const type of ["pointerdown", "keydown", "click"]) {
    addEventListener(type, act, true);
  }
  // Before a click is taken for a submission: that one is not about the submission before it.
  for (const type of ["click", "keydown"]) {
    addEventListener(type, noteDismissal, true);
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
    if (!pending.moved && asksAgain(pending.kind)) {
      // The user leaves.
      giveUp();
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
