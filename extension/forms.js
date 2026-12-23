// SPDX-License-Identifier: GPL-3.0-only

// Finds login forms in a page. A content script, loaded before content.js and notice.js, which use what this declares.

// Only a page that is https all the way up, of one origin and not sandboxed.
const isAllowedPage =
  self.origin === location.origin &&
  location.protocol === "https:" &&
  [...location.ancestorOrigins].every((origin) => origin === location.origin);

const { findForms, fillField, isShown } = (() => {
  const TEXT_TYPES = new Set(["text", "email", "tel", "url", ""]);
  const PASSWORD_NAME = /pass(?!age|port|enger|ive)|pwd|contrase|kennwort|senha/i;
  const USERNAME_NAME = /user|login|log_?on|identifier|account.?name|member.?id/i;
  const LOGIN_CONTEXT = /log.?in|log.?on|sign.?in|auth|session/i;
  const SIGNUP_CONTEXT = /sign.?up|regist|create|enrol|join/i;
  const OLD_PASSWORD = /old|current|existing/i;
  const SIX_DIGITS = /^\^?(\\d|\[0-9\])\{6\}\$?$/;
  const OTHER_NUMBER = /zip|post|captcha|coupon|promo|birth|date|amount|price/i;

  // Fields that were password fields once: a "show password" button makes them text fields.
  const seenPasswords = new WeakSet();

  const hints = (input) => (input.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);
  const names = (input) => `${input.name} ${input.id}`;

  function isPassword(input) {
    if (input.type === "password") {
      seenPasswords.add(input);
      return true;
    }
    return (
      input.type === "text" &&
      (seenPasswords.has(input) ||
        hints(input).some((hint) => hint === "current-password" || hint === "new-password") ||
        (PASSWORD_NAME.test(names(input)) && !hints(input).includes("username")))
    );
  }

  function takesSixDigits(input) {
    const numeric = input.inputMode === "numeric" || input.type === "tel" || input.type === "number";
    return (
      (TEXT_TYPES.has(input.type) || input.type === "number") &&
      (SIX_DIGITS.test(input.pattern) || (numeric && input.getAttribute("maxlength") === "6"))
    );
  }

  // Those that ask for a one-time code: they say so, or the page has just one field for 6 digits.
  function codesIn(shown) {
    const said = shown.filter((input) => hints(input).includes("one-time-code"));
    const digits = shown.filter(takesSixDigits);
    const [only] = digits;
    return said.length === 0 && digits.length === 1 && !isPassword(only) && !OTHER_NUMBER.test(names(only))
      ? [only]
      : said;
  }

  // Whether the user can see and use it. Decoys against robots are hidden in one of these ways.
  function isShown(input) {
    if (!input.isConnected || input.disabled || input.readOnly) {
      return false;
    }
    const box = input.getBoundingClientRect();
    return (
      box.width >= 40 &&
      box.height >= 8 &&
      box.right + scrollX > 0 &&
      box.bottom + scrollY > 0 &&
      input.checkVisibility({ opacityProperty: true, visibilityProperty: true })
    );
  }

  // All inputs in page order, those in open shadow roots included. `roots` collects the shadow roots.
  function inputsIn(root, roots, found = []) {
    for (const element of root.querySelectorAll("*")) {
      if (element.localName === "input") {
        found.push(element);
      } else if (element.shadowRoot) {
        roots?.push(element.shadowRoot);
        inputsIn(element.shadowRoot, roots, found);
      }
    }
    return found;
  }

  // The part of the page an input belongs to: its form, or else the smallest part with another field in it.
  function groupOf(input, fields) {
    if (input.form) {
      return input.form;
    }
    let part = input.parentNode;
    while (part?.parentNode && !fields.some((field) => field !== input && part.contains(field))) {
      part = part.parentNode;
    }
    return part ?? input.getRootNode();
  }

  function contextOf(group) {
    if (!(group instanceof Element)) {
      return "";
    }
    const button = group.querySelector("button:not([type=button]), input[type=submit]");
    return [
      group.id, group.getAttribute("name"), group.getAttribute("class"), group.getAttribute("action"),
      button?.textContent, button?.value,
    ].join(" ");
  }

  function sortPasswords(passwords, context) {
    const hinted = (hint) => passwords.find((input) => hints(input).includes(hint));
    const current = hinted("current-password");
    const fresh = hinted("new-password");
    if (passwords.length >= 3 || (passwords.length === 2 && (current || OLD_PASSWORD.test(names(passwords[0]))))) {
      const password = current ?? passwords[0];
      const others = passwords.filter((input) => input !== password);
      return { kind: "change", password, newPassword: others[0], repeated: others[1] ?? null };
    }
    if (passwords.length === 2 || fresh || (!current && SIGNUP_CONTEXT.test(context) && !LOGIN_CONTEXT.test(context))) {
      return { kind: "signup", password: null, newPassword: passwords[0], repeated: passwords[1] ?? null };
    }
    return { kind: "login", password: passwords[0], newPassword: null, repeated: null };
  }

  // [{ kind: "login" | "username" | "signup" | "change" | "code", username, password, newPassword, repeated, code,
  // account }]. `account` is a user name the page itself states in a field that is not shown. A "code" form has nothing
  // but the field for a one-time code.
  function findForms(root, roots) {
    const inputs = inputsIn(root, roots);
    const shown = inputs.filter(isShown);
    const passwords = shown.filter(isPassword);
    const codes = codesIn(shown);
    const texts = shown.filter(
      (input) => TEXT_TYPES.has(input.type) && !passwords.includes(input) && !codes.includes(input),
    );
    const fields = [...passwords, ...texts];

    const groups = new Map();
    for (const input of passwords) {
      const group = groupOf(input, fields);
      groups.set(group, [...(groups.get(group) ?? []), input]);
    }
    const isUsername = (input) => hints(input).includes("username") || USERNAME_NAME.test(names(input));
    const forms = [];
    for (const [group, members] of groups) {
      const { form } = members[0];
      const before = texts.filter(
        (input) =>
          input.form === form &&
          input.getRootNode() === members[0].getRootNode() &&
          input.compareDocumentPosition(members[0]) & Node.DOCUMENT_POSITION_FOLLOWING,
      );
      const username =
        before.findLast((input) => hints(input).includes("username")) ??
        before.findLast((input) => input.type === "email" || isUsername(input)) ??
        before.at(-1) ??
        null;
      const stated = inputs.find(
        (input) => input.form === form && input !== username && hints(input).includes("username") && input.value,
      );
      forms.push({
        ...sortPasswords(members, contextOf(group)),
        username,
        code: codes.find((input) => input.form === form) ?? null,
        account: stated?.value ?? "",
      });
    }
    // A first step that only asks for the user name.
    if (forms.length === 0) {
      const isLogin = (input) => LOGIN_CONTEXT.test(`${contextOf(input.form)} ${location.pathname}`);
      const username =
        texts.find((input) => hints(input).includes("username")) ??
        texts.find((input) => USERNAME_NAME.test(names(input))) ??
        texts.find((input) => input.type === "email" && isLogin(input));
      if (username) {
        forms.push({
          kind: "username", username, password: null, newPassword: null, repeated: null, code: null, account: "",
        });
      }
    }
    if (codes.length > 0 && !forms.some(({ code }) => code)) {
      forms.push({
        kind: "code", username: null, password: null, newPassword: null, repeated: null, code: codes[0], account: "",
      });
    }
    return forms;
  }

  // Types a value the way frameworks notice: with the browser's own setter, followed by the events of typing.
  function fillField(input, value) {
    input.focus({ preventScroll: true });
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, value);
    input.dispatchEvent(
      new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText" }),
    );
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  return { findForms, fillField, isShown };
})();
