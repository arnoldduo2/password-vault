// SPDX-License-Identifier: GPL-3.0-only

// Finds login forms in a page. A content script, loaded before content.js and notice.js, which use what this declares.

// Only a page that is https all the way up, of one origin and not sandboxed.
const isAllowedPage =
  self.origin === location.origin &&
  location.protocol === "https:" &&
  [...location.ancestorOrigins].every((origin) => origin === location.origin);

const { findForms, lookForRoots, elementsIn, fillField, isShown, isThere } = (() => {
  const TEXT_TYPES = new Set(["text", "email", "tel", "url", ""]);
  const BOX_TYPES = new Set(["number", "password"]);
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

  // One of several fields for a single character each.
  const isBox = (input) => input.maxLength === 1;

  function isPassword(input) {
    if (isBox(input)) {
      return false;
    }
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

  const saysCode = (input) => hints(input).includes("one-time-code");

  // 6 to 8 fields in a row, one for each digit of a code. The first often takes a whole code as well, for pasting.
  function splitCodesIn(shown) {
    const rows = [[]];
    for (const input of shown) {
      const [first] = rows.at(-1);
      const fits = (TEXT_TYPES.has(input.type) || BOX_TYPES.has(input.type)) && (isBox(input) || saysCode(input));
      if (!fits || (first && (first.form !== input.form || first.getRootNode() !== input.getRootNode()))) {
        rows.push([]);
      }
      if (fits) {
        rows.at(-1).push(input);
      }
    }
    return rows.filter(({ length }) => length >= 6 && length <= 8);
  }

  // The fields that ask for a one-time code, each a list, as a code can be split: they say so, or they are a row for
  // single digits, or the page has just one field for 6 digits.
  function codesIn(shown) {
    const split = splitCodesIn(shown);
    const said = shown.filter((input) => saysCode(input) && !split.flat().includes(input)).map((input) => [input]);
    if (split.length + said.length > 0) {
      return [...split, ...said];
    }
    const digits = shown.filter(takesSixDigits);
    const [only] = digits;
    return digits.length === 1 && !isPassword(only) && !OTHER_NUMBER.test(names(only)) ? [[only]] : [];
  }

  // --- Whether the user can see a field ---

  const MIN_HEIGHT = 8;
  const MIN_WIDTH = 16;
  // Sites fade what can't be used for the moment, but not as far as this.
  const MIN_OPACITY = 0.2;

  const outerOf = (element) => element.assignedSlot ?? element.parentElement ?? element.getRootNode().host ?? null;

  // Whether an element carries, and so cuts off, what is inside it with a position of its own.
  function holds(style, position) {
    if (position !== "absolute" && position !== "fixed") {
      return true;
    }
    return (
      (position === "absolute" && style.position !== "static") ||
      [style.transform, style.translate, style.scale, style.rotate, style.filter, style.perspective].some(
        (value) => value !== "none") ||
      /paint|layout|strict|content/.test(style.contain) ||
      /transform|filter|perspective/.test(style.willChange)
    );
  }

  const cut = (one, other) => ({
    left: Math.max(one.left, other.left), top: Math.max(one.top, other.top),
    right: Math.min(one.right, other.right), bottom: Math.min(one.bottom, other.bottom),
  });

  // What `outer` leaves of a box inside it. What is only scrolled away counts as being anywhere in `outer`.
  function cutByScroller(box, outer, style) {
    const edge = outer.getBoundingClientRect();
    const reach = cut(box, {
      left: style.overflowX === "visible" ? -Infinity : edge.left,
      right: style.overflowX === "visible" ? Infinity : edge.right,
      top: style.overflowY === "visible" ? -Infinity : edge.top,
      bottom: style.overflowY === "visible" ? Infinity : edge.bottom,
    });
    const scrolls = (overflow) => overflow === "auto" || overflow === "scroll";
    // Nobody can scroll to what lies before the start.
    const start = style.direction === "rtl" ? outer.clientWidth - outer.scrollWidth : 0;
    if (scrolls(style.overflowX) && box.right - edge.left + outer.scrollLeft > start) {
      reach.left = edge.left;
      reach.right = edge.right;
    }
    if (scrolls(style.overflowY) && box.bottom - edge.top + outer.scrollTop > 0) {
      reach.top = edge.top;
      reach.bottom = edge.bottom;
    }
    return reach;
  }

  // { opacity, reach, now, isClipped, isClippedAround, isBehind }: how much of its colour is left, the part of the page
  // the user can bring it into, the part of it that is in view now, and what has to be looked at more closely.
  function viewOf(input) {
    const view = {
      opacity: 1, reach: cut(input.getBoundingClientRect(), { left: -Infinity, top: -Infinity, right: Infinity, bottom: Infinity }),
      now: cut(input.getBoundingClientRect(), { left: 0, top: 0, right: innerWidth, bottom: innerHeight }),
      isClipped: false, isClippedAround: false, isBehind: false,
    };
    let position = "static";
    for (let element = input; element; element = outerOf(element)) {
      const style = getComputedStyle(element);
      if (style.display === "contents") {
        continue;
      }
      view.opacity *= Number(style.opacity);
      view.isBehind ||= Number(style.zIndex) < 0;
      if (style.clipPath !== "none" || style.clip !== "auto") {
        view[element === input ? "isClipped" : "isClippedAround"] = true;
      }
      if (element !== input && !holds(style, position)) {
        continue;
      }
      position = style.position;
      // The overflow of the page itself is that of the window, and an element within a line has none.
      const isPage = element === document.body || element === document.documentElement;
      if (element !== input && !isPage && style.display !== "inline" &&
        (style.overflowX !== "visible" || style.overflowY !== "visible")) {
        view.reach = cutByScroller(view.reach, element, style);
        view.now = cut(view.now, element.getBoundingClientRect());
      }
    }
    return view;
  }

  // Looks at five points of a field that is in view, for a page that cuts it to a shape or puts it below another part.
  // Only for such a field: others are often covered, by a banner or by the label the site puts on them.
  function isSeenAt({ left, top, right, bottom }, input, isBehind) {
    const points = [[0.5, 0.5], [0.15, 0.2], [0.85, 0.2], [0.15, 0.8], [0.85, 0.8]];
    const root = input.getRootNode();
    const seen = points.filter(([x, y]) => {
      const stack = root
        .elementsFromPoint(left + (right - left) * x, top + (bottom - top) * y)
        .filter(({ localName }) => !localName.startsWith("vaultwerk-"));
      return isBehind
        ? stack[0] === input || [...(input.labels ?? [])].some((label) => label.contains(stack[0] ?? null))
        : stack.includes(input);
    });
    // A shape can round the corners off. What is put behind the page has no reason to be covered at all.
    return seen.length >= (isBehind ? points.length : 3);
  }

  // Whether the user can see it, or could by scrolling. Decoys against robots are hidden in one of these ways, and so
  // would be a field that is to collect more than the user knows of. It can't find every way, such as text in the colour
  // of the page: that is why Vaultwerk says what a page can get of a card.
  function isThere(input) {
    if (!input.isConnected) {
      return false;
    }
    const box = input.getBoundingClientRect();
    // The month of a card can be a list, or a field for two digits.
    const isSmall = (input.maxLength > 0 && input.maxLength <= 4) || saysCode(input) || input.localName === "select";
    if (
      box.width < (isSmall ? MIN_WIDTH : 40) ||
      box.height < MIN_HEIGHT ||
      !input.checkVisibility({ opacityProperty: true, visibilityProperty: true })
    ) {
      return false;
    }
    const { opacity, reach, now, isClipped, isClippedAround, isBehind } = viewOf(input);
    if (
      opacity < MIN_OPACITY ||
      reach.right - reach.left < MIN_WIDTH ||
      reach.bottom - reach.top < MIN_HEIGHT ||
      reach.right + scrollX <= 0 ||
      reach.bottom + scrollY <= 0 ||
      // A page can be wider than the window. What is further right counts while it is in view.
      Math.min(reach.left, reach.left + scrollX) + MIN_WIDTH > innerWidth
    ) {
      return false;
    }
    if (!isClipped && !isClippedAround && !isBehind) {
      return true;
    }
    const isInView = now.right - now.left >= MIN_WIDTH && now.bottom - now.top >= MIN_HEIGHT;
    // Further down the page only a shape around it is let pass: sites cut whole sections to one.
    return isInView ? isSeenAt(now, input, isBehind) : !isClipped && !isBehind;
  }

  // ... and use it.
  const isShown = (input) => !input.disabled && !input.readOnly && isThere(input);

  // The open shadow roots in the page, as they were at the last look: only a look at every element finds them.
  let shadowRoots = [];
  function rootsIn(root) {
    return [...root.querySelectorAll("*")]
      .filter((element) => element.shadowRoot)
      .flatMap(({ shadowRoot }) => [shadowRoot, ...rootsIn(shadowRoot)]);
  }
  function lookForRoots() {
    shadowRoots = rootsIn(document);
    return shadowRoots;
  }

  // In page order within the document and each shadow root.
  const elementsIn = (selector, root = document) => [
    ...root.querySelectorAll(selector),
    ...shadowRoots.filter(({ host }) => host.isConnected).flatMap((shadow) => [...shadow.querySelectorAll(selector)]),
  ];

  // All inputs but those for a card: some shops use a password field for its security code.
  const inputsIn = (root) => elementsIn("input", root).filter((input) => !isCardField(input));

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

  // [{ kind: "login" | "username" | "signup" | "change" | "code", username, password, newPassword, repeated, codes,
  // account }]. `account` is a user name the page itself states in a field that is not shown. `codes` are the fields for
  // a one-time code: none, one, or one for each digit; a "code" form has nothing else. `counts` says which fields do:
  // those the user can use, or with isThere also those a site has locked while it works. Only shadow roots that
  // lookForRoots() has found are searched.
  function findForms(root, counts = isShown) {
    const inputs = inputsIn(root);
    const shown = inputs.filter(counts);
    const passwords = shown.filter(isPassword);
    const codes = codesIn(shown);
    const texts = shown.filter(
      (input) =>
        TEXT_TYPES.has(input.type) && !isBox(input) && !passwords.includes(input) && !codes.flat().includes(input),
    );
    const codesOf = (form) => codes.find(([input]) => input.form === form) ?? [];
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
        codes: codesOf(form),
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
          kind: "username", username, password: null, newPassword: null, repeated: null, codes: [], account: "",
        });
      }
    }
    if (codes.length > 0 && !forms.some((form) => form.codes.length > 0)) {
      forms.push({
        kind: "code", username: null, password: null, newPassword: null, repeated: null, codes: codes[0], account: "",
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

  return { findForms, lookForRoots, elementsIn, fillField, isShown, isThere };
})();
