// SPDX-License-Identifier: GPL-3.0-only

// Puts the Vaultwerk mark in the login fields of a page, in the field for a 2FA code, in that for a new password of a
// sign-up and in that for the number of a card, shows the list and fills what the user chose.
// The page is not trusted: it sees that the mark is there, but not what the list shows, and only the user's own click
// opens it. What this script says about itself is not trusted either; the worker goes by what the browser says.

(() => {
  const MARK = 24;
  const LIST = { width: 320, height: 264 };
  const SCAN_MS = 250;
  const ROOTS_MS = 2000;
  // What a transition changes when it shows something, and not only its colour.
  const MOVES = new Set([
    "opacity", "transform", "translate", "scale", "left", "right", "top", "margin-left", "width", "height", "max-height",
    "grid-template-rows", "clip-path", "visibility",
  ]);
  const POINTER_EVENTS = ["pointerdown", "mousedown", "pointerup", "mouseup", "click", "dblclick"];

  const CARD_TITLE = "Vaultwerk cards";
  const isTop = window === window.top;

  // What a mark is for, by what its list is asked for.
  const LABELS = {
    login: "Vaultwerk: show logins for this field",
    username: "Vaultwerk: show logins for this field",
    code: "Vaultwerk: fill a 2FA code",
    password: "Vaultwerk: suggest a password",
    card: "Vaultwerk: fill a payment card",
  };

  let forms = [];
  // By input: { host, wants, after }. `after`: the last field of a split code, which the mark is put behind.
  const marks = new Map();
  // The open list: { host, id, form, input }. `form` is null for a card.
  let list = null;
  let opening = 0;

  // The worker is gone after the extension was updated; this script stays until the page is loaded again.
  async function send(message) {
    try {
      return await chrome.runtime.sendMessage(message);
    } catch {
      return null;
    }
  }

  // --- What is drawn over the page ---

  // The page's own styles must not reach it, and it must not move anything in the page: a popover is in the top layer.
  function makeHost(name, width, height) {
    const host = document.createElement(name);
    host.popover = "manual";
    const styles = {
      all: "initial", position: "fixed", inset: "auto", margin: "0", padding: "0", border: "0", overflow: "hidden",
      background: "transparent", width: `${width}px`, height: `${height}px`,
    };
    for (const [property, value] of Object.entries(styles)) {
      host.style.setProperty(property, value, "important");
    }
    return host;
  }

  // While a modal dialog is open, everything outside it can't be clicked.
  function layerFor(input) {
    for (let node = input; node; node = node.parentNode ?? node.host) {
      if (node instanceof HTMLDialogElement && node.matches(":modal")) {
        return node;
      }
    }
    return document.documentElement;
  }

  function place(host, left, top) {
    host.style.setProperty("left", `${Math.round(left)}px`, "important");
    host.style.setProperty("top", `${Math.round(top)}px`, "important");
  }

  function setShown(host, shown) {
    if (host.isConnected && host.matches(":popover-open") !== shown) {
      host.togglePopover(shown);
    }
  }

  function makeMark(wants) {
    const host = makeHost("vaultwerk-mark", MARK, MARK);
    const root = host.attachShadow({ mode: "closed" });
    const button = document.createElement("button");
    button.type = "button";
    // Not a stop for Tab, which would come between the fields of the page. The keyboard has a shortcut.
    button.tabIndex = -1;
    button.setAttribute("aria-label", LABELS[wants]);
    button.title = "Vaultwerk";
    button.textContent = "V";
    const style = new CSSStyleSheet();
    style.replaceSync(`button {
      width: 100%; height: 100%; margin: 0; padding: 0; border: 1px solid #1b5fb8; border-radius: 5px;
      background: #ffffff; color: #1b5fb8; font: 700 14px/1 "Segoe UI", system-ui, sans-serif; cursor: pointer;
    }
    button:hover { background: #1b5fb8; color: #ffffff; }`);
    root.adoptedStyleSheets = [style];
    root.append(button);
    return host;
  }

  const isOurs = (node) => node === list?.host || [...marks.values()].some(({ host }) => host === node);

  // At the right end of the field, but beside a button that the site has put there. Null when the field is covered.
  function placeForMark(input) {
    const box = input.getBoundingClientRect();
    const top = box.top + (box.height - MARK) / 2;
    const root = input.getRootNode();
    for (let i = 0; i < 3; ++i) {
      const left = box.right - (i + 1) * (MARK + 4);
      if (left < box.left) {
        break;
      }
      const above = root
        .elementsFromPoint(left + MARK / 2, top + MARK / 2)
        .find((element) => !isOurs(element));
      if (above === input) {
        return { left, top };
      }
    }
    return null;
  }

  // Fields for one digit are too small to have it inside. Null when the last one is covered.
  function placeBehind(field) {
    const box = field.getBoundingClientRect();
    const middle = { left: box.left + box.width / 2, top: box.top + box.height / 2 };
    const above = field.getRootNode().elementsFromPoint(middle.left, middle.top).find((element) => !isOurs(element));
    if (above !== field) {
      return null;
    }
    return box.right + 4 + MARK <= innerWidth
      ? { left: box.right + 4, top: middle.top - MARK / 2 }
      : { left: box.right - MARK, top: box.bottom + 4 };
  }

  function placeAll() {
    for (const [input, { host, after }] of marks) {
      const spot = !isShown(input) ? null : after ? placeBehind(after) : placeForMark(input);
      if (spot) {
        place(host, spot.left, spot.top);
      }
      setShown(host, spot !== null);
    }
    if (list?.input.isConnected) {
      const box = list.input.getBoundingClientRect();
      const { offsetWidth: width, offsetHeight: height } = list.host;
      const below = box.bottom + 4;
      const top = below + height <= innerHeight ? below : Math.max(4, box.top - height - 4);
      place(list.host, Math.max(4, Math.min(box.left, innerWidth - width - 4)), top);
    }
  }

  let placing = 0;
  function placeSoon() {
    placing ||= requestAnimationFrame(() => {
      placing = 0;
      placeAll();
    });
  }

  // --- Finding the forms ---

  const observed = new WeakSet();
  const observer = new MutationObserver(scanSoon);
  function observe(root) {
    if (!observed.has(root)) {
      observed.add(root);
      observer.observe(root, {
        childList: true, subtree: true, attributes: true,
        attributeFilter: ["type", "style", "class", "hidden", "disabled", "readonly", "open"],
      });
    }
  }

  // The fields of a form that get a mark, with what each list is asked for.
  function markedFields({ kind, username, password, newPassword, codes }) {
    const fields = [[codes[0], "code"]];
    if (kind === "login" || kind === "username") {
      fields.push([username, kind], [password, kind]);
    } else if (kind === "signup") {
      fields.push([newPassword, "password"]);
    }
    return fields.filter(([input]) => input);
  }

  // Shadow roots are looked for only after something was added, and not again within ROOTS_MS: it takes a look at every
  // element of the page. `now`: at once, for something the user does.
  let newElements = true;
  let lookedAt = -Infinity;
  let looking = null;
  function observeRoots(now) {
    const wait = now ? 0 : lookedAt + ROOTS_MS - performance.now();
    if (wait > 0) {
      looking ??= setTimeout(() => {
        looking = null;
        scanSoon();
      }, wait);
      return;
    }
    newElements = false;
    lookedAt = performance.now();
    lookForRoots().forEach(observe);
  }

  function scan(now = false) {
    if (now || newElements) {
      observeRoots(now);
    }
    forms = isAllowedPage ? findForms(document) : [];
    const card = findCard();
    const wanted = new Map([...forms.flatMap(markedFields), ...(card ? [[card.number ?? card.cvv, "card"]] : [])]);
    for (const [input, { host, wants }] of marks) {
      if (wanted.get(input) !== wants || !host.isConnected) {
        host.remove();
        marks.delete(input);
      }
    }
    for (const [input, wants] of wanted) {
      if (!marks.has(input)) {
        const host = makeMark(wants);
        marks.set(input, { host, wants });
        layerFor(input).append(host);
      }
    }
    for (const { codes } of forms) {
      if (codes.length > 0) {
        marks.get(codes[0]).after = codes.length > 1 ? codes.at(-1) : null;
      }
    }
    placeAll();
  }

  let scanning = null;
  function scanSoon(changes) {
    // Our own marks and list are changes to the page as well.
    if (changes?.every(({ target, addedNodes, removedNodes }) =>
      isOurs(target) || (addedNodes.length + removedNodes.length > 0 && [...addedNodes, ...removedNodes].every(isOurs)))) {
      return;
    }
    newElements ||= Boolean(changes?.some(({ addedNodes }) => [...addedNodes].some((node) => node instanceof Element)));
    // A hidden tab is looked at when it is shown.
    if (document.hidden) {
      return;
    }
    scanning ??= setTimeout(() => {
      scanning = null;
      scan();
    }, SCAN_MS);
  }

  // --- The list ---

  function closeList(focus) {
    ++opening;
    if (!list) {
      return;
    }
    const { host, input } = list;
    list = null;
    host.remove();
    if (focus) {
      input.focus({ preventScroll: true });
    }
  }

  // The longest password the fields for a new one take, or undefined when they don't say.
  function maxLengthOf({ newPassword, repeated }) {
    const limits = [newPassword, repeated].filter((field) => field?.maxLength >= 0).map(({ maxLength }) => maxLength);
    return limits.length > 0 ? Math.min(...limits) : undefined;
  }

  async function openCards(input) {
    const turn = ++opening;
    if (!isTop) {
      // By the focus the shop's page finds this frame among its others.
      input.focus({ preventScroll: true });
    }
    const reply = await send({ type: "open", wants: "card" });
    if (isTop && turn === opening && reply?.list && input.isConnected) {
      drawList(reply.list, CARD_TITLE, null, input);
    }
  }

  // The frame with the focus. It can take a moment until this page hears of it.
  async function focusedFrame() {
    for (let i = 0; i < 20; ++i) {
      const active = focusedField();
      if (active?.localName === "iframe") {
        return active;
      }
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    // One in a closed shadow root: what holds it.
    const active = focusedField();
    return active === document.body ? null : active;
  }

  // A payment frame has asked for the list. It would be cut off there.
  async function drawForFrame(id) {
    closeList();
    const turn = ++opening;
    const frame = await focusedFrame();
    if (turn === opening && frame) {
      drawList(id, CARD_TITLE, null, frame);
    }
  }

  // This frame can't see whether its list is open in the shop's page.
  async function toggleCards(input) {
    if (!(await send({ type: "closeCards" }))) {
      await openCards(input);
    }
  }

  async function openList(field) {
    closeList();
    if (field && isCardField(field)) {
      await openCards(field);
      return;
    }
    // Any field of a split code stands for the first.
    const input = forms.find(({ codes }) => codes.includes(field))?.codes[0] ?? field;
    const wantsOf = (form) => new Map(markedFields(form)).get(input);
    const form = forms.find(wantsOf);
    if (!form) {
      return;
    }
    const turn = ++opening;
    const wants = wantsOf(form);
    const reply = await send({ type: "open", wants, ...(wants === "password" && { maxLength: maxLengthOf(form) }) });
    if (turn === opening && reply?.list && input.isConnected) {
      drawList(reply.list, "Vaultwerk logins", form, input);
    }
  }

  function drawList(id, title, form, input) {
    const host = makeHost(
      "vaultwerk-list", Math.min(LIST.width, innerWidth - 8), Math.min(LIST.height, innerHeight - 8),
    );
    const root = host.attachShadow({ mode: "closed" });
    const frame = document.createElement("iframe");
    frame.title = title;
    frame.style.cssText = "display: block; width: 100%; height: 100%; border: 0; border-radius: 8px;";
    frame.src = `${chrome.runtime.getURL("list.html")}#${id}`;
    frame.addEventListener("load", () => frame.focus(), { once: true });
    root.append(frame);
    list = { host, id, form, input };
    layerFor(input).append(host);
    setShown(host, true);
    placeAll();
  }

  // The form as it is now: a page that draws itself again has new fields for the same form.
  function currentForm(form) {
    const fields = [form.username, form.password, form.newPassword, form.repeated, ...form.codes].filter(Boolean);
    if (fields.every(isShown)) {
      return form;
    }
    scan(true);
    const same = forms.filter(({ kind }) => kind === form.kind);
    return same.length === 1 ? same[0] : null;
  }

  async function fill(id) {
    if (list?.id !== id || !list.form) {
      return;
    }
    const { form } = list;
    // Whose the new password is going to be, as far as the page says yet.
    const values = await send({ type: "take", list: id, username: form.username?.value.trim() || form.account });
    if (!values || list?.id !== id) {
      return;
    }
    closeList();
    const { username, password, newPassword, code } = values;
    for (const [field, value] of Object.entries({ username, password, newPassword, repeated: newPassword })) {
      await fillNext(form, (now) => now[field], value);
    }
    if (code?.length === form.codes.length) {
      for (const [index, digit] of [...code].entries()) {
        await fillNext(form, ({ codes }) => codes[index], digit);
      }
    } else {
      await fillNext(form, ({ codes }) => codes[0], code);
    }
  }

  async function fillNext(form, fieldOf, value) {
    const now = value && currentForm(form);
    const input = now && fieldOf(now);
    if (input) {
      fillField(input, value);
      // Lets the page draw itself again before the next field.
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  }

  // --- The parts of a card ---

  // The worker asks every document of the tab, and goes by the sender of the answer.
  function tellCards() {
    lookForRoots();
    const parts = cardParts();
    if (parts.length > 0) {
      send({ type: "cardFields", parts });
    }
  }

  async function takeCard() {
    const values = await send({ type: "takeCard" });
    if (values) {
      await fillCard(values);
    }
  }

  // --- What comes in ---

  // Before the page's own listeners, so that a click on the mark neither closes a menu of the page nor is blocked by it.
  function onPointer(event) {
    const mark = [...marks].find(([, { host }]) => host === event.target);
    if (mark) {
      event.stopImmediatePropagation();
      event.preventDefault();
      if (event.type === "click" && event.isTrusted) {
        const [input, { wants }] = mark;
        if (wants === "card" && !isTop) {
          toggleCards(input);
        } else {
          list?.input === input ? closeList(true) : openList(input);
        }
      }
    } else if (event.type === "pointerdown" && event.isTrusted && event.target !== list?.host) {
      closeList();
      if (!isTop && findCardFields()) {
        send({ type: "closeCards" });
      }
    }
  }

  function focusedField() {
    let active = document.activeElement;
    while (active?.shadowRoot?.activeElement) {
      active = active.shadowRoot.activeElement;
    }
    return active;
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id) {
      return false;
    }
    if (message.type === "introduce") {
      // The worker reads the address of the whole page from the sender of this.
      send({ type: "top" });
    } else if (!isCardPage) {
      return false;
    } else if (message.type === "tellCards") {
      tellCards();
    } else if (message.type === "readyCard") {
      // The worker waits until this is done.
      takeCard().finally(() => sendResponse(true));
      return true;
    } else if (message.type === "draw" && isTop) {
      drawForFrame(message.list);
    } else if (message.type === "ready") {
      fill(message.list);
    } else if (message.type === "close" && list?.id === message.list) {
      closeList(true);
    } else if (message.type === "show" && document.hasFocus()) {
      scan(true);
      openList(focusedField());
    }
    return false;
  });

  if (!isCardPage) {
    return;
  }
  for (const type of POINTER_EVENTS) {
    addEventListener(type, onPointer, true);
  }
  function start() {
    const scanIfShown = () => !document.hidden && scan(true);
    observe(document);
    scanIfShown();
    document.addEventListener("visibilitychange", scanIfShown);
    // A custom element can get its shadow root without any change that the observer sees.
    addEventListener("focusin", (event) => {
      newElements ||= event.composedPath().some(({ shadowRoot }) => shadowRoot && !observed.has(shadowRoot));
      scanSoon();
    }, true);
    addEventListener("scroll", placeSoon, { capture: true, passive: true });
    addEventListener("resize", () => {
      placeSoon();
      scanSoon();
    });
    // The next step of a form can slide or fade into view, and is only there at the end of that.
    for (const type of ["transitionend", "animationend"]) {
      addEventListener(type, ({ propertyName }) => (!propertyName || MOVES.has(propertyName)) && scanSoon(), true);
    }
    // Animations and late styles move fields without an event.
    setInterval(() => (marks.size > 0 || list) &&!document.hidden && placeAll(), 500);
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start, { once: true });
  } else {
    start();
  }
})();
