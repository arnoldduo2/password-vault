// SPDX-License-Identifier: GPL-3.0-only

// Stands in for the helper and Vaultwerk behind chrome.runtime.connectNative, in the worker of a copy of the extension.
// It answers as src/projectvault/BrowserBroker.cpp and bridge/main.cpp do. Tests reach it as `fake` in the worker.

const VERSION = 1;
const MAX_WRONG_GUESSES = 5;
const TOKEN = "dGVzdC10b2tlbi1ub3QtYS1zZWNyZXQ=";
const WITH_ORIGIN = ["find", "code", "check", "save", "never", "findCards", "checkCard", "saveCard"];
const CARD_PARTS = ["number", "cvv", "cardholder", "expires"];

const fake = {
  // What helpers.js passes in: running, state, paired, records, never, clock, hostMissing.
  running: true,
  state: "unlocked",
  // The four hours are over while the window is still open: locked, but the catalog can be asked.
  windowOpen: false,
  // The open vault has a Vaultwerk PIN. Without one, as after a restore, nobody is connected.
  hasPin: true,
  paired: true,
  records: [],
  // { name, bank, number, expires, cardholder, cvv, own }
  cards: [],
  // False for one before 1.4.
  knowsCards: true,
  never: [],
  hostMissing: false,
  startsOnLaunch: true,
  windowBusy: false,
  failWrites: false,
  // "ok", "cancelled", "failed", or "wait" for a prompt that stays open until settle() is called.
  approval: "ok",
  // Types that never get an answer.
  silent: [],
  impostors: [],
  taken: [],
  handleMs: 2 * 60 * 1000,
  codeMs: 60 * 1000,
  // How long a `check` takes. Anything else that needs the vault is `busy` meanwhile.
  checkMs: 0,
  ...globalThis.fakeSetup,

  requests: [],
  // How often the user was asked, and what `generate` has made.
  approvals: 0,
  generated: [],
  connections: 0,
  ports: new Set(),
  handles: new Map(),
  guesses: new Map(),
  // What was last filled for a login with its own password (`own` in a record).
  filled: new Map(),
  active: null,

  // --- What a test does ---
  emit(state) {
    this.state = state;
    if (state === "locked") {
      this.handles.clear();
      this.filled.clear();
      this.active?.settle("locked");
    } else {
      this.guesses.clear();
    }
    for (const port of this.ports) {
      port.send({ v: VERSION, event: "state", state });
    }
  },
  settle(outcome) {
    this.active?.settle(outcome);
  },
  // The helper ends, as it does when Vaultwerk closes.
  leave() {
    for (const port of [...this.ports]) {
      port.end();
    }
  },
  sent(type) {
    return this.requests.filter((request) => request.type === type);
  },
};
globalThis.fake = fake;

class Listeners {
  list = [];
  addListener(callback) {
    this.list.push(callback);
  }
  call(value) {
    for (const callback of this.list) {
      callback(value);
    }
  }
}

class Port {
  onMessage = new Listeners();
  onDisconnect = new Listeners();
  open = true;

  postMessage(message) {
    if (!this.open) {
      throw new Error("Attempting to use a disconnected port object");
    }
    const request = JSON.parse(JSON.stringify(message));
    fake.requests.push(request);
    queueMicrotask(() => answer(this, request));
  }
  send(message) {
    if (this.open) {
      const copy = JSON.parse(JSON.stringify(message));
      queueMicrotask(() => this.open && this.onMessage.call(copy));
    }
  }
  // Closed by the extension: it is not told, as with a real port.
  disconnect() {
    this.close();
  }
  end() {
    if (this.close()) {
      this.onDisconnect.call(this);
    }
  }
  close() {
    const wasOpen = this.open;
    this.open = false;
    fake.ports.delete(this);
    for (const [id, handle] of fake.handles) {
      if (handle.client === this) {
        fake.handles.delete(id);
      }
    }
    if (fake.active?.client === this) {
      fake.active.settle("cancelled");
    }
    return wasOpen;
  }
}

let lastError;
Object.defineProperty(chrome.runtime, "lastError", { configurable: true, get: () => lastError });
chrome.runtime.connectNative = () => {
  const port = new Port();
  fake.connections += 1;
  fake.ports.add(port);
  if (fake.hostMissing) {
    queueMicrotask(() => {
      lastError = { message: "Specified native messaging host not found." };
      port.end();
      lastError = undefined;
    });
  }
  return port;
};

// The browser itself handles the shortcut's keys, so a test calls what they would call.
chrome.commands.onCommand.addListener = (callback) => {
  fake.showList = (tab) => callback("show-logins", tab);
};

// Before a page takes its part of a card, the same request comes from each of `fake.impostors`, which say what is
// different about their sender. The browser itself never mixes senders up like that. `fake.taken` has the answers.
const addMessageListener = chrome.runtime.onMessage.addListener.bind(chrome.runtime.onMessage);
chrome.runtime.onMessage.addListener = (callback) => {
  addMessageListener((message, sender, sendResponse) => {
    if (message?.type !== "takeCard" || fake.impostors.length === 0) {
      return callback(message, sender, sendResponse);
    }
    (async () => {
      for (const more of fake.impostors) {
        fake.taken.push(await new Promise((resolve) => callback(message, { ...sender, ...more }, resolve)));
      }
      callback(message, sender, sendResponse);
    })();
    return true;
  });
};

const isWhole = (value) => Number.isInteger(value) && value >= 0;
const isText = (value) => typeof value === "string";

function parseSite(address) {
  try {
    const url = new URL(address);
    if (url.protocol !== "https:" || url.username) {
      return null;
    }
    const host = url.hostname.replace(/\.$/, "");
    // Good enough for the test hosts; the real one uses the public suffix list.
    return { host, port: url.port || "443", domain: host.split(".").slice(-2).join(".") };
  } catch {
    return null;
  }
}

function siteName(address) {
  const site = parseSite(address);
  return !site ? "" : site.port === "443" ? site.host : `${site.host}:${site.port}`;
}

function match(stored, current) {
  const one = parseSite(stored);
  const other = parseSite(current);
  if (!one || !other || one.port !== other.port) {
    return "none";
  }
  return one.host === other.host ? "host" : one.domain === other.domain ? "domain" : "none";
}

const isSameParty = (one, other) => match(one, other) !== "none";

function isCardNumber(value) {
  const digits = isText(value) && /^\d{12,19}$/.test(value) ? [...value].reverse().map(Number) : [];
  const sum = digits.reduce((all, digit, index) => all + (index % 2 ? (digit * 2 > 9 ? digit * 2 - 9 : digit * 2) : digit), 0);
  return digits.length > 0 && sum % 10 === 0;
}

function isValid(request) {
  const { type } = request;
  if (request.v !== VERSION || !isWhole(request.id) || (!fake.knowsCards && /card/i.test(type))) {
    return false;
  }
  if (WITH_ORIGIN.includes(type) && !parseSite(request.origin)) {
    return false;
  }
  switch (type) {
    case "status":
    case "launch":
    case "unlock":
    case "never":
      return true;
    case "generate":
      return request.maxLength === undefined || isWhole(request.maxLength);
    case "pair":
      return isText(request.browser) && request.browser.trim() !== "" && request.browser.length <= 100;
    case "find":
      return isWhole(request.tab);
    case "check":
    case "save": {
      const asNew = request.asNew;
      return (
        isText(request.username) &&
        request.username.length <= 1024 &&
        isText(request.password) &&
        request.password.length > 0 &&
        request.password.length <= 4096 &&
        (type === "check" ||
          ((request.handle === undefined || (isText(request.handle) && request.handle !== "")) &&
            (asNew === undefined || typeof asNew === "boolean") &&
            !(request.handle !== undefined && asNew)))
      );
    }
    case "code":
      return isText(request.handle) && request.handle !== "" && isWhole(request.tab);
    case "fill":
      return isText(request.handle) && request.handle !== "";
    case "findCards":
      return isWhole(request.tab) && parseSite(request.payee) !== null;
    case "fillCard":
      return (
        isText(request.handle) &&
        request.handle !== "" &&
        Array.isArray(request.parts) &&
        request.parts.length > 0 &&
        request.parts.length <= CARD_PARTS.length &&
        request.parts.every((part) => CARD_PARTS.includes(part)) &&
        Array.isArray(request.frames) &&
        request.frames.length <= 50 &&
        request.frames.every((origin) => parseSite(origin) !== null)
      );
    case "checkCard":
    case "saveCard":
      return (
        isCardNumber(request.number) &&
        isText(request.expires) &&
        /^(20\d\d-(0[1-9]|1[0-2]))?$/.test(request.expires) &&
        (type === "checkCard"
          ? request.cvv === undefined
          : isText(request.name) &&
            request.name.trim() !== "" &&
            request.name.trim().length <= 100 &&
            isText(request.cardholder) &&
            request.cardholder.length <= 255 &&
            (request.cvv === undefined || /^\d{3,4}$/.test(request.cvv)))
      );
    default:
      return false;
  }
}

async function answer(port, request) {
  if (fake.silent.includes(request.type)) {
    return;
  }
  const reply = (outcome) =>
    port.send({ v: VERSION, id: request.id, ok: !outcome.error, ...outcome });
  // The helper's part.
  if (request.type === "launch") {
    fake.running = fake.running || fake.startsOnLaunch;
    reply(fake.running ? {} : { error: "failed" });
    return;
  }
  if (!fake.running) {
    reply({ error: "notRunning" });
    return;
  }
  reply(isValid(request) ? await outcomeOf(port, request) : { error: "badRequest" });
}

async function outcomeOf(port, request) {
  const { type } = request;
  const unlocked = fake.state === "unlocked" && fake.hasPin;
  const catalog = unlocked || fake.windowOpen || !fake.hasPin;
  const paired = fake.paired && fake.hasPin && request.token === TOKEN;
  if (type === "status") {
    return { state: unlocked ? "unlocked" : "locked", ...(catalog && { paired }) };
  }
  if (!fake.hasPin) {
    return { error: "notPaired" };
  }
  if (type !== "pair" && (!request.token || (catalog && !paired))) {
    return { error: "notPaired" };
  }
  if (type !== "unlock" && !unlocked) {
    return { error: "locked" };
  }
  if (type === "find") {
    return find(port, request);
  }
  if (type === "findCards") {
    return findCards(port, request);
  }
  if (type === "generate") {
    const length = Math.min(20, request.maxLength ?? 20);
    if (length < 12) {
      return { error: "tooShort" };
    }
    fake.generated.push(`made-up-${crypto.randomUUID()}`.slice(0, length));
    return { password: fake.generated.at(-1) };
  }
  if (fake.active) {
    return { error: "busy" };
  }
  if (type === "unlock") {
    if (unlocked || !fake.windowOpen) {
      return {};
    }
    const error = await approve(port);
    if (!error) {
      fake.emit("unlocked");
    }
    return error ? { error } : {};
  }
  if (type === "fill") {
    return fill(port, request);
  }
  if (type === "code") {
    return code(port, request);
  }
  if (type === "fillCard") {
    return fillCard(port, request);
  }
  if (type === "checkCard") {
    return matchCard(request);
  }
  if (type === "check") {
    if (fake.checkMs > 0) {
      fake.active = { client: port, settle() {} };
      await new Promise((resolve) => setTimeout(resolve, fake.checkMs));
      fake.active = null;
    }
    return check(port, request);
  }
  if (fake.windowBusy) {
    return { error: "busy" };
  }
  if (type === "pair") {
    const error = await approve(port);
    fake.paired = fake.paired || !error;
    return error ? { error } : { token: TOKEN };
  }
  if (type === "never") {
    fake.never.push(parseSite(request.origin).host);
    return {};
  }
  return type === "saveCard" ? saveCard(port, request) : save(port, request);
}

// The error to reply with, or "" when approved.
function approve(client) {
  fake.approvals += 1;
  if (fake.approval !== "wait") {
    return Promise.resolve(fake.approval === "ok" ? "" : fake.approval);
  }
  return new Promise((resolve) => {
    fake.active = {
      client,
      settle(outcome) {
        fake.active = null;
        resolve(outcome === "ok" ? "" : outcome);
      },
    };
  });
}

function newHandle(handle) {
  const id = `handle-${crypto.randomUUID()}`;
  fake.handles.set(id, { ...handle, until: Date.now() + fake.handleMs });
  return id;
}

const accountOf = (record, handle, sameHost) => ({
  handle,
  name: record.name,
  username: record.username,
  host: siteName(record.address),
  sameHost,
});

function find(client, { origin, tab }) {
  forgetOffers(client, tab);
  const accounts = fake.records
    .filter((record) => record.password)
    .map((record) => ({ record, how: match(record.address, origin) }))
    .filter(({ how }) => how !== "none")
    .sort((a, b) => (a.how === b.how ? a.record.name.localeCompare(b.record.name) : a.how === "host" ? -1 : 1))
    .slice(0, 50)
    .map(({ record, how }) => ({
      ...accountOf(record, newHandle({ client, tab, origin, record }), how === "host"),
      hasCode: Boolean(record.code),
    }));
  return { accounts };
}

function forgetOffers(client, tab) {
  for (const [id, handle] of fake.handles) {
    if (handle.client === client && handle.tab === tab) {
      fake.handles.delete(id);
    }
  }
}

function findCards(client, { origin, payee, tab }) {
  forgetOffers(client, tab);
  const month = new Date().toISOString().slice(0, 7);
  return {
    cards: [...fake.cards]
      .sort((a, b) => a.name.localeCompare(b.name))
      .map((card) => ({
        handle: newHandle({ client, tab, origin, payee, card }),
        name: card.name,
        bank: card.bank ?? "",
        lastFour: card.number.slice(-4),
        expired: Boolean(card.expires) && card.expires < month,
      })),
  };
}

async function fillCard(client, request) {
  const handle = fake.handles.get(request.handle);
  if (!handle || handle.client !== client || !handle.card) {
    return { error: "expired" };
  }
  fake.handles.delete(request.handle);
  if (handle.until <= Date.now()) {
    return { error: "expired" };
  }
  const error = await approve(client);
  if (error) {
    return { error };
  }
  const secretFrames = request.frames.filter((origin) => isSameParty(handle.payee, origin));
  const shopAsks = request.frames.includes(handle.origin);
  const isAllowed = (part) => secretFrames.length > 0 || (shopAsks && !["number", "cvv"].includes(part));
  const parts = request.parts.filter((part) => handle.card[part] && isAllowed(part));
  return { secretFrames, ...Object.fromEntries(parts.map((part) => [part, handle.card[part]])) };
}

const sameNumber = (request) => fake.cards.filter((card) => !card.own && card.number === request.number);
const hasMonth = (card, { expires }) => expires === "" || card.expires === expires;

function matchCard(request) {
  const tail = fake.cards.filter(({ number }) => number.slice(-4) === request.number.slice(-4));
  if (tail.some((card) => (fake.guesses.get(card) ?? 0) >= MAX_WRONG_GUESSES)) {
    return { error: "limit" };
  }
  const known = sameNumber(request);
  const isStored = (card) => hasMonth(card, request) && (request.cvv === undefined || card.cvv === request.cvv);
  if (known.some(isStored) || tail.some((card) => card.own && hasMonth(card, request))) {
    return { result: "same" };
  }
  if (known.length === 0 || known.some(({ cvv }) => cvv && request.cvv && cvv !== request.cvv)) {
    for (const card of tail) {
      fake.guesses.set(card, (fake.guesses.get(card) ?? 0) + 1);
    }
  }
  return { result: known.length > 0 ? "changed" : "new" };
}

async function saveCard(client, request) {
  const found = matchCard(request);
  if (found.error || found.result === "same") {
    return found;
  }
  const { number, expires, cardholder, name, cvv } = request;
  const error = (found.result === "changed" && (await approve(client))) || (fake.failWrites ? "failed" : "");
  if (error) {
    return { error };
  }
  if (found.result === "new") {
    fake.cards.push({ name: name.trim(), bank: "", number, expires, cardholder, cvv });
    return { result: "saved" };
  }
  const [card] = sameNumber(request);
  card.expires = expires || card.expires;
  card.cvv = cvv;
  return { result: "updated" };
}

async function fill(client, request) {
  const handle = fake.handles.get(request.handle);
  if (!handle || handle.client !== client || handle.tab === undefined || handle.codeOnly || handle.card) {
    return { error: "expired" };
  }
  fake.handles.delete(request.handle);
  if (handle.until <= Date.now()) {
    return { error: "expired" };
  }
  const error = await approve(client);
  if (error) {
    return { error };
  }
  const { tab, origin, record } = handle;
  if (record.own) {
    fake.filled.set(record, record.password);
  }
  const approved = Date.now() + fake.codeMs;
  return {
    username: record.username,
    password: record.password,
    ...(record.code && { codeHandle: newHandle({ client, tab, origin, record, codeOnly: true, approved }) }),
  };
}

async function code(client, request) {
  const handle = fake.handles.get(request.handle);
  if (!handle || handle.client !== client || handle.tab === undefined || handle.card) {
    return { error: "expired" };
  }
  fake.handles.delete(request.handle);
  if (
    handle.until <= Date.now() ||
    !handle.record.code ||
    handle.tab !== request.tab ||
    siteName(handle.origin) !== siteName(request.origin)
  ) {
    return { error: "expired" };
  }
  const error = (handle.approved ?? 0) > Date.now() ? "" : await approve(client);
  return error ? { error } : { code: handle.record.code, validUntil: Math.ceil(Date.now() / 30_000) * 30 };
}

function knownLogins({ origin, username }) {
  // A page without a user name: any login of exactly this host can be meant.
  const unnamed = username.trim() === "";
  const same = fake.records.filter(
    (record) => unnamed || record.username.trim().toLowerCase() === username.trim().toLowerCase(),
  );
  const sameHost = same.filter((record) => match(record.address, origin) === "host");
  if (unnamed || sameHost.length) {
    return { records: sameHost, sameHost: sameHost.length > 0, unnamed };
  }
  return { records: same.filter((record) => match(record.address, origin) === "domain"), sameHost: false, unnamed };
}

const isOne = (known) => known.sameHost && !known.unnamed && known.records.length === 1;
const canAdd = (known) => !known.sameHost || known.unnamed;

function choose(client, { origin }, known) {
  return {
    result: "choose",
    accounts: known.records.map((record) =>
      accountOf(record, newHandle({ client, origin, record }), known.sameHost),
    ),
    canAdd: canAdd(known),
  };
}

function check(client, request) {
  if (fake.never.includes(parseSite(request.origin).host)) {
    return { result: "never" };
  }
  const known = knownLogins(request);
  if (!known.records.length) {
    return { result: "new" };
  }
  const readable = known.records.filter(
    (record) => record.password && (!record.own || fake.filled.get(record) === record.password),
  );
  if (readable.some((record) => (fake.guesses.get(record) ?? 0) >= MAX_WRONG_GUESSES)) {
    return { error: "limit" };
  }
  if (readable.some((record) => record.password === request.password)) {
    return { result: "same" };
  }
  for (const record of readable) {
    fake.guesses.set(record, (fake.guesses.get(record) ?? 0) + 1);
  }
  return isOne(known) ? { result: "changed" } : choose(client, request, known);
}

async function save(client, request) {
  const known = knownLogins(request);
  if (request.handle !== undefined) {
    const handle = fake.handles.get(request.handle);
    if (!handle || handle.client !== client || handle.tab !== undefined) {
      return { error: "expired" };
    }
    fake.handles.delete(request.handle);
    if (
      handle.until <= Date.now() ||
      !known.records.includes(handle.record) ||
      siteName(handle.origin) !== siteName(request.origin)
    ) {
      return { error: "expired" };
    }
    return update(client, handle.record, request);
  }
  if (!known.records.length || (request.asNew && canAdd(known))) {
    if (fake.failWrites) {
      return { error: "failed" };
    }
    const { host } = parseSite(request.origin);
    fake.records.push({ name: host, username: request.username.trim(), address: request.origin, password: request.password });
    return { result: "saved" };
  }
  return isOne(known) && !request.asNew
    ? update(client, known.records[0], request)
    : choose(client, request, known);
}

async function update(client, record, request) {
  if (record.lacksOwn) {
    return { error: "ownVault" };
  }
  const error = (await approve(client)) || (fake.failWrites ? "failed" : "");
  if (error) {
    return { error };
  }
  record.password = request.password;
  return { result: "updated" };
}

// A clock that stands still until advance(), for tests about minutes.
if (fake.clock) {
  let now = Date.now();
  let lastTimer = 0;
  const timers = new Map();
  // Lets everything run that does not wait for a timer, messages between the parts of the extension included.
  const realTimeout = globalThis.setTimeout.bind(globalThis);
  const settle = () => new Promise((resolve) => realTimeout(resolve, 20));
  Date.now = () => now;
  const add = (callback, ms = 0, every) => {
    timers.set(++lastTimer, { callback, at: now + ms, every });
    return lastTimer;
  };
  globalThis.setTimeout = (callback, ms) => add(callback, ms);
  globalThis.setInterval = (callback, ms) => add(callback, ms, ms);
  globalThis.clearTimeout = globalThis.clearInterval = (id) => timers.delete(id);
  fake.advance = async (ms) => {
    const end = now + ms;
    await settle();
    for (;;) {
      const due = [...timers].filter(([, timer]) => timer.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) {
        break;
      }
      const [id, timer] = due;
      now = Math.max(now, timer.at);
      if (timer.every) {
        timer.at += timer.every;
      } else {
        timers.delete(id);
      }
      timer.callback();
      await settle();
    }
    now = end;
  };
}
