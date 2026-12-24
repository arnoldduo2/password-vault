// SPDX-License-Identifier: GPL-3.0-only

// Finds the fields for a payment card in a page, fills them and reads them. A content script, loaded before forms.js, which leaves these fields out
// of logins. It uses what forms.js declares only once a page is looked at.

// Https all the way up and not sandboxed. Of any origin: many shops show the fields of a payment company in a frame.
const isCardPage =
  self.origin === location.origin &&
  location.protocol === "https:" &&
  [...location.ancestorOrigins].every((origin) => origin.startsWith("https://"));

const { isCardField, findCard, findCardFields, cardParts, fillCard, isFilled, readCard } = (() => {
  const TEXT_TYPES = new Set(["text", "tel", "number", "password", "month", ""]);
  const HINTS = {
    "cc-number": "number",
    "cc-csc": "cvv",
    "cc-name": "cardholder",
    "cc-given-name": "givenName",
    "cc-family-name": "familyName",
    "cc-exp": "expires",
    "cc-exp-month": "month",
    "cc-exp-year": "year",
  };
  // What a site says a field is for, when that is no card. "off" and "new-password" are no such thing: shops use them to
  // keep the browser from filling a security code.
  const OTHER_HINT = /^(tel|postal|address|street|country|email|username|current-password|one-time-code|bday|organization)/;

  // On words in small letters, with a space on both sides.
  const OTHER_CARD = / (gift|loyalty|loyal|member|membership|reward|rewards|voucher|coupon|bonus|club|library|sim|id) ?card|gift|loyalty/;
  const NUMBER = /card ?(number|num|nr|no) |card(number|num)|cc ?(number|num|no) |ccnum/;
  const CODE = /cvv|cvc|cvn| csc |security ?(code|value)|card ?(code|verification)/;
  const EXPIRY = / exp |expir| exp ?(date|mm|month|yy|year)|(card|cc) ?exp|valid (thru|until|till|to) /;
  const HOLDER = /name ?on ?(the ?)?card|card ?holder|card ?owner|holder ?name|(cc|card) ?name /;
  const SAYS_CARD = /\bcard\b/i;

  const hintsOf = (element) =>
    (element.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).filter(Boolean);

  // The name and id as words: "cardNumber", "card_number" and "card-number" all say the same.
  const wordsOf = (element) =>
    ` ${`${element.name} ${element.id}`.replace(/([a-z\d])([A-Z])/g, "$1 $2").toLowerCase().replace(/[^a-z\d]+/g, " ")} `;

  // The part of a card its name says it is for. `maybe`: a security code can also be a code of the site itself.
  function partByName(element) {
    const words = wordsOf(element);
    if (OTHER_CARD.test(words)) {
      return null;
    }
    const isSelect = element.localName === "select";
    if (EXPIRY.test(words)) {
      const hasMonth = /month| mm | mon |expmm/.test(words);
      const hasYear = /year| yyyy | yy |expyy/.test(words);
      return hasMonth === hasYear ? (isSelect ? null : "expires") : hasMonth ? "month" : "year";
    }
    if (isSelect) {
      return null;
    }
    if (CODE.test(words)) {
      return "cvv";
    }
    if (HOLDER.test(words)) {
      return / first | given /.test(words) ? "givenName" : / last | family | surname /.test(words) ? "familyName" : "cardholder";
    }
    return NUMBER.test(words) ? "number" : null;
  }

  // One field for all digits, or for a code of 3 or 4: a code that came by message has more.
  function fits(element, part) {
    const { maxLength } = element;
    const isLimited = maxLength >= 0;
    return part === "number" ? !isLimited || maxLength >= 12 : part !== "cvv" || !isLimited || (maxLength >= 3 && maxLength <= 5);
  }

  // { part, sure }, or null.
  function look(element) {
    if (element.localName !== "select" && !(element.localName === "input" && TEXT_TYPES.has(element.type))) {
      return null;
    }
    const hints = hintsOf(element);
    const said = hints.find((hint) => Object.hasOwn(HINTS, hint));
    if (said) {
      return { part: HINTS[said], sure: true };
    }
    if (hints.some((hint) => OTHER_HINT.test(hint))) {
      return null;
    }
    const part = partByName(element);
    return part && fits(element, part) ? { part, sure: part !== "cvv" } : null;
  }

  // Whether a field that only by its name is one for a code belongs to a card.
  const isAboutCard = () =>
    elementsIn("input").some((input) => look(input)?.part === "number") || SAYS_CARD.test(document.body?.innerText ?? "");

  // Banks let their customers sign in with the number of a card. Whether that is what a field is for that only by its name
  // is one for a number: with a password beside it, and nothing else of a card.
  function isForLogin(element) {
    if (element.localName !== "input" || hintsOf(element).some((hint) => Object.hasOwn(HINTS, hint))) {
      return false;
    }
    const beside = elementsIn("input, select").filter((one) => one !== element && one.form === element.form);
    return (
      beside.some((one) => one.type === "password" && !look(one) && isThere(one)) &&
      beside.every((one) => [undefined, "number"].includes(look(one)?.part))
    );
  }

  function partOf(element) {
    const found = look(element);
    if (!found || (found.part === "number" && isForLogin(element))) {
      return null;
    }
    return found.sure || isAboutCard() ? found.part : null;
  }

  const isCardField = (element) => partOf(element) !== null;

  // The fields the user can use, the first for each part: { number, cvv, cardholder, givenName, familyName, expires,
  // month, year }, null for each that is not there. Null when there is none at all. `counts`: with isThere also those a
  // site has locked while it works.
  function findCardFields(counts = isShown) {
    const card = {
      number: null, cvv: null, cardholder: null, givenName: null, familyName: null, expires: null, month: null, year: null,
    };
    for (const element of elementsIn("input, select")) {
      const part = look(element) && counts(element) ? partOf(element) : null;
      if (part) {
        card[part] ??= element;
      }
    }
    return Object.values(card).some(Boolean) ? card : null;
  }

  // The same, for a page that asks for a card: one with a number or a security code.
  function findCard() {
    const card = findCardFields();
    return card?.number || card?.cvv ? card : null;
  }

  // --- Filling them ---

  const FIELDS = {
    number: ["number"],
    cvv: ["cvv"],
    cardholder: ["cardholder", "givenName", "familyName"],
    expires: ["expires", "month", "year"],
  };

  // The parts of a card this page has fields for.
  function cardParts() {
    const card = findCardFields();
    return card ? Object.keys(FIELDS).filter((part) => FIELDS[part].some((name) => card[name])) : [];
  }

  // What a field says about the way it wants its value.
  const advice = (input) => `${input.placeholder} ${input.getAttribute("aria-label") ?? ""} ${input.title}`;
  // "YYYY", also in German, Dutch, French, Spanish, Italian and Portuguese.
  const saysLongYear = (input) => /[yja]{4}/i.test(advice(input));
  const saysShortYear = (input) => !saysLongYear(input) && /(^|[^a-z]|mm)[yja]{2}([^a-z]|$)/i.test(advice(input));

  function expiryFor(input, year, month) {
    if (input.type === "month") {
      return `${year}-${month}`;
    }
    const { maxLength } = input;
    const isLong = saysLongYear(input) || (!saysShortYear(input) && maxLength >= 6 && maxLength <= 9);
    const shownYear = isLong ? year : year.slice(2);
    // Too short for a sign between them.
    const isTight = maxLength > 0 && maxLength < shownYear.length + 3;
    return `${month}${isTight ? "" : "/"}${shownYear}`;
  }

  const yearFor = (input, year) => (input.maxLength === 2 || saysShortYear(input) ? year.slice(2) : year);

  // Lists of the names of the months, in English and in the language of the page.
  const monthNames = () => ["en", document.documentElement.lang || navigator.language].flatMap((language) => {
    try {
      const names = ["long", "short"].map((month) => new Intl.DateTimeFormat(language, { month, timeZone: "UTC" }));
      return names.map((format) =>
        [...Array(12).keys()].map((index) => format.format(Date.UTC(2000, index, 1)).toLowerCase().replace(".", "")));
    } catch {
      // Not the name of a language.
      return [];
    }
  });

  // 1 to 12, or 0 when the text names no month.
  function monthIn(text) {
    const said = text.trim().toLowerCase();
    const number = Number(/^\d{1,2}(?!\d)/.exec(said)?.[0] ?? 0);
    if (number >= 1 && number <= 12) {
      return number;
    }
    for (const names of monthNames()) {
      const index = names.findIndex((name) => said.replace(".", "") === name || said.startsWith(`${name} `));
      if (index >= 0) {
        return index + 1;
      }
    }
    return 0;
  }

  function yearIn(text) {
    const [digits = ""] = /\d{4}|\d{2}/.exec(text) ?? [];
    return digits.length === 2 ? `20${digits}` : digits;
  }

  // For a list with month and year in one, such as "08/2029" or "2029-08".
  function expiryIn(text) {
    const [, first, second] = /(\d{4}|\d{1,2})\D+(\d{4}|\d{1,2})/.exec(text) ?? [];
    if (!first) {
      return "";
    }
    const [year, month] = first.length === 4 ? [first, second] : [second, first];
    return `${yearIn(year)}-${month.padStart(2, "0")}`;
  }

  // Picks the first entry for which `read` finds `wanted` in what the user sees, or else in its value: the value can
  // count from 0. Leaves the list alone when there is none.
  function pick(select, wanted, read) {
    const options = [...select.options];
    const index = options.findIndex((option) => !option.disabled && (read(option.text) || read(option.value)) === wanted);
    if (index < 0) {
      return;
    }
    select.focus({ preventScroll: true });
    Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "selectedIndex").set.call(select, index);
    select.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    select.dispatchEvent(new Event("change", { bubbles: true }));
  }

  // What each field gets: a text, or for a list a function that picks an entry.
  function valuesFor({ number, cvv, cardholder = "", expires = "" }) {
    const [year, month] = expires.split("-");
    const names = cardholder.trim().split(/\s+/);
    const inList = (wanted, read, textFor) => (field) =>
      field.localName === "select" ? pick(field, wanted, read) : fillField(field, textFor(field));
    const text = (value) => (value ? (field) => field.localName === "input" && fillField(field, value) : null);
    return {
      number: text(number),
      expires: month ? inList(expires, expiryIn, (field) => expiryFor(field, year, month)) : null,
      month: month ? inList(Number(month), monthIn, () => month) : null,
      year: month ? inList(year, yearIn, (field) => yearFor(field, year)) : null,
      cvv: text(cvv),
      cardholder: text(cardholder),
      givenName: text(names.slice(0, -1).join(" ")),
      familyName: text(names.at(-1)),
    };
  }

  // The numbers this page got from Vaultwerk.
  const filled = new Set();
  const isFilled = (number) => filled.has(number);

  // { number, cvv, cardholder, expires }, each optional; `expires` as "2029-08". Submits nothing.
  async function fillCard(values) {
    if (values.number) {
      filled.add(values.number);
    }
    for (const [name, fill] of Object.entries(valuesFor(values))) {
      // Looked up each time: a page that draws itself again has new fields.
      const field = fill && findCardFields()?.[name];
      if (field) {
        fill(field);
        // Lets the page draw itself again before the next field.
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
    }
  }

  // --- Reading them ---

  // 12 to 19 digits, of which the last fits the others.
  function isCardNumber(digits) {
    const sum = [...digits].reverse().reduce((all, digit, index) => {
      const value = Number(digit) * (index % 2 ? 2 : 1);
      return all + (value > 9 ? value - 9 : value);
    }, 0);
    return /^\d{12,19}$/.test(digits) && sum % 10 === 0;
  }

  // What the user sees in a field, and what it stands for.
  const textsOf = (field) =>
    field?.localName === "select" ? [field.selectedOptions[0]?.text ?? "", field.value] : [field?.value.trim() ?? ""];

  function readExpiry({ expires, month, year }) {
    const [text, value = ""] = textsOf(expires);
    // "0829" and "082029".
    const [, first, second] = /^(\d\d)(\d\d|\d{4})$/.exec(text) ?? [];
    const whole = first ? `${yearIn(second)}-${first}` : expiryIn(text) || expiryIn(value);
    const [monthText, monthValue = ""] = textsOf(month);
    const [yearText, yearValue = ""] = textsOf(year);
    const split = `${yearIn(yearText) || yearIn(yearValue)}-${String(monthIn(monthText) || monthIn(monthValue)).padStart(2, "0")}`;
    return [whole, split].find((found) => /^20\d\d-(0[1-9]|1[0-2])$/.test(found)) ?? "";
  }

  // What is in the fields now: { number, expires, cardholder, cvv }, each empty when it is missing or can't be right.
  function readCard() {
    const card = findCardFields(isThere) ?? {};
    const [number] = textsOf(card.number);
    const digits = number.replace(/[\s-]/g, "");
    const [code] = textsOf(card.cvv);
    const [holder] = textsOf(card.cardholder);
    const names = [card.givenName, card.familyName].flatMap(textsOf).filter(Boolean);
    return {
      number: isCardNumber(digits) ? digits : "",
      expires: readExpiry(card),
      cardholder: holder || names.join(" "),
      cvv: /^\d{3,4}$/.test(code) ? code : "",
    };
  }

  return { isCardField, findCard, findCardFields, cardParts, fillCard, isFilled, readCard };
})();
