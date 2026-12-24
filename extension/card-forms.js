// SPDX-License-Identifier: GPL-3.0-only

// Finds the fields for a payment card in a page. A content script, loaded before forms.js, which leaves these fields out
// of logins. It uses what forms.js declares only once a page is looked at.

// Https all the way up and not sandboxed. Of any origin: many shops show the fields of a payment company in a frame.
const isCardPage =
  self.origin === location.origin &&
  location.protocol === "https:" &&
  [...location.ancestorOrigins].every((origin) => origin.startsWith("https://"));

const { isCardField, findCard, findCardFields } = (() => {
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

  function partOf(element) {
    const found = look(element);
    return found && (found.sure || isAboutCard()) ? found.part : null;
  }

  const isCardField = (element) => partOf(element) !== null;

  // The fields the user can use, the first for each part: { number, cvv, cardholder, givenName, familyName, expires,
  // month, year }, null for each that is not there. Null when there is none at all.
  function findCardFields() {
    const card = {
      number: null, cvv: null, cardholder: null, givenName: null, familyName: null, expires: null, month: null, year: null,
    };
    for (const element of elementsIn("input, select")) {
      const part = look(element) && isShown(element) ? partOf(element) : null;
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

  return { isCardField, findCard, findCardFields };
})();
