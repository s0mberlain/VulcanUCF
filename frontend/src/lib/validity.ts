import { t } from "../i18n";
import { fmtDate } from "./format";

type Field = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;
const FLAG = "appValidity";

/** The app's own text for a field the browser found invalid, in the app's language. */
function message(el: Field): string {
  const v = el.validity;
  const type = el instanceof HTMLInputElement ? el.type : "";
  if (v.valueMissing) {
    if (type === "checkbox") return t("Tick this box to continue.");
    if (type === "radio" || el instanceof HTMLSelectElement) return t("Choose one of the options.");
    if (type === "file") return t("Choose a file.");
    return t("Fill in this field.");
  }
  if (v.typeMismatch) {
    if (type === "email") return t("Enter an e-mail address, for example name@example.com.");
    if (type === "url") return t("Enter a full web address, for example https://example.com.");
  }
  if (v.tooShort && "minLength" in el) return t("Use at least {n} characters.", { n: el.minLength });
  if (v.tooLong && "maxLength" in el) return t("Use at most {n} characters.", { n: el.maxLength });
  if (v.rangeUnderflow && el instanceof HTMLInputElement)
    return type === "date" ? t("Choose {date} or later.", { date: fmtDate(el.min) }) : t("Enter {n} or more.", { n: el.min });
  if (v.rangeOverflow && el instanceof HTMLInputElement)
    return type === "date" ? t("Choose {date} or earlier.", { date: fmtDate(el.max) }) : t("Enter {n} or less.", { n: el.max });
  if (v.patternMismatch) return el.title || t("Use the format shown.");
  return t("Enter a valid value.");
}

const isField = (x: EventTarget | null): x is Field =>
  x instanceof HTMLInputElement || x instanceof HTMLSelectElement || x instanceof HTMLTextAreaElement;

/** Drop the texts this module set, so the browser checks the field afresh. */
function clear(el: Field) {
  if (el.dataset[FLAG]) {
    el.setCustomValidity("");
    delete el.dataset[FLAG];
  }
}

/**
 * Validation messages in the app's language. The browser's own bubbles ("Please fill out this
 * field.") follow the operating system's language, not the app's. A text a page set itself with
 * setCustomValidity is kept.
 */
export function installValidityMessages() {
  document.addEventListener(
    "invalid",
    (e) => {
      const el = e.target;
      if (!isField(el)) return;
      if (el.validity.customError && !el.dataset[FLAG]) return; // the page's own message
      el.setCustomValidity(message(el));
      el.dataset[FLAG] = "1";
    },
    true,
  );
  // typing or choosing clears it; so does trying again, since React may have set the value itself
  const onEdit = (e: Event) => isField(e.target) && clear(e.target);
  document.addEventListener("input", onEdit, true);
  document.addEventListener("change", onEdit, true);
  const beforeSubmit = (form: HTMLFormElement | null) => {
    if (form) for (const el of Array.from(form.elements)) if (isField(el)) clear(el);
  };
  document.addEventListener(
    "click",
    (e) => {
      const b = (e.target as Element | null)?.closest?.("button, input[type=submit]");
      if (b && (b as HTMLButtonElement).type === "submit") beforeSubmit((b as HTMLButtonElement).form);
    },
    true,
  );
  document.addEventListener(
    "keydown",
    (e) => {
      if (e.key === "Enter" && e.target instanceof HTMLInputElement) beforeSubmit(e.target.form);
    },
    true,
  );
}
