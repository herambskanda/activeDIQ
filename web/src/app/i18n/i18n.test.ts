import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  defineCatalogue,
  registerLocale,
  resetCatalogues,
  setMissingKeyReporter,
  translator,
} from "./catalogue";
import { formatMessage, parseMessage } from "./icu";
import { currentLocale, initLocale, resetLocale, resolveLocale, setLocale } from "./locale";
import { formatDateTime, formatNumber } from "./format";
import { pseudoMessage, registerPseudoLocale } from "./pseudo";

let reports: string[];
beforeEach(() => {
  reports = [];
  setMissingKeyReporter((m) => reports.push(m));
});
afterEach(() => {
  resetCatalogues();
  resetLocale();
});

describe("catalogue fallback (ADM-007 AC1)", () => {
  const cat = defineCatalogue("demo", { hello: "Hello", bye: "Goodbye" });
  const t = translator(cat);

  it("falls back to en for a key a non-source locale lacks, and reports it once", () => {
    registerLocale(cat, "de", { hello: "Hallo" });
    setLocale("de");
    expect(t("hello")).toBe("Hallo");
    expect(t("bye")).toBe("Goodbye");
    expect(t("bye")).toBe("Goodbye");
    expect(reports).toEqual(['i18n: "bye" is missing in de for module demo; using en']);
  });

  it("does not report in the source locale", () => {
    expect(t("bye")).toBe("Goodbye");
    expect(reports).toEqual([]);
  });

  it("uses the English source when a translation is malformed", () => {
    registerLocale(cat, "de", { hello: "Hallo {" });
    setLocale("de");
    expect(t("hello")).toBe("Hello");
  });
});

describe("ICU subset", () => {
  it("interpolates, pluralises and selects through Intl", () => {
    const m = "{n, plural, =0 {No users} one {# user} other {# users}} found";
    expect(formatMessage(m, "en", { n: 0 })).toBe("No users found");
    expect(formatMessage(m, "en", { n: 1 })).toBe("1 user found");
    expect(formatMessage(m, "en", { n: 1234 })).toBe("1,234 users found");
    expect(formatMessage(m, "de", { n: 1234 })).toBe("1.234 users found");
    expect(formatMessage("{k, select, a {A} other {Other}}", "en", { k: "z" })).toBe("Other");
    expect(formatMessage("Hi {name}", "en", { name: "Sam" })).toBe("Hi Sam");
  });

  it("applies the locale's plural rules", () => {
    const m = "{n, plural, one {# день} few {# дня} many {# дней} other {# дня}}";
    expect(formatMessage(m, "ru", { n: 2 })).toBe("2 дня");
    expect(formatMessage(m, "ru", { n: 5 })).toBe("5 дней");
  });

  it("formats numbers and dates with the locale", () => {
    const d = new Date(Date.UTC(2026, 10, 14, 12, 0));
    expect(formatMessage("{n, number}", "de", { n: 1234567.5 })).toBe("1.234.567,5");
    expect(formatMessage("{d, date}", "de", { d })).toBe(
      new Intl.DateTimeFormat("de", { dateStyle: "medium" }).format(d),
    );
  });

  it("keeps apostrophes literal and quotes braces", () => {
    expect(formatMessage("You don't have access", "en")).toBe("You don't have access");
    expect(formatMessage("Use '{'braces'}'", "en")).toBe("Use {braces}");
    expect(formatMessage("It''s", "en")).toBe("It's");
  });

  it("rejects malformed messages and missing values", () => {
    expect(() => parseMessage("{n, plural, one {x}}")).toThrow(/other/);
    expect(() => parseMessage("a }")).toThrow();
    expect(() => formatMessage("{x}", "en")).toThrow(/\{x\}/);
  });
});

describe("locale resolution", () => {
  it("prefers the account, then Accept-Language, then en; only registered locales count", () => {
    const cat = defineCatalogue("m", { a: "A" });
    registerLocale(cat, "de", {});
    registerLocale(cat, "fr", {});
    expect(resolveLocale({ account: "fr", accepted: ["de-DE"] })).toBe("fr");
    expect(resolveLocale({ accepted: ["ja", "de-AT", "fr"] })).toBe("de");
    expect(resolveLocale({ account: "ja", accepted: ["xx"] })).toBe("en");
    expect(resolveLocale({ account: "not a tag!", accepted: [] })).toBe("en");
    expect(resolveLocale({})).toBe("en");
  });

  it("sets the locale and the document language", () => {
    const cat = defineCatalogue("m", { a: "A" });
    registerLocale(cat, "de", {});
    expect(initLocale({ accepted: ["de-DE"] })).toBe("de");
    expect(currentLocale()).toBe("de");
  });
});

describe("number and date formatting follows the locale", () => {
  it("uses Intl with the current locale", () => {
    const cat = defineCatalogue("m", { a: "A" });
    registerLocale(cat, "de", {});
    expect(formatNumber(1234567)).toBe("1,234,567");
    setLocale("de");
    expect(formatNumber(1234567)).toBe("1.234.567");
    expect(formatDateTime("2026-11-14T10:05:00Z")).toBe(
      new Intl.DateTimeFormat("de", { dateStyle: "medium", timeStyle: "short" }).format(
        new Date("2026-11-14T10:05:00Z"),
      ),
    );
    expect(formatDateTime("not a date")).toBe("not a date");
  });
});

describe("pseudo-locale", () => {
  it("accents text and leaves placeholders and plural syntax working", () => {
    expect(pseudoMessage("Hello {name}")).toBe("Ĥéļļó {name}");
    const p = pseudoMessage("{n, plural, one {# user} other {# users}}");
    expect(formatMessage(p, "en", { n: 2 })).toBe("2 ûšéŕš");
    expect(formatMessage(pseudoMessage("Use '{'x'}' don't"), "en")).toBe("Ûšé {ẋ} ðóñ'ţ");
  });

  it("registers for every defined catalogue", () => {
    const cat = defineCatalogue("m", { a: "Rows: {n, number}" });
    const t = translator(cat);
    registerPseudoLocale("de");
    setLocale("de");
    expect(t("a", { n: 1234 })).toBe("Ŕóŵš: 1.234");
    expect(reports).toEqual([]);
  });
});
