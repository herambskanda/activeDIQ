// A pseudo-locale derived from English: every letter gets an accent, placeholders and plural syntax
// are untouched. It proves a screen reads its text from the catalogue and its numbers and dates
// from Intl, without shipping a translation. It is registered only when the build sets
// VITE_DIQ_PSEUDO_LOCALE (the Playwright build does; the shipped console does not).

import { definedCatalogues, registerLocale } from "./catalogue";
import { mapText } from "./icu";

const ACCENTED: Readonly<Record<string, string>> = {
  a: "á",
  b: "ƀ",
  c: "ç",
  d: "ð",
  e: "é",
  f: "ƒ",
  g: "ĝ",
  h: "ĥ",
  i: "í",
  j: "ĵ",
  k: "ķ",
  l: "ļ",
  m: "ɱ",
  n: "ñ",
  o: "ó",
  p: "þ",
  q: "ƣ",
  r: "ŕ",
  s: "š",
  t: "ţ",
  u: "û",
  v: "ṽ",
  w: "ŵ",
  x: "ẋ",
  y: "ý",
  z: "ž",
};

export function pseudoText(text: string): string {
  return text.replace(/[a-z]/gi, (c) => {
    const a = ACCENTED[c.toLowerCase()] ?? c;
    return c === c.toLowerCase() ? a : a.toUpperCase();
  });
}

export const pseudoMessage = (source: string): string => mapText(source, pseudoText);

/** Registers `locale` as a pseudo-translation of every catalogue defined so far. */
export function registerPseudoLocale(locale: string): void {
  for (const catalogue of definedCatalogues()) {
    registerLocale(
      catalogue,
      locale,
      Object.fromEntries(Object.entries(catalogue.en).map(([k, v]) => [k, pseudoMessage(v)])),
    );
  }
}
