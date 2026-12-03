// Locale resolution (ADM-007): the account's saved preference, then the browser's Accept-Language
// list, then English. A locale is only chosen when a catalogue for it is registered, so the console
// never claims a language it cannot show. Only "en" ships in v1.

export const SOURCE_LOCALE = "en";

const supported = new Set<string>([SOURCE_LOCALE]);
let current = SOURCE_LOCALE;
const listeners = new Set<() => void>();

/** Marks a locale as one the console can show. Called when a catalogue for it is registered. */
export function supportLocale(locale: string): void {
  supported.add(canonical(locale));
}

export const supportedLocales = (): readonly string[] => [...supported];

function canonical(tag: string): string {
  try {
    return Intl.getCanonicalLocales(tag)[0] ?? "";
  } catch {
    return "";
  }
}

/** The supported locale that best matches a tag: the exact tag, else the same language ("de-AT" → "de"). */
function match(tag: string): string | undefined {
  const c = canonical(tag);
  if (c === "") return undefined;
  if (supported.has(c)) return c;
  const language = c.split("-")[0] ?? "";
  if (supported.has(language)) return language;
  return [...supported].find((s) => s.split("-")[0] === language);
}

export interface LocaleInputs {
  /** The account's saved language, when the account has one. */
  readonly account?: string | null | undefined;
  /** Accept-Language, most preferred first: the browser's `navigator.languages`. */
  readonly accepted?: readonly string[] | undefined;
}

export function resolveLocale({ account, accepted = [] }: LocaleInputs): string {
  if (account) {
    const m = match(account);
    if (m !== undefined) return m;
  }
  for (const tag of accepted) {
    const m = match(tag);
    if (m !== undefined) return m;
  }
  return SOURCE_LOCALE;
}

export const currentLocale = (): string => current;

/** Chooses the locale and tells the document, so assistive technology and hyphenation follow it. */
export function setLocale(locale: string): void {
  if (locale === current) return;
  current = locale;
  if (typeof document !== "undefined") document.documentElement.lang = locale;
  for (const l of listeners) l();
}

/** Resolves and applies the locale at start-up. Returns what was chosen. */
export function initLocale(inputs: LocaleInputs): string {
  const locale = resolveLocale(inputs);
  setLocale(locale);
  return locale;
}

/** Subscribes to locale changes (for useSyncExternalStore). */
export function onLocaleChange(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Test seam: back to English with only English supported. */
export function resetLocale(): void {
  supported.clear();
  supported.add(SOURCE_LOCALE);
  current = SOURCE_LOCALE;
}
