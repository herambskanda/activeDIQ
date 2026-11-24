// Typed message catalogues, one per module (ADM-007). English is the source: a module writes its
// messages as a const object, so every key is a compile-time name and a typo fails the build.
// Other locales are registered as partial maps; a key they lack falls back to English and is
// reported once in development, so a half-translated screen is visible to its author and never blank.

import { formatMessage, type Values } from "./icu";
import { currentLocale, SOURCE_LOCALE, supportLocale } from "./locale";

export type Messages = Readonly<Record<string, string>>;

export interface Catalogue<M extends Messages> {
  readonly module: string;
  readonly en: M;
}

const registry = new Map<string, Map<string, Messages>>(); // module → locale → messages
const sources = new Map<string, Catalogue<Messages>>();
const reported = new Set<string>();

/** Where a fallback is reported. Development builds log to the console; tests replace it. */
let reporter: (message: string) => void = (message) => {
  // The one sanctioned console call: a dev-only diagnostic for a missing translation.
  // eslint-disable-next-line no-console
  if (import.meta.env.DEV) console.warn(message);
};

export function setMissingKeyReporter(fn: (message: string) => void): void {
  reporter = fn;
}

/** Declares a module's catalogue. `en` is the source of truth for the keys. */
export function defineCatalogue<const M extends Messages>(module: string, en: M): Catalogue<M> {
  registry.set(module, new Map([[SOURCE_LOCALE, en]]));
  const catalogue = { module, en };
  sources.set(module, catalogue);
  return catalogue;
}

/** Registers another locale's messages for a module. Missing keys fall back to English. */
export function registerLocale<M extends Messages>(
  catalogue: Catalogue<M>,
  locale: string,
  messages: Partial<Record<keyof M & string, string>>,
): void {
  supportLocale(locale);
  const byLocale = registry.get(catalogue.module) ?? new Map<string, Messages>();
  byLocale.set(locale, messages as Messages);
  registry.set(catalogue.module, byLocale);
}

export type Translate<M extends Messages> = (key: keyof M & string, values?: Values) => string;

/** The translator for a catalogue. It reads the current locale on every call. */
export function translator<M extends Messages>(catalogue: Catalogue<M>): Translate<M> {
  return (key, values) => {
    const locale = currentLocale();
    const byLocale = registry.get(catalogue.module);
    let source = byLocale?.get(locale)?.[key];
    if (source === undefined) {
      source = catalogue.en[key];
      if (locale !== SOURCE_LOCALE) {
        const id = `${catalogue.module}/${locale}/${key}`;
        if (!reported.has(id)) {
          reported.add(id);
          reporter(
            `i18n: "${key}" is missing in ${locale} for module ${catalogue.module}; using en`,
          );
        }
      }
    }
    try {
      return formatMessage(source ?? key, locale, values);
    } catch (e) {
      // A broken translation must not blank the screen: fall back to the English source.
      if (locale === SOURCE_LOCALE) throw e;
      return formatMessage(catalogue.en[key] ?? key, SOURCE_LOCALE, values);
    }
  };
}

/** Test seam. */
export function resetCatalogues(): void {
  registry.clear();
  sources.clear();
  reported.clear();
}

/** Every defined catalogue, so a locale can be derived for all of them (see pseudo.ts). */
export function definedCatalogues(): readonly Catalogue<Messages>[] {
  return [...sources.values()];
}
