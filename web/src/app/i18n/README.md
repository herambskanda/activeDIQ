# `src/app/i18n`: localisation framework (ADM-007, T-1839)

No i18n dependency: an ICU MessageFormat subset (`icu.ts`) over the platform `Intl`.

| File           | What                                                                                                                                                                                                                                                                                                           |
| -------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `catalogue.ts` | `defineCatalogue(module, en)` (typed keys, English is the source), `registerLocale`, `translator`. A key missing in another locale falls back to `en` and is reported once per locale/key (`console.warn` in development only; `setMissingKeyReporter` for tests). A malformed translation falls back to `en`. |
| `icu.ts`       | `{name}`, `{n, number}`, `{d, date\|time\|datetime}`, `{n, plural, =0 {} one {# x} other {# xs}}`, `{k, select, …}`. An apostrophe is literal unless followed by `{` or `}`; `''` is one apostrophe.                                                                                                           |
| `locale.ts`    | `resolveLocale`: account preference, then Accept-Language (`navigator.languages`), then `en`; only locales with a registered catalogue count. `initLocale` also sets `<html lang>`.                                                                                                                            |
| `format.ts`    | `formatNumber`, `formatDateTime` through `Intl` with the current locale.                                                                                                                                                                                                                                       |
| `pseudo.ts`    | An accented pseudo-translation of every catalogue, registered only when the build sets `VITE_DIQ_PSEUDO_LOCALE` (the Playwright build does).                                                                                                                                                                   |

The account preference comes from `GET /api/v1/account/profile` (`language`). `main.tsx` first
resolves from Accept-Language; once the session is confirmed the shell calls `applyAccountLocale`
(`app/session.ts`), which re-runs `initLocale({ account, accepted })`. If the profile is unavailable
the Accept-Language locale stands. Text already rendered picks up the new locale on its next render.

Limits: a message that wraps a React element is split around it (no rich-text tags yet); the shell
(`src/app`, `src/ds`) is not yet migrated, only `src/modules/**` is linted.
