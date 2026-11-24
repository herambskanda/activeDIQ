// Numbers and dates for the current locale, through the platform Intl (ADM-007). Screens call
// these instead of toLocaleString("en") or hand-built month names.

import { currentLocale } from "./locale";

export const formatNumber = (n: number): string => new Intl.NumberFormat(currentLocale()).format(n);

/** An ISO timestamp as a medium date and short time in the viewer's time zone; unparseable text is returned as sent. */
export function formatDateTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : new Intl.DateTimeFormat(currentLocale(), { dateStyle: "medium", timeStyle: "short" }).format(
        d,
      );
}
