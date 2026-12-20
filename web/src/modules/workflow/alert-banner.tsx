import { formatDateTime } from "../../app/i18n";
import { Banner } from "../../ds/components";
import { t } from "./messages";
import type { AlertSettings } from "./types";

/** How long the server keeps the last settings change worth a banner (plan section 14). */
export const CHANGE_BANNER_DAYS = 14;

/** True while a change at `at` is still inside the banner window. */
export const withinBannerWindow = (at: string): boolean =>
  Date.now() - new Date(at).getTime() <= CHANGE_BANNER_DAYS * 24 * 3600 * 1000;

/**
 * The FR-40 reduction banner: who turned failed-change alerts down and when, for 14 days. It is shown
 * only when the API says the last change told fewer people, so a later widening clears it. It reads
 * the settings answer and invents nothing; a caller who may not read the settings simply gets no banner.
 */
export function AlertReductionBanner({ settings }: { readonly settings: AlertSettings }) {
  const c = settings.lastChange;
  if (c === undefined || !c.reduced || !withinBannerWindow(c.at)) return null;
  return (
    <div className="wf-gap">
      <Banner tone="warn" title={t("alertsReducedTitle")}>
        {t("alertsReducedBody", { by: c.actorDisplayName, at: formatDateTime(c.at) })}
      </Banner>
    </div>
  );
}
