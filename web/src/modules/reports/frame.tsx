import type { ReactNode } from "react";

import "./reports.css";
import { Link } from "../../ds/components";
import type { ApiClient } from "./api";
import { t } from "./messages";
import { ReportSearch } from "./search";

/**
 * The reports screens' page: the heading, the way back to the library and the `/` search. A screen
 * about one report passes its name as `title`; the library then moves into a breadcrumb.
 */
export function ReportsFrame({
  client,
  title,
  children,
}: {
  readonly client: ApiClient;
  readonly title?: string | undefined;
  readonly children: ReactNode;
}) {
  return (
    <div className="diq-page rp-page">
      <header className="rp-head">
        {title === undefined ? (
          <h1 className="diq-page__title rp-head__title">
            <Link to="/reports">{t("libraryTitle")}</Link>
          </h1>
        ) : (
          <div>
            <nav aria-label={t("breadcrumb")} className="rp-crumb">
              <Link to="/reports">{t("libraryTitle")}</Link>
            </nav>
            <h1 className="diq-page__title">{title}</h1>
          </div>
        )}
        <ReportSearch client={client} />
      </header>
      {children}
    </div>
  );
}
