import type { ReactNode } from "react";

import "./reports.css";
import { Link } from "../../ds/components";
import type { ApiClient } from "./api";
import { t } from "./messages";
import { ReportSearch } from "./search";

/** The reports screens' page: the title, the way back to the library and the `/` search. */
export function ReportsFrame({
  client,
  children,
}: {
  readonly client: ApiClient;
  readonly children: ReactNode;
}) {
  return (
    <div className="diq-page rp-page">
      <header className="rp-head">
        <h1 className="diq-page__title rp-head__title">
          <Link to="/reports">{t("libraryTitle")}</Link>
        </h1>
        <ReportSearch client={client} />
      </header>
      {children}
    </div>
  );
}
