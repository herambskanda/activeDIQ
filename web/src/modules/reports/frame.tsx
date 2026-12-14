import type { ReactNode } from "react";

import "./reports.css";
import { type BreadcrumbItem, Link, PageHeader } from "../../ds/components";
import type { ApiClient } from "./api";
import { t } from "./messages";
import { ReportSearch } from "./search";

type Tab = "library" | "schedules";

/** The two report areas that exist, as links between their addresses. */
function ReportTabs({ active }: { readonly active: Tab }) {
  const tabs = [
    { id: "library", to: "/reports", label: t("tabLibrary") },
    { id: "schedules", to: "/reports/schedules", label: t("schedulesLink") },
  ] as const;
  return (
    <nav aria-label={t("tabsLabel")} className="rp-tabs">
      {tabs.map((tab) => (
        <Link key={tab.id} to={tab.to} className="rp-tab" current={tab.id === active}>
          {tab.label}
        </Link>
      ))}
    </nav>
  );
}

/**
 * The reports screens' page: the shared header (with the `/` search among its actions), the area tabs
 * on the library and schedules, then the screen. `crumbs` follow the library in the breadcrumb.
 */
export function ReportsFrame({
  client,
  title,
  subtitle,
  crumbs,
  actions,
  tab,
  children,
}: {
  readonly client: ApiClient;
  readonly title?: string | undefined;
  readonly subtitle?: string | undefined;
  readonly crumbs?: readonly BreadcrumbItem[] | undefined;
  readonly actions?: ReactNode;
  readonly tab?: Tab | undefined;
  readonly children: ReactNode;
}) {
  return (
    <div className="diq-page rp-page">
      <PageHeader
        title={title ?? t("libraryTitle")}
        {...(subtitle === undefined ? {} : { subtitle })}
        {...(crumbs === undefined
          ? {}
          : {
              breadcrumb: {
                label: t("breadcrumb"),
                items: [{ label: t("libraryTitle"), to: "/reports" }, ...crumbs],
              },
            })}
        actions={
          <>
            <ReportSearch client={client} />
            {actions}
          </>
        }
      />
      {tab !== undefined && <ReportTabs active={tab} />}
      {children}
    </div>
  );
}
