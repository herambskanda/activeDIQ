import type { ReactNode } from "react";

import { Breadcrumb, type BreadcrumbItem } from "./breadcrumb";

export interface PageHeaderProps {
  /** The page's one h1. */
  readonly title: ReactNode;
  /** One line under the title. */
  readonly subtitle?: ReactNode;
  /** The trail above the title; `label` names the navigation landmark. */
  readonly breadcrumb?: { readonly label: string; readonly items: readonly BreadcrumbItem[] };
  /** Page-level buttons, shown at the end of the row. */
  readonly actions?: ReactNode;
  /** A tab bar (`Tabs` or links) that sits on the header's bottom rule, under title and actions. */
  readonly tabs?: ReactNode;
}

/** The top of every screen: breadcrumb, title, subtitle and actions. */
export function PageHeader({ title, subtitle, breadcrumb, actions, tabs }: PageHeaderProps) {
  return (
    <header className="diq-pagehead">
      <div className="diq-pagehead__main">
        {breadcrumb && <Breadcrumb label={breadcrumb.label} items={breadcrumb.items} />}
        <h1 className="diq-pagehead__title">{title}</h1>
        {subtitle !== undefined && <p className="diq-pagehead__sub">{subtitle}</p>}
      </div>
      {actions !== undefined && <div className="diq-pagehead__actions">{actions}</div>}
      {tabs !== undefined && <div className="diq-pagehead__tabs">{tabs}</div>}
    </header>
  );
}
