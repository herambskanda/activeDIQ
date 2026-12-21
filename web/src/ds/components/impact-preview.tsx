import type { ReactNode } from "react";

import { Chip } from "./chip";

export interface ImpactItem {
  readonly key: string;
  /** What changes, in words ("Accounts disabled"). */
  readonly label: string;
  /** The exact count or value; never rounded. */
  readonly value: ReactNode;
  /** Mono for directory data. */
  readonly mono?: boolean;
}

/**
 * The impact preview shown before a destructive, bulk or Tier-0 change: a titled summary of exactly what will
 * happen, then optional notes. It is the loudest block on the screen: crit tone when the change cannot be undone.
 */
export function ImpactPreview({
  title,
  items,
  tone = "warn",
  children,
}: {
  readonly title: string;
  readonly items: readonly ImpactItem[];
  /** `crit` for an irreversible change. */
  readonly tone?: "warn" | "crit";
  /** Notes under the list: skipped objects, Tier-0 members, how to undo. */
  readonly children?: ReactNode;
}) {
  return (
    <section className={`diq-impact diq-impact--${tone}`} aria-label={title}>
      <h3 className="diq-impact__title">
        <Chip tone={tone}>{tone === "crit" ? "Cannot be undone" : "Review impact"}</Chip>
        <span>{title}</span>
      </h3>
      <dl className="diq-impact__list">
        {items.map((i) => (
          <div key={i.key} className="diq-impact__row">
            <dt>{i.label}</dt>
            <dd className={i.mono === false ? undefined : "diq-mono"}>
              {i.value}
            </dd>
          </div>
        ))}
      </dl>
      {children !== undefined && <div className="diq-impact__notes">{children}</div>}
    </section>
  );
}
