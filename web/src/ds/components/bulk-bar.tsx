import type { ReactNode } from "react";

import { Button } from "./button";

export interface BulkBarProps {
  /** Rows selected on screen. The bar renders nothing at 0. */
  readonly count: number;
  /** Rows matching the current filter, for "select all N". */
  readonly matching?: number;
  /** The selection already covers every matching row. */
  readonly allMatching?: boolean;
  readonly onSelectMatching?: () => void;
  readonly onClear: () => void;
  /** The bulk actions (Buttons). */
  readonly children?: ReactNode;
  /** Names the region, e.g. "Bulk actions for users". */
  readonly label?: string;
  /** Format a count; defaults to the locale's grouping. */
  readonly formatCount?: (n: number) => string;
}

/** The bar that replaces the filter row while rows are selected: the count in words, "select all N matching", the actions, Clear. */
export function BulkBar({
  count,
  matching,
  allMatching = false,
  onSelectMatching,
  onClear,
  children,
  label = "Bulk actions",
  formatCount = (n) => n.toLocaleString(),
}: BulkBarProps) {
  if (count <= 0) return null;
  const offerAll =
    !allMatching && matching !== undefined && matching > count && onSelectMatching !== undefined;
  return (
    <div className="diq-bulkbar" role="region" aria-label={label}>
      <span className="diq-bulkbar__n" aria-live="polite">
        {allMatching && matching !== undefined
          ? `${formatCount(matching)} matching selected`
          : `${formatCount(count)} selected`}
      </span>
      {offerAll && (
        <Button onClick={onSelectMatching}>{`Select all ${formatCount(matching)} matching`}</Button>
      )}
      <div className="diq-bulkbar__actions">{children}</div>
      <Button onClick={onClear}>Clear selection</Button>
    </div>
  );
}
