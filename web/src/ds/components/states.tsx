import type { ReactNode } from "react";

import { Button } from "./button";
import { StatePanel } from "./state-panel";

interface StateBase {
  /** Overrides the default title. */
  readonly title?: string;
  /** What happened and what to do next, in words. */
  readonly children?: ReactNode;
  /** Extra actions (links or Buttons) after the built-in one. */
  readonly actions?: ReactNode;
}

/** Nothing exists yet: say what this list is for and offer the way to create the first one. */
export function EmptyState({ title = "Nothing here yet", children, actions }: StateBase) {
  return (
    <StatePanel title={title} actions={actions}>
      {children}
    </StatePanel>
  );
}

/** Rows exist, but the filters hide them all: the next action is clearing the filters. */
export function NoMatchState({
  title = "No matches",
  children,
  actions,
  onClear,
  clearLabel = "Clear filters",
}: StateBase & { readonly onClear?: () => void; readonly clearLabel?: string }) {
  return (
    <StatePanel
      title={title}
      actions={
        <>
          {onClear !== undefined && <Button onClick={onClear}>{clearLabel}</Button>}
          {actions}
        </>
      }
    >
      {children}
    </StatePanel>
  );
}

/** A load failed: what happened, an optional Retry, and the details (DC, result code, trace id) in a disclosure. */
export function ErrorState({
  title = "Could not load this",
  children,
  actions,
  onRetry,
  retryLabel = "Try again",
  details,
  detailsLabel = "Details",
}: StateBase & {
  readonly onRetry?: () => void;
  readonly retryLabel?: string;
  readonly details?: ReactNode;
  readonly detailsLabel?: string;
}) {
  return (
    <StatePanel
      tone="error"
      title={title}
      actions={
        <>
          {onRetry !== undefined && <Button onClick={onRetry}>{retryLabel}</Button>}
          {actions}
        </>
      }
    >
      {children}
      {details !== undefined && (
        <details className="diq-state__details">
          <summary>{detailsLabel}</summary>
          <div className="diq-mono">{details}</div>
        </details>
      )}
    </StatePanel>
  );
}

/** The viewer's role cannot see this. Says who can grant it; offers no control that would fail. */
export function NoAccessState({
  title = "You do not have access to this",
  children,
  actions,
}: StateBase) {
  return (
    <StatePanel title={title} actions={actions}>
      {children}
    </StatePanel>
  );
}

/** The object or page is gone or never existed. */
export function NotFoundState({ title = "Not found", children, actions }: StateBase) {
  return (
    <StatePanel title={title} actions={actions}>
      {children}
    </StatePanel>
  );
}
