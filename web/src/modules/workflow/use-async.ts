import { useCallback, useEffect, useRef, useState } from "react";

import { WorkflowError } from "./types";

export type Loaded<T> =
  | { readonly status: "loading" }
  | { readonly status: "failed"; readonly error: WorkflowError }
  | { readonly status: "ready"; readonly value: T };

const LOADING = { status: "loading" } as const;

interface Held<T> {
  readonly load: (signal: AbortSignal) => Promise<T>;
  readonly state: Loaded<T>;
  readonly refreshError: WorkflowError | null;
}

export const asWorkflowError = (e: unknown): WorkflowError =>
  e instanceof WorkflowError ? e : new WorkflowError("failed");

/**
 * Loads once per `load` identity and again on `reload`. A reload keeps what is on screen until the new
 * answer arrives, and keeps it (with `refreshError`) when the reload fails in passing, so a poll never
 * blanks the page. A new `load` shows loading at once: the old answer belongs to another question.
 * `pollMs` re-reads on a timer.
 */
export function useAsync<T>(load: (signal: AbortSignal) => Promise<T>, pollMs?: number) {
  const [held, setHeld] = useState<Held<T>>({ load, state: LOADING, refreshError: null });
  const [attempt, setAttempt] = useState(0);
  const inFlight = useRef(false);
  useEffect(() => {
    const c = new AbortController();
    inFlight.current = true;
    setHeld((h) =>
      h.load === load && h.state.status === "ready"
        ? h
        : { load, state: LOADING, refreshError: null },
    );
    load(c.signal).then(
      (value) => {
        if (c.signal.aborted) return;
        inFlight.current = false;
        setHeld({ load, state: { status: "ready", value }, refreshError: null });
      },
      (e: unknown) => {
        if (c.signal.aborted) return;
        inFlight.current = false;
        const error = asWorkflowError(e);
        // A refusal (gone, forbidden, switched off) replaces the answer; a failed call does not.
        const passing = error.kind === "failed" || error.kind === "unavailable";
        setHeld((h) =>
          passing && h.load === load && h.state.status === "ready"
            ? { ...h, refreshError: error }
            : { load, state: { status: "failed", error }, refreshError: null },
        );
      },
    );
    return () => c.abort();
  }, [load, attempt]);
  useEffect(() => {
    if (pollMs === undefined) return;
    // A read slower than the interval is left to finish, not aborted by the next tick.
    const id = window.setInterval(() => {
      if (!inFlight.current) setAttempt((n) => n + 1);
    }, pollMs);
    return () => window.clearInterval(id);
  }, [pollMs]);
  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  const current = held.load === load;
  return {
    state: current ? held.state : LOADING,
    refreshError: current ? held.refreshError : null,
    reload,
  };
}
