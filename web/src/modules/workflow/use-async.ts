import { useCallback, useEffect, useRef, useState } from "react";

import { WorkflowError } from "./types";

export type Loaded<T> =
  | { readonly status: "loading" }
  | { readonly status: "failed"; readonly error: WorkflowError }
  | { readonly status: "ready"; readonly value: T };

export const asWorkflowError = (e: unknown): WorkflowError =>
  e instanceof WorkflowError ? e : new WorkflowError("failed");

/**
 * Loads once per `load` identity and again on `reload`. A reload keeps what is on screen until the
 * new answer arrives, so a refresh never blanks the page. `pollMs` re-reads on a timer.
 */
export function useAsync<T>(load: (signal: AbortSignal) => Promise<T>, pollMs?: number) {
  const [state, setState] = useState<Loaded<T>>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  const inFlight = useRef(false);
  useEffect(() => {
    const c = new AbortController();
    inFlight.current = true;
    setState((s) => (s.status === "ready" ? s : { status: "loading" }));
    load(c.signal).then(
      (value) => {
        if (c.signal.aborted) return;
        inFlight.current = false;
        setState({ status: "ready", value });
      },
      (e: unknown) => {
        if (c.signal.aborted) return;
        inFlight.current = false;
        setState({ status: "failed", error: asWorkflowError(e) });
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
  return { state, reload };
}
