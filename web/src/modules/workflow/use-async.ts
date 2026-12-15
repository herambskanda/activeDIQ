import { useCallback, useEffect, useState } from "react";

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
  useEffect(() => {
    const c = new AbortController();
    setState((s) => (s.status === "ready" ? s : { status: "loading" }));
    load(c.signal).then(
      (value) => !c.signal.aborted && setState({ status: "ready", value }),
      (e: unknown) =>
        !c.signal.aborted && setState({ status: "failed", error: asWorkflowError(e) }),
    );
    return () => c.abort();
  }, [load, attempt]);
  useEffect(() => {
    if (pollMs === undefined) return;
    const id = window.setInterval(() => setAttempt((n) => n + 1), pollMs);
    return () => window.clearInterval(id);
  }, [pollMs]);
  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  return { state, reload };
}
