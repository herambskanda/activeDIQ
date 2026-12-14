import { useCallback, useEffect, useState } from "react";

import { type ApiClient, type Failure, failureOf } from "./api";
import { loadPermissions } from "../../app/session";

export type Loaded<T> =
  | { readonly status: "loading" }
  | { readonly status: "failed"; readonly failure: Failure }
  | { readonly status: "ready"; readonly value: T };

/** Loads once per `load` identity. A reload keeps what is on screen until the new answer arrives. */
export function useLoad<T>(load: (signal: AbortSignal) => Promise<T>) {
  const [state, setState] = useState<Loaded<T>>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const c = new AbortController();
    setState((s) => (s.status === "ready" ? s : { status: "loading" }));
    load(c.signal).then(
      (value) => !c.signal.aborted && setState({ status: "ready", value }),
      (e: unknown) => !c.signal.aborted && setState({ status: "failed", failure: failureOf(e) }),
    );
    return () => c.abort();
  }, [load, attempt]);
  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  /** Replaces the value with one a write has just answered. */
  const replace = useCallback((value: T) => setState({ status: "ready", value }), []);
  return { state, reload, replace };
}

/** The session's permissions, to hide what it may not do (display only: the API decides). */
export function usePermissions(client: ApiClient): ReadonlySet<string> {
  const [held, setHeld] = useState<ReadonlySet<string>>(new Set());
  useEffect(() => {
    let live = true;
    void loadPermissions(client).then((p) => live && setHeld(p));
    return () => {
      live = false;
    };
  }, [client]);
  return held;
}
