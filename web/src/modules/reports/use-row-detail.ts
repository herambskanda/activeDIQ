import { useCallback, useEffect, useRef, useState } from "react";

import {
  type ApiClient,
  type Failure,
  failureOf,
  getRowDetail,
  type RowDetail,
  type RowDetailMembership,
} from "./api";

export type Side = "added" | "removed";

export type RowDetailState =
  | { readonly status: "loading" }
  | { readonly status: "failed"; readonly failure: Failure }
  | {
      readonly status: "ready";
      readonly detail: RowDetail;
      /** A membership change: every name loaded so far for the chosen side, in the API's order. */
      readonly names: readonly RowDetailMembership["names"]["items"][number][];
      readonly more: boolean;
      readonly loadingMore: boolean;
      readonly moreFailed: boolean;
    };

/**
 * The detail of one row of a change-history run. Reading is by rowKey (the object GUID), so a row
 * deep-linked from `?row=` works without the grid having loaded it. For a membership change the
 * names of the chosen side arrive a page at a time and are appended ("Show 60 more").
 */
export function useRowDetail(client: ApiClient, runId: string, rowKey: string, side: Side) {
  const [state, setState] = useState<RowDetailState>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  const cursor = useRef<string | null>(null);
  const ctl = useRef<AbortController | null>(null);
  const busy = useRef(false);

  useEffect(() => {
    const c = new AbortController();
    ctl.current = c;
    busy.current = false;
    cursor.current = null;
    setState({ status: "loading" });
    getRowDetail(client, runId, rowKey, { side }, c.signal).then(
      (detail) => {
        if (c.signal.aborted) return;
        const names = detail.kind === "membership" ? detail.names.items : [];
        cursor.current = detail.kind === "membership" ? detail.names.page.nextCursor : null;
        setState({
          status: "ready",
          detail,
          names,
          more: cursor.current !== null,
          loadingMore: false,
          moreFailed: false,
        });
      },
      (error: unknown) => {
        if (!c.signal.aborted) setState({ status: "failed", failure: failureOf(error) });
      },
    );
    return () => c.abort();
  }, [client, runId, rowKey, side, attempt]);

  const loadMore = useCallback(() => {
    const c = ctl.current;
    const next = cursor.current;
    if (!c || c.signal.aborted || next === null || busy.current) return;
    busy.current = true;
    setState((s) => (s.status === "ready" ? { ...s, loadingMore: true, moreFailed: false } : s));
    getRowDetail(client, runId, rowKey, { side, cursor: next }, c.signal).then(
      (detail) => {
        if (c.signal.aborted) return;
        busy.current = false;
        if (detail.kind !== "membership") return;
        cursor.current = detail.names.page.nextCursor;
        setState((s) =>
          s.status === "ready"
            ? {
                ...s,
                names: [...s.names, ...detail.names.items],
                more: cursor.current !== null,
                loadingMore: false,
              }
            : s,
        );
      },
      () => {
        if (c.signal.aborted) return;
        busy.current = false;
        setState((s) =>
          s.status === "ready" ? { ...s, loadingMore: false, moreFailed: true } : s,
        );
      },
    );
  }, [client, runId, rowKey, side]);

  const retry = useCallback(() => setAttempt((n) => n + 1), []);
  return { state, loadMore, retry };
}
