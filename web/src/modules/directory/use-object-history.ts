import { useCallback, useEffect, useState } from "react";

import { ApiError, problemOf } from "../../api/client";
import { type ObjectFailure, objectFailureOf, type ObjectUrlKind } from "./object-model";
import { type ObjectChange, type ObjectHistory, readHistory } from "./object-history-model";
import type { ApiClient } from "./use-directory-search";

export interface HistoryTarget {
  readonly kind: ObjectUrlKind;
  readonly guid: string;
  readonly connection: string | undefined;
  readonly q: string;
  readonly changeKind: string | undefined;
  readonly limit: number;
}

export type HistoryState =
  | { readonly status: "loading" }
  | { readonly status: "failed"; readonly failure: ObjectFailure }
  | {
      readonly status: "done";
      readonly items: readonly ObjectChange[];
      readonly page: ObjectHistory;
      readonly nextCursor: string | null;
      readonly loadingMore: boolean;
      readonly moreFailure: ObjectFailure | undefined;
    };

type Settled =
  | { readonly for: string; readonly status: "failed"; readonly failure: ObjectFailure }
  | {
      readonly for: string;
      readonly status: "done";
      readonly items: readonly ObjectChange[];
      readonly page: ObjectHistory;
      readonly nextCursor: string | null;
      readonly moreFailure: ObjectFailure | undefined;
    };

async function readPage(
  client: ApiClient,
  t: HistoryTarget,
  cursor: string | undefined,
  signal: AbortSignal,
): Promise<ObjectHistory> {
  const { data, error, response } = await client.GET(
    "/directory/objects/{kind}/{objectGuid}/history",
    {
      params: {
        path: { kind: t.kind, objectGuid: t.guid },
        query: {
          limit: t.limit,
          ...(t.connection === undefined ? {} : { connection: t.connection }),
          ...(t.q === "" ? {} : { q: t.q }),
          ...(t.changeKind === undefined ? {} : { changeKind: [t.changeKind] }),
          ...(cursor === undefined ? {} : { cursor }),
        },
      },
      signal,
    },
  );
  if (!response.ok) throw new ApiError(problemOf(error, response), response.status);
  return readHistory(data, response.headers.get("X-Trace-Id") ?? undefined);
}

/**
 * Reads the history of one object a page at a time. A new target (filter, facet, object) starts again from
 * the first page and aborts the read before it, so a slow early answer can never overwrite a newer one.
 * `more` appends the next page by the server's cursor; a failed page keeps what is already shown.
 */
export function useObjectHistory(
  client: ApiClient,
  target: HistoryTarget | undefined,
): { readonly state: HistoryState; readonly retry: () => void; readonly more: () => void } {
  const [settled, setSettled] = useState<Settled | undefined>(undefined);
  const [attempt, setAttempt] = useState(0);
  const [moreFor, setMoreFor] = useState<string | undefined>(undefined);
  const key =
    target === undefined
      ? ""
      : [
          target.kind,
          target.guid,
          target.connection ?? "",
          target.q,
          target.changeKind ?? "",
          target.limit,
          attempt,
        ].join("\n");

  useEffect(() => {
    if (target === undefined) return;
    const controller = new AbortController();
    readPage(client, target, undefined, controller.signal).then(
      (page) => {
        if (controller.signal.aborted) return;
        setSettled({
          for: key,
          status: "done",
          items: page.items,
          page,
          nextCursor: page.nextCursor,
          moreFailure: undefined,
        });
      },
      (error: unknown) => {
        if (!controller.signal.aborted) {
          setSettled({ for: key, status: "failed", failure: objectFailureOf(error) });
        }
      },
    );
    return () => controller.abort();
    // The key stands for every field of the target and the attempt; listing them separately would repeat it.
  }, [client, key]);

  const current = settled !== undefined && settled.for === key ? settled : undefined;
  const cursor = current?.status === "done" ? current.nextCursor : null;

  const more = useCallback(() => {
    if (target === undefined || current?.status !== "done" || cursor === null) return;
    const shown = current;
    setMoreFor(key);
    const controller = new AbortController();
    readPage(client, target, cursor, controller.signal).then(
      (page) => {
        setMoreFor(undefined);
        setSettled((s) =>
          s !== undefined && s.for === key && s.status === "done"
            ? {
                ...s,
                items: [...shown.items, ...page.items],
                nextCursor: page.nextCursor,
                moreFailure: undefined,
              }
            : s,
        );
      },
      (error: unknown) => {
        setMoreFor(undefined);
        setSettled((s) =>
          s !== undefined && s.for === key && s.status === "done"
            ? { ...s, moreFailure: objectFailureOf(error) }
            : s,
        );
      },
    );
    // An in-flight page is dropped by the key check above if the target changed meanwhile.
  }, [client, key, cursor]);

  const retry = useCallback(() => setAttempt((n) => n + 1), []);
  const state: HistoryState =
    target === undefined || current === undefined
      ? { status: "loading" }
      : current.status === "failed"
        ? current
        : { ...current, loadingMore: moreFor === key };
  return { state, retry, more };
}
