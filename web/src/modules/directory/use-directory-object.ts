import { useCallback, useEffect, useState } from "react";

import { ApiError, problemOf } from "../../api/client";
import {
  type DirectoryObject,
  type ObjectFailure,
  objectFailureOf,
  type ObjectUrlKind,
  readObject,
} from "./object-model";
import type { ApiClient } from "./use-directory-search";

export type ObjectState =
  | { readonly status: "loading" }
  | { readonly status: "done"; readonly object: DirectoryObject }
  | { readonly status: "failed"; readonly failure: ObjectFailure };

/** An answer tagged with the request it belongs to, so an old one is never shown for a new address. */
type Settled = { readonly for: string } & (
  | { readonly status: "done"; readonly object: DirectoryObject }
  | { readonly status: "failed"; readonly failure: ObjectFailure }
);

/**
 * Reads one directory object. `target` undefined means the address names no object (nothing is requested).
 * Each request aborts the one before it, so a slow early answer can never overwrite a newer one.
 */
export function useDirectoryObject(
  client: ApiClient,
  target:
    | {
        readonly kind: ObjectUrlKind;
        readonly guid: string;
        readonly connection: string | undefined;
      }
    | undefined,
): { readonly state: ObjectState; readonly retry: () => void } {
  const [settled, setSettled] = useState<Settled | undefined>(undefined);
  const [attempt, setAttempt] = useState(0);
  const key =
    target === undefined
      ? ""
      : `${target.kind}\n${target.guid}\n${target.connection ?? ""}\n${attempt}`;

  useEffect(() => {
    if (target === undefined) return;
    const controller = new AbortController();
    client
      .GET("/directory/objects/{kind}/{objectGuid}", {
        params: {
          path: { kind: target.kind, objectGuid: target.guid },
          ...(target.connection === undefined ? {} : { query: { connection: target.connection } }),
        },
        signal: controller.signal,
      })
      .then(({ data, error, response }): DirectoryObject => {
        if (!response.ok) throw new ApiError(problemOf(error, response), response.status);
        return readObject(data, response.headers.get("X-Trace-Id") ?? undefined);
      })
      .then(
        (object) => {
          if (!controller.signal.aborted) setSettled({ for: key, status: "done", object });
        },
        (error: unknown) => {
          if (!controller.signal.aborted) {
            setSettled({ for: key, status: "failed", failure: objectFailureOf(error) });
          }
        },
      );
    return () => controller.abort();
    // The key stands for the target's three fields and the attempt; listing them separately would only repeat it.
  }, [client, key]);

  const retry = useCallback(() => setAttempt((n) => n + 1), []);
  const state: ObjectState =
    target === undefined
      ? {
          status: "failed",
          failure: objectFailureOf(
            new ApiError({ type: "about:blank", title: "", status: 404 }, 404),
          ),
        }
      : settled !== undefined && settled.for === key
        ? settled
        : { status: "loading" };
  return { state, retry };
}
