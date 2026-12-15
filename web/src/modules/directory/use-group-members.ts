import { useCallback, useEffect, useState } from "react";

import { ApiError, problemOf } from "../../api/client";
import type { components } from "../../api/schema.gen";
import { MalformedObjectError, type ObjectFailure, objectFailureOf } from "./object-model";
import type { ApiClient } from "./use-directory-search";

export type GroupMembers = components["schemas"]["GroupMembers"];
export type GroupMember = components["schemas"]["GroupMember"];
export type MembersView = components["schemas"]["GroupMembersView"];

interface Counts {
  readonly direct: number;
  readonly effective: number;
  /** A partial count is a lower bound: some members could not be counted. */
  readonly directPartial: boolean;
  readonly effectivePartial: boolean;
}

type Settled = { readonly for: string; readonly group: string } & (
  | { readonly status: "done"; readonly page: GroupMembers }
  | { readonly status: "failed"; readonly failure: ObjectFailure }
);

export type MembersState = { readonly counts: Counts | undefined } & (
  | { readonly status: "loading" }
  | { readonly status: "done"; readonly page: GroupMembers }
  | { readonly status: "failed"; readonly failure: ObjectFailure }
);

/** Checks the fields the tab cannot do without; anything less is a malformed answer, not a member list. */
function readMembers(data: unknown, traceId: string | undefined): GroupMembers {
  const g = data as Partial<GroupMembers> | null | undefined;
  const count = (v: unknown) => v === null || typeof v === "number";
  if (
    typeof g !== "object" ||
    g === null ||
    !count(g.directCount) ||
    !count(g.effectiveCount) ||
    !Array.isArray(g.items) ||
    !g.items.every(
      (m) =>
        typeof m === "object" &&
        m !== null &&
        typeof m.objectGuid === "string" &&
        typeof m.name === "string" &&
        Array.isArray(m.viaPath),
    )
  ) {
    throw new MalformedObjectError(traceId);
  }
  return g as GroupMembers;
}

/**
 * Reads one view of a group's members. `target` undefined requests nothing. Each request aborts the one before
 * it. `counts` are the last answered counts of this group, so the toggle keeps them while a view loads.
 */
export function useGroupMembers(
  client: ApiClient,
  target:
    | { readonly guid: string; readonly connection: string | undefined; readonly view: MembersView }
    | undefined,
): { readonly state: MembersState; readonly retry: () => void } {
  const [settled, setSettled] = useState<Settled | undefined>(undefined);
  const [attempt, setAttempt] = useState(0);
  const group = target === undefined ? "" : `${target.guid}\n${target.connection ?? ""}`;
  const key = target === undefined ? "" : `${group}\n${target.view}\n${attempt}`;

  useEffect(() => {
    if (target === undefined) return;
    const controller = new AbortController();
    client
      .GET("/directory/objects/groups/{objectGuid}/members", {
        params: {
          path: { objectGuid: target.guid },
          query: {
            view: target.view,
            ...(target.connection === undefined ? {} : { connection: target.connection }),
          },
        },
        signal: controller.signal,
      })
      .then(({ data, error, response }) => {
        if (!response.ok) throw new ApiError(problemOf(error, response), response.status);
        return readMembers(data, response.headers.get("X-Trace-Id") ?? undefined);
      })
      .then(
        (page) => {
          if (!controller.signal.aborted) setSettled({ for: key, group, status: "done", page });
        },
        (error: unknown) => {
          if (!controller.signal.aborted) {
            setSettled({ for: key, group, status: "failed", failure: objectFailureOf(error) });
          }
        },
      );
    return () => controller.abort();
    // The key stands for the target's fields and the attempt.
  }, [client, key]);

  const retry = useCallback(() => setAttempt((n) => n + 1), []);
  const last = settled?.group === group && settled.status === "done" ? settled.page : undefined;
  const counts =
    last === undefined || last.directCount === null || last.effectiveCount === null
      ? undefined
      : {
          direct: last.directCount,
          effective: last.effectiveCount,
          directPartial: last.directPartial === true,
          effectivePartial: last.effectivePartial === true,
        };
  const state: MembersState =
    settled !== undefined && settled.for === key
      ? { ...settled, counts }
      : { status: "loading", counts };
  return { state, retry };
}
