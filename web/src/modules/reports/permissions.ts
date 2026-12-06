import { useEffect, useState } from "react";

import { type ApiClient, getPermissions } from "./api";

export const PERM_EXPORT = "reports.export";
export const PERM_SCHEDULE = "reports.schedule";
export const PERM_MANAGE_ALL = "reports.schedule.manage_all";

export type Permissions =
  | { readonly status: "loading" }
  /** The session could not be read: show the controls and let the API answer (it decides, not the UI). */
  | { readonly status: "unknown" }
  | { readonly status: "known"; readonly held: ReadonlySet<string> };

/** Whether a control may be offered. Display only: every write is authorised again by the API. */
export const mayDo = (p: Permissions, permission: string): boolean =>
  p.status === "unknown" || (p.status === "known" && p.held.has(permission));

/** The calling session's permissions (GET /auth/session), to hide what it may not do. */
export function usePermissions(client: ApiClient): Permissions {
  const [state, setState] = useState<Permissions>({ status: "loading" });
  useEffect(() => {
    const c = new AbortController();
    getPermissions(client, c.signal).then(
      (list) => !c.signal.aborted && setState({ status: "known", held: new Set(list) }),
      () => !c.signal.aborted && setState({ status: "unknown" }),
    );
    return () => c.abort();
  }, [client]);
  return state;
}
