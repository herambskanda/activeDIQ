// What the signed-in session may do, and the step-up it can be asked for. Shared by the screen
// modules. Display only: the API authorises every request itself.
import { useEffect, useState } from "react";

import { type createApiClient, unwrap } from "../api/client";

type Client = ReturnType<typeof createApiClient>;

export type Permissions =
  | { readonly status: "loading" }
  /** The session could not be read: show the controls and let the API answer (it decides, not the UI). */
  | { readonly status: "unknown" }
  | { readonly status: "known"; readonly held: ReadonlySet<string> };

/** Whether a control may be offered. Display only: every write is authorised again by the API. */
export const mayDo = (p: Permissions, permission: string): boolean =>
  p.status === "unknown" || (p.status === "known" && p.held.has(permission));

/** The calling session's permissions (GET /auth/session), to hide what it may not do. */
export function usePermissions(client: Client): Permissions {
  const [state, setState] = useState<Permissions>({ status: "loading" });
  useEffect(() => {
    const c = new AbortController();
    unwrap(client.GET("/auth/session", { signal: c.signal })).then(
      (info) => !c.signal.aborted && setState({ status: "known", held: new Set(info.permissions) }),
      () => !c.signal.aborted && setState({ status: "unknown" }),
    );
    return () => c.abort();
  }, [client]);
  return state;
}

/** Re-verifies the second factor of this console session (TOTP) so a step-up write can go through. */
export async function reverifyStepUp(client: Client, code: string): Promise<void> {
  await unwrap(client.POST("/auth/step-up", { body: { code } }));
}
