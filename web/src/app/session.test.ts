import { describe, expect, it } from "vitest";

import { setCsrfToken } from "../api/client";
import { signOut, type SessionClient } from "./session";

describe("signOut", () => {
  it("clears the CSRF value even when the logout POST rejects", async () => {
    setCsrfToken("csrf-1");
    const seen: (string | undefined)[] = [];
    const client = {
      POST: async () => {
        throw new Error("network");
      },
      GET: async () => {
        throw new Error("unused");
      },
    } as unknown as SessionClient;
    await expect(signOut(client)).rejects.toThrow("network");
    // a following mutation must carry no token
    const { csrfMiddleware } = await import("../api/client");
    const mw = csrfMiddleware();
    const req = new Request("http://localhost/x", { method: "POST" });
    await mw.onRequest?.({ request: req } as never);
    seen.push(req.headers.get("X-CSRF-Token") ?? undefined);
    expect(seen).toEqual([undefined]);
  });
});
