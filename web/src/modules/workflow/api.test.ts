import { describe, expect, it } from "vitest";

import { createApiClient } from "../../api/client";
import { createWorkflowApi, toWorkflowError } from "./api";
import { ApiError } from "../../api/client";
import { WorkflowError } from "./types";

type Seen = { method: string; url: string; headers: Headers; body: string };

function clientAnswering(status: number, body: unknown, seen: Seen[] = []) {
  const client = createApiClient({
    baseUrl: "http://test.invalid/v1",
    fetch: async (request) => {
      seen.push({
        method: request.method,
        url: request.url,
        headers: request.headers,
        body: await request.text(),
      });
      return new Response(status === 204 ? null : JSON.stringify(body), {
        status,
        headers: { "content-type": status < 400 ? "application/json" : "application/problem+json" },
      });
    },
  });
  return { api: createWorkflowApi(client), seen };
}

const problem = (status: number, code?: string, traceId = "t-1") =>
  new ApiError(
    {
      type: "about:blank",
      title: "x",
      status,
      traceId,
      ...(code === undefined ? {} : { errors: [{ code, detail: "d", in: "body", pointer: "/" }] }),
    },
    status,
  );

describe("toWorkflowError", () => {
  it.each([
    [403, "step_up_required", "step_up_required"],
    [409, "plan_changed", "plan_changed"],
    [403, "not_approver", "not_approver"],
    [403, "self_approval", "self_approval"],
    [403, "assignee_changed", "assignee_changed"],
    [404, "feature_disabled", "workflows_off"],
    [404, undefined, "not_found"],
    [403, undefined, "forbidden"],
    [409, undefined, "conflict"],
    [500, undefined, "failed"],
  ] as const)("%i %s becomes %s and keeps the trace", (status, code, kind) => {
    const e = toWorkflowError(problem(status, code));
    expect(e.kind).toBe(kind);
    expect(e.traceId).toBe("t-1");
    expect(e.detail).toBe("x");
  });
  it("treats a network failure as unavailable", () => {
    expect(toWorkflowError(new TypeError("fetch failed")).kind).toBe("unavailable");
  });
});

describe("createWorkflowApi", () => {
  it("lists a box with only the filters that are set", async () => {
    const { api, seen } = clientAnswering(200, { items: [], nextCursor: null });
    await api.listRequests(
      {
        box: "mine",
        state: "rejected",
        priority: "",
        kind: "",
        q: "",
        sort: "-submitted",
        limit: 25,
        cursor: "",
      },
      new AbortController().signal,
    );
    const url = new URL(seen[0]?.url ?? "");
    expect(url.pathname.endsWith("/requests")).toBe(true);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      box: "mine",
      state: "rejected",
      sort: "-submitted",
      limit: "25",
    });
  });

  it("approves bound to the plan hash with an idempotency key, comment only when given", async () => {
    const { api, seen } = clientAnswering(200, {});
    await api.approve("r1", "hash-1", "");
    await api.approve("r1", "hash-1", "ok");
    expect(seen[0]?.url).toContain("/requests/r1/approve");
    expect(JSON.parse(seen[0]?.body ?? "")).toEqual({ planHash: "hash-1" });
    expect(JSON.parse(seen[1]?.body ?? "")).toEqual({ planHash: "hash-1", comment: "ok" });
    expect(seen[0]?.headers.get("Idempotency-Key")).toMatch(/^[A-Za-z0-9._~-]{8,128}$/);
    expect(seen[0]?.headers.get("Idempotency-Key")).not.toBe(
      seen[1]?.headers.get("Idempotency-Key"),
    );
  });

  it("rejects with the reason", async () => {
    const { api, seen } = clientAnswering(200, {});
    await api.reject("r1", "hash-1", "Wrong OU");
    expect(JSON.parse(seen[0]?.body ?? "")).toEqual({ planHash: "hash-1", reason: "Wrong OU" });
  });

  it("turns a refused decision into its kind", async () => {
    const { api } = clientAnswering(409, {
      type: "t",
      title: "x",
      status: 409,
      errors: [{ code: "plan_changed", detail: "d", in: "body", pointer: "/" }],
    });
    await expect(api.approve("r1", "h", "")).rejects.toMatchObject({ kind: "plan_changed" });
  });

  it("re-verifies the second factor: 204 passes, 403 is a wrong code", async () => {
    const ok = clientAnswering(204, null);
    await expect(ok.api.confirmStepUp("123456")).resolves.toBeUndefined();
    expect(JSON.parse(ok.seen[0]?.body ?? "")).toEqual({ code: "123456" });
    const bad = clientAnswering(403, { type: "t", title: "x", status: 403 });
    await expect(bad.api.confirmStepUp("000000")).rejects.toEqual(
      new WorkflowError("invalid_code"),
    );
  });

  it("resubmits and acknowledges through their own routes", async () => {
    const { api, seen } = clientAnswering(200, {});
    await api.resubmit("r1");
    await api.acknowledgeAlert("r1");
    expect(seen.map((s) => new URL(s.url).pathname)).toEqual([
      "/v1/requests/r1/resubmit",
      "/v1/requests/r1/alert/acknowledge",
    ]);
    expect(seen[0]?.headers.get("Idempotency-Key")).not.toBeNull();
  });

  it("reads and writes the alert settings on their own route", async () => {
    const { api, seen } = clientAnswering(200, {});
    await api.getAlertSettings();
    await api.setAlertSettings({ alertsEnabled: true, notifyAdmins: true, emailEnabled: false });
    expect(seen.map((s) => `${s.method} ${new URL(s.url).pathname}`)).toEqual([
      "GET /v1/workflow/alert-settings",
      "PUT /v1/workflow/alert-settings",
    ]);
  });

  it("withdraws and retries through their own routes", async () => {
    const { api, seen } = clientAnswering(200, {});
    await api.withdraw("r1");
    await api.retryFailed("r1");
    expect(seen.map((s) => new URL(s.url).pathname)).toEqual([
      "/v1/requests/r1/withdraw",
      "/v1/requests/r1/retry-failed-items",
    ]);
    expect(seen[1]?.headers.get("Idempotency-Key")).not.toBeNull();
  });
});
