// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { WorkflowApiProvider } from "./api-context";
import { formatQuery, parseQuery } from "./query";
import { RequestsPage } from "./requests-page";
import type { RequestPage, RequestSummary, WorkflowApi } from "./types";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// Fixtures live in tests only. Requester and date-range filters are not in the contract
// (listRequests takes box, kind, priority, q, sort, state, cursor, limit), so none is tested or rendered.
const row = (n: number): RequestSummary => ({
  requestId: `id-${n}`,
  number: n,
  actionId: "ad.user.create",
  state: "in_approval",
  priority: "normal",
  linkedOperationId: `op-${n}`,
  actionName: `Create ${n} users`,
  itemCount: 2,
  requester: { accountId: "a1", displayName: "Priya Raman" },
  stage: { index: 1, name: "Finance", kind: "approval" },
  assignees: [],
  submittedAt: "2026-12-10T03:44:00Z",
  dueAt: null,
  planValidUntil: null,
  canDecide: false,
  canWithdraw: false,
  canResubmit: false,
  canRetryFailedItems: false,
});
const page = (n: number, nextCursor: string | null): RequestPage => ({
  items: [row(n)],
  nextCursor,
  total: 60,
  kinds: [],
});

let host: HTMLElement;
let root: Root;
beforeEach(() => {
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});
afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
});

function api(listRequests: WorkflowApi["listRequests"]): WorkflowApi {
  return {
    getSettings: vi.fn(async () => ({ enabled: true })),
    getAlertSettings: vi.fn(async () => ({
      alertsEnabled: true,
      notifyAdmins: true,
      emailEnabled: true,
    })),
    getCounts: vi.fn(async () => ({ toApprove: 0, mine: 0 })),
    listRequests,
  } as unknown as WorkflowApi;
}
const flush = async () => {
  for (let i = 0; i < 5; i++) await act(async () => Promise.resolve());
};

describe("list filters in the address bar", () => {
  it("round-trips state, search and cursor", () => {
    const q = parseQuery(new URLSearchParams("box=all&state=closed&q=R-01&cursor=c2"));
    expect(q).toMatchObject({ box: "all", state: "closed", q: "R-01", cursor: "c2" });
    expect(formatQuery(q)).toBe("?box=all&state=closed&q=R-01&cursor=c2");
  });
});

describe("Requests list paging and filters", () => {
  it("sends state and search from the URL and follows nextCursor to the next page", async () => {
    const list = vi.fn(async (q: { cursor: string }) =>
      q.cursor === "" ? page(1, "c2") : page(2, null),
    );
    window.history.replaceState(null, "", "/requests?box=mine&state=closed&q=users");
    await act(async () =>
      root.render(
        <WorkflowApiProvider api={api(list as unknown as WorkflowApi["listRequests"])}>
          <RequestsPage />
        </WorkflowApiProvider>,
      ),
    );
    await flush();
    expect(list.mock.calls[0]?.[0]).toMatchObject({ box: "mine", state: "closed", q: "users" });
    const next = [...host.querySelectorAll("button")].find((b) => b.textContent === "Next page");
    expect(next).toBeDefined();
    await act(async () => next?.click());
    await flush();
    expect(list.mock.calls.at(-1)?.[0]).toMatchObject({
      state: "closed",
      q: "users",
      cursor: "c2",
    });
    expect(host.textContent).toContain("Create 2 users");
    expect(window.location.search).toContain("cursor=c2");
  });
});
