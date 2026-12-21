// @vitest-environment jsdom
import axe from "axe-core";
import { act, type ReactElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { collectContributions } from "../../app/modules";
import { workflowModule } from ".";
import { WorkflowApiProvider } from "./api-context";
import { AlertSettingsPage } from "./alert-settings";
import { NeedsYouCard } from "./needs-you";
import { RequestPage } from "./request-page";
import { RequestsPage, SEARCH_DEBOUNCE_MS } from "./requests-page";
import {
  type RequestCounts,
  type RequestDetail,
  type RequestPage as RequestPageData,
  type RequestSummary,
  WorkflowError,
  type WorkflowApi,
  type WorkflowSettings,
} from "./types";
import { formatQuery, parseQuery } from "./query";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// Fixtures live in tests only (CLAUDE.md rule 6). They follow the generated contract.
const summary = (n: number, over: Partial<RequestSummary> = {}): RequestSummary => ({
  requestId: `id-${n}`,
  number: n,
  actionId: "ad.user.create",
  state: "in_approval",
  priority: "normal",
  linkedOperationId: `op-${n}`,
  actionName: `Create ${n} users`,
  itemCount: 20,
  requester: { accountId: "acc-1", displayName: "Priya Raman" },
  stage: { index: 1, name: "Finance approval", kind: "approval" },
  assignees: [{ accountId: "acc-2", displayName: "Marcus Bell" }],
  submittedAt: "2026-12-10T03:44:00Z",
  dueAt: null,
  planValidUntil: "2026-12-14T03:44:00Z",
  canDecide: false,
  canWithdraw: false,
  canResubmit: false,
  canRetryFailedItems: false,
  ...over,
});
const page = (items: RequestSummary[], over: Partial<RequestPageData> = {}): RequestPageData => ({
  items,
  nextCursor: null,
  total: items.length,
  kinds: [],
  ...over,
});
const counts = (over: Partial<RequestCounts> = {}): RequestCounts => ({
  toApprove: 2,
  mine: 0,
  ...over,
});
const detail = (
  over: Partial<RequestDetail> = {},
  request: Partial<RequestSummary> = {},
): RequestDetail => ({
  request: summary(1, {
    actionName: "Create users (bulk)",
    canDecide: true,
    ...request,
  }),
  planHash: "hash-1",
  planCounts: [{ effect: "create", count: 18 }],
  irreversibleCount: 0,
  blockedCount: 2,
  definitionName: "Finance approval",
  definitionVersion: 3,
  previousRequestId: null,
  externalTicket: null,
  decisions: [],
  ...over,
});

type Fake = WorkflowApi & Record<keyof WorkflowApi, ReturnType<typeof vi.fn>>;

function fakeApi(over: Partial<WorkflowApi> = {}): Fake {
  const base = {
    getSettings: vi.fn(async (): Promise<WorkflowSettings> => ({ enabled: true })),
    getAlertSettings: vi.fn(async () => ({
      alertsEnabled: true,
      notifyAdmins: true,
      emailEnabled: true,
    })),
    setAlertSettings: vi.fn(async (b: Record<string, boolean>) => ({ ...b })),
    getCounts: vi.fn(async () => counts()),
    listRequests: vi.fn(async () => page([summary(112), summary(111, { state: "closed" })])),
    getRequest: vi.fn(async () => detail()),
    listItems: vi.fn(async () => ({
      items: [
        {
          index: 0,
          effect: "create" as const,
          irreversible: false,
          blocked: false,
          blockedReason: null,
          targetName: "Amara Nwosu",
          targetObjectGuid: null,
          connectionId: null,
          userPrincipalName: null,
          container: null,
        },
        {
          index: 1,
          effect: "create" as const,
          irreversible: false,
          blocked: true,
          blockedReason: "The logon name is taken.",
          targetName: "Bjorn Akesson",
          targetObjectGuid: null,
          connectionId: null,
          userPrincipalName: null,
          container: null,
        },
      ],
      nextCursor: "c2",
    })),
    approve: vi.fn(async () => detail()),
    reject: vi.fn(async () => detail()),
    confirmStepUp: vi.fn(async () => undefined),
    withdraw: vi.fn(async () => detail()),
    retryFailed: vi.fn(async () => detail({}, { requestId: "id-new" })),
    resubmit: vi.fn(async () => detail({}, { requestId: "id-again" })),
    acknowledgeAlert: vi.fn(async () => ({
      class: "item_failed" as const,
      raisedAt: "2026-12-11T08:00:00Z",
      acknowledged: true,
    })),
    ...over,
  };
  return base as unknown as Fake;
}

let host: HTMLElement;
let root: Root;
const flush = async () => {
  for (let i = 0; i < 5; i++) await act(async () => Promise.resolve());
};
async function show(el: ReactElement, api: WorkflowApi, at: string) {
  window.history.replaceState(null, "", at);
  await act(async () => {
    root.render(<WorkflowApiProvider api={api}>{el}</WorkflowApiProvider>);
  });
  await flush();
}
const text = () => host.textContent ?? "";
const button = (name: string | RegExp) =>
  [...host.querySelectorAll("button")].find((b) =>
    typeof name === "string" ? b.textContent === name : name.test(b.textContent ?? ""),
  ) as HTMLButtonElement | undefined;
async function click(el: Element | undefined) {
  expect(el).toBeDefined();
  await act(async () => (el as HTMLElement).click());
  await flush();
}
async function type(el: HTMLInputElement | HTMLTextAreaElement, value: string) {
  const proto =
    el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  await act(async () => {
    Object.getOwnPropertyDescriptor(proto, "value")?.set?.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

beforeEach(() => {
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});
afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  vi.useRealTimers();
});

describe("query in the address bar", () => {
  it("round-trips and drops defaults", () => {
    const q = parseQuery(
      new URLSearchParams("box=all&state=in_approval&priority=high&size=50&cursor=abc"),
    );
    expect(q).toMatchObject({
      box: "all",
      state: "in_approval",
      priority: "high",
      kind: "",
      sort: "-submitted",
      limit: 50,
      cursor: "abc",
    });
    expect(formatQuery(parseQuery(new URLSearchParams("")))).toBe("");
    expect(formatQuery(q)).toBe("?box=all&state=in_approval&priority=high&size=50&cursor=abc");
  });
  it("falls back on unknown values", () => {
    expect(parseQuery(new URLSearchParams("box=x&state=y&size=7"))).toMatchObject({
      box: "to-approve",
      state: "",
      limit: 25,
    });
  });
});

describe("Requests list", () => {
  it("shows rows, counts and a link per request, and asks the server for the box", async () => {
    const api = fakeApi();
    await show(<RequestsPage />, api, "/requests");
    expect(text()).toContain("Create 112 users");
    expect(text()).toContain("Waiting for approval");
    expect(text()).toContain("Closed");
    expect(text()).toContain("Priya Raman");
    expect(text()).toContain("To approve (2)");
    expect(text()).toContain("2 requests are waiting for you");
    expect(host.querySelector('a[href="/requests/id-112"]')).not.toBeNull();
    expect(api.listRequests.mock.calls[0]?.[0]).toMatchObject({ box: "to-approve", limit: 25 });
    expect(text()).not.toContain("All (");
  });

  it("says in the row how a closed request ended", async () => {
    const rows = [
      summary(3, { state: "closed", outcome: "completed" }),
      summary(2, { state: "closed", outcome: "partial" }),
      summary(1, { state: "closed", outcome: "failed" }),
    ];
    await show(
      <RequestsPage />,
      fakeApi({ listRequests: vi.fn(async () => page(rows)) }),
      "/requests",
    );
    const cells = [...host.querySelectorAll("tbody tr")].map((r) => r.textContent);
    expect(cells[0]).toContain("Completed");
    expect(cells[1]).toContain("Partly failed");
    expect(cells[2]).toContain("Failed");
  });

  it("shows the All box only when the server sent its count", async () => {
    const api = fakeApi({ getCounts: vi.fn(async () => counts({ all: 5 })) });
    await show(<RequestsPage />, api, "/requests?box=all");
    expect(text()).toContain("All (5)");
    expect(api.listRequests).toHaveBeenCalledWith(
      expect.objectContaining({ box: "all" }),
      expect.anything(),
    );
  });

  it("shows a loading skeleton while the list loads", async () => {
    const api = fakeApi({
      listRequests: vi.fn(() => new Promise<RequestPageData>(() => undefined)),
    });
    await show(<RequestsPage />, api, "/requests");
    expect(host.querySelector('[role="status"][aria-label="Loading requests"]')).not.toBeNull();
  });

  it("shows the empty state per box", async () => {
    const api = fakeApi({
      listRequests: vi.fn(async () => page([])),
      getCounts: vi.fn(async () => counts({ toApprove: 0, all: 0 })),
    });
    await show(<RequestsPage />, api, "/requests");
    expect(text()).toContain("Nothing is waiting for you");
    await show(<RequestsPage />, api, "/requests?box=mine");
    expect(text()).toContain("No requests");
    await show(<RequestsPage />, api, "/requests?box=all");
    expect(text()).toContain("No requests yet");
  });

  it("explains an error and retries", async () => {
    const fail = vi.fn().mockRejectedValueOnce(new WorkflowError("failed", "4f1c9a2e"));
    fail.mockResolvedValue(page([summary(1)]));
    await show(<RequestsPage />, fakeApi({ listRequests: fail }), "/requests");
    expect(text()).toContain("Couldn't load requests");
    expect(text()).toContain("Trace 4f1c9a2e");
    expect(host.querySelector('[role="alert"]')).not.toBeNull();
    await click(button("Try again"));
    expect(text()).toContain("Create 1 users");
  });

  it("shows a permission-denied panel when the server refuses the box", async () => {
    const api = fakeApi({
      listRequests: vi.fn().mockRejectedValue(new WorkflowError("forbidden")),
    });
    await show(<RequestsPage />, api, "/requests?box=all");
    expect(text()).toContain("You cannot open this request");
  });

  it("shows the off state when the server answers feature_disabled", async () => {
    const api = fakeApi({
      listRequests: vi.fn().mockRejectedValue(new WorkflowError("workflows_off")),
      getCounts: vi.fn().mockRejectedValue(new WorkflowError("workflows_off")),
      getSettings: vi.fn().mockRejectedValue(new WorkflowError("forbidden")),
    });
    await show(<RequestsPage />, api, "/requests");
    expect(text()).toContain("Approval workflows are off");
    expect(host.querySelector('[role="tablist"]')).toBeNull();
  });

  it("shows the off state and the settings-change banner for an administrator", async () => {
    const api = fakeApi({
      getSettings: vi.fn(async (): Promise<WorkflowSettings> => ({
        enabled: false,
        lastChange: {
          direction: "off",
          at: new Date().toISOString(),
          actorAccountId: "acc-9",
          actorDisplayName: "Tomasz W",
          drainedCount: 3,
        },
      })),
    });
    await show(<RequestsPage />, api, "/requests");
    expect(text()).toContain("Approval workflows are off");
    expect(text()).toContain("Approval workflows were turned off");
    expect(text()).toContain("Tomasz W");
    expect(text()).toContain("3 open requests were closed");
    expect(host.querySelector('[role="tablist"]')).toBeNull();
  });

  it("drops the settings-change banner after 14 days", async () => {
    const api = fakeApi({
      getSettings: vi.fn(async (): Promise<WorkflowSettings> => ({
        enabled: true,
        lastChange: {
          direction: "on",
          at: "2020-01-01T00:00:00Z",
          actorAccountId: "acc-9",
          actorDisplayName: "Tomasz W",
          drainedCount: 0,
        },
      })),
    });
    await show(<RequestsPage />, api, "/requests");
    expect(text()).not.toContain("Approval workflows were turned on");
  });

  it("puts filters and the page cursor in the URL and clears them", async () => {
    const api = fakeApi({
      listRequests: vi.fn(async (q) =>
        q.state === "rejected"
          ? page([])
          : page([summary(1)], { nextCursor: q.cursor === "" ? "c2" : null }),
      ),
    });
    await show(<RequestsPage />, api, "/requests");
    await click(button("Next page"));
    expect(window.location.search).toBe("?cursor=c2");
    expect(api.listRequests).toHaveBeenLastCalledWith(
      expect.objectContaining({ cursor: "c2" }),
      expect.anything(),
    );
    await click(button("First page"));
    expect(window.location.search).toBe("");
    const state = [...host.querySelectorAll("select")].find((x) =>
      (x.getAttribute("aria-label") ?? x.labels?.[0]?.textContent ?? "").includes("Status"),
    ) as HTMLSelectElement;
    expect(state).toBeDefined();
    await act(async () => {
      state.value = "rejected";
      state.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await flush();
    expect(window.location.search).toBe("?state=rejected");
    expect(api.listRequests).toHaveBeenLastCalledWith(
      expect.objectContaining({ state: "rejected" }),
      expect.anything(),
    );
    expect(text()).toContain("No requests match");
    await click(button("Clear filters"));
    expect(window.location.search).toBe("");
    expect(text()).toContain("Create 1 users");
  });
});

describe("Requests list: number, sort, search, kind", () => {
  const kinds = [{ actionId: "ad.user.create", actionName: "Create user" }];
  const listing = () =>
    fakeApi({ listRequests: vi.fn(async () => page([summary(112)], { total: 41, kinds })) });
  const header = (name: string) =>
    [...host.querySelectorAll("th")].find((h) => h.textContent?.startsWith(name));

  it("shows the number as the link and the server's total", async () => {
    await show(<RequestsPage />, listing(), "/requests");
    expect(host.querySelector('a[href="/requests/id-112"]')?.textContent).toBe("R-0112");
    expect(text()).toContain("1 on this page, 41 requests in all");
  });

  it("sorts by a header, flips on the second activation, and asks the server", async () => {
    const api = listing();
    await show(<RequestsPage />, api, "/requests");
    await click(header("Request number"));
    expect(window.location.search).toBe("?sort=number");
    await click(header("Request number"));
    expect(api.listRequests.mock.lastCall?.[0]).toMatchObject({ sort: "-number" });
    await click(header("Raised") ?? header("Submitted"));
    expect(window.location.search).toBe("");
  });

  it("searches after a pause and filters by a kind the server listed", async () => {
    const api = listing();
    await show(<RequestsPage />, api, "/requests");
    const box = host.querySelector('input[type="search"]') as HTMLInputElement;
    await type(box, " R-0112 ");
    await act(async () => new Promise((r) => setTimeout(r, SEARCH_DEBOUNCE_MS + 50)));
    await flush();
    expect(api.listRequests.mock.lastCall?.[0]).toMatchObject({ q: "R-0112" });
    expect(host.querySelector('input[type="search"]')).toBe(box);
    const select = [...host.querySelectorAll("select")].find((s) =>
      s.textContent?.includes("Any kind"),
    ) as HTMLSelectElement;
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set?.call(
        select,
        "ad.user.create",
      );
      select.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await flush();
    expect(api.listRequests.mock.lastCall?.[0]).toMatchObject({
      kind: "ad.user.create",
      q: "R-0112",
    });
  });
});

describe("Request page: number, kind and item columns", () => {
  const headers = () => [...host.querySelectorAll("th[scope=col]")].map((h) => h.textContent);

  it("names the request by its number and shows its kind", async () => {
    await show(<RequestPage />, fakeApi(), "/requests/id-1");
    expect(host.querySelector(".diq-breadcrumb [aria-current=page]")?.textContent).toBe("R-0001");
    expect(text()).toContain("R-0001 · raised");
    expect(text()).toContain("Kind");
  });

  it("leaves out UPN and container when the plan has neither", async () => {
    await show(<RequestPage />, fakeApi(), "/requests/id-1");
    expect(headers()).toEqual(["Target", "Effect", "Note"]);
  });

  it("shows UPN and container when any row has one", async () => {
    const api = fakeApi({
      listItems: vi.fn(async () => ({
        items: [
          {
            index: 0,
            effect: "create" as const,
            irreversible: false,
            blocked: false,
            blockedReason: null,
            targetName: "Amara Nwosu",
            targetObjectGuid: null,
            connectionId: null,
            userPrincipalName: "anwosu@example.test",
            container: "OU=Treasury,DC=example,DC=test",
          },
        ],
        nextCursor: null,
      })),
    });
    await show(<RequestPage />, api, "/requests/id-1");
    expect(headers()).toEqual(["Target", "UPN", "Container", "Effect", "Note"]);
    expect(text()).toContain("OU=Treasury,DC=example,DC=test");
  });
});

describe("Request page", () => {
  const at = "/requests/id-1";

  it("shows the plan, items, why and timeline from the API", async () => {
    const api = fakeApi({
      getRequest: vi.fn(async () =>
        detail({
          decisions: [
            {
              decision: "pass",
              stageIndex: 1,
              decider: { accountId: "acc-3", displayName: "Ines Ortega" },
              decidedAt: "2026-12-10T04:00:00Z",
              planHash: "hash-1",
              comment: "Checked the list.",
            },
          ],
        }),
      ),
    });
    await show(<RequestPage />, api, at);
    expect(api.getRequest).toHaveBeenCalledWith("id-1", expect.anything());
    expect(text()).toContain("Create users (bulk)");
    expect(text()).toContain("Creates");
    expect(text()).toContain("2 changes cannot run and will be skipped.");
    expect(text()).toContain("Amara Nwosu");
    expect(text()).toContain("The logon name is taken.");
    expect(text()).toContain("Items (20)");
    expect(text()).toContain("Plan valid until");
    expect(text()).toContain("Marcus Bell");
    expect(text()).toContain("Finance approval v3");
    expect(text()).toContain("Submitted by Priya Raman");
    expect(text()).toContain("Passed on by Ines Ortega");
    expect(text()).toContain("Checked the list.");
    expect(text()).toContain("op-1");
    expect(button("Approve request")).toBeDefined();
  });

  it("offers no decision controls unless the server says the viewer can decide", async () => {
    const api = fakeApi({
      getRequest: vi.fn(async () => detail({}, { canDecide: false })),
    });
    await show(<RequestPage />, api, at);
    expect(button(/Approve/)).toBeUndefined();
    expect(button("Reject request")).toBeUndefined();
    expect(button("Withdraw request")).toBeUndefined();
  });

  it("approves without a comment and sends the plan hash", async () => {
    const api = fakeApi();
    await show(<RequestPage />, api, at);
    await click(button("Approve request"));
    expect(api.approve).toHaveBeenCalledWith("id-1", "hash-1", "");
    expect(api.getRequest.mock.calls.length).toBeGreaterThan(1);
  });

  it("requires a reason to reject, next to the field", async () => {
    const api = fakeApi();
    await show(<RequestPage />, api, at);
    await click(button("Reject request"));
    expect(api.reject).not.toHaveBeenCalled();
    expect(text()).toContain("Enter a reason before you reject.");
    const box = host.querySelector("textarea") as HTMLTextAreaElement;
    expect(box.getAttribute("aria-invalid")).toBe("true");
    expect(document.activeElement).toBe(box);
    await type(box, "Wrong OU");
    await click(button("Reject request"));
    expect(api.reject).toHaveBeenCalledWith("id-1", "hash-1", "Wrong OU");
  });

  it("asks for an authenticator code inline when the server wants step-up, then confirms", async () => {
    const approve = vi.fn().mockRejectedValueOnce(new WorkflowError("step_up_required"));
    approve.mockResolvedValue(detail());
    const api = fakeApi({ approve });
    await show(<RequestPage />, api, at);
    await click(button("Approve request"));
    const code = host.querySelector('input[autocomplete="one-time-code"]') as HTMLInputElement;
    expect(code).not.toBeNull();
    expect(code.getAttribute("type")).not.toBe("password");
    expect(text()).toContain("6-digit code");
    await type(code, "12");
    await click(button("Confirm and approve"));
    expect(text()).toContain("Enter the 6-digit code.");
    expect(api.confirmStepUp).not.toHaveBeenCalled();
    await type(code, "123456");
    await click(button("Confirm and approve"));
    expect(api.confirmStepUp).toHaveBeenCalledWith("123456");
    expect(approve).toHaveBeenCalledTimes(2);
    expect(host.querySelector('input[autocomplete="one-time-code"]')).toBeNull();
  });

  it("keeps the code field and says so when the code is wrong; Cancel returns", async () => {
    const approve = vi.fn().mockRejectedValueOnce(new WorkflowError("step_up_required"));
    const api = fakeApi({
      approve,
      confirmStepUp: vi.fn().mockRejectedValue(new WorkflowError("invalid_code")),
    });
    await show(<RequestPage />, api, at);
    await click(button("Approve request"));
    await type(
      host.querySelector('input[autocomplete="one-time-code"]') as HTMLInputElement,
      "000000",
    );
    await click(button("Confirm and approve"));
    expect(text()).toContain("That code was not accepted");
    await click(button("Cancel"));
    expect(button("Approve request")).toBeDefined();
  });

  it("reloads the new plan and keeps the reason when the plan changed", async () => {
    const approve = vi.fn().mockRejectedValue(new WorkflowError("plan_changed"));
    const api = fakeApi({ approve });
    await show(<RequestPage />, api, at);
    await type(host.querySelector("textarea") as HTMLTextAreaElement, "Looks right");
    await click(button("Approve request"));
    expect(text()).toContain("The plan changed while you were reading it");
    expect((host.querySelector("textarea") as HTMLTextAreaElement).value).toBe("Looks right");
    expect(api.getRequest.mock.calls.length).toBeGreaterThan(1);
  });

  const planRows = (name: string, nextCursor: string | null = null) => ({
    items: [
      {
        index: 0,
        effect: "create" as const,
        irreversible: false,
        blocked: false,
        blockedReason: null,
        targetName: name,
        targetObjectGuid: null,
        connectionId: null,
        userPrincipalName: null,
        container: null,
      },
    ],
    nextCursor,
  });
  const approveButton = () => button("Approve request") as HTMLButtonElement;

  it("shows the new rows before Approve can send the new plan hash", async () => {
    let answer: (v: ReturnType<typeof planRows>) => void = () => undefined;
    const getRequest = vi
      .fn()
      .mockResolvedValueOnce(detail())
      .mockResolvedValue(detail({ planHash: "hash-2" }));
    const listItems = vi
      .fn()
      .mockResolvedValueOnce(planRows("PLAN-1-row", "c2"))
      .mockResolvedValueOnce(planRows("PLAN-1-row-page-2"))
      .mockImplementation(
        () => new Promise<ReturnType<typeof planRows>>((resolve) => (answer = resolve)),
      );
    const approve = vi.fn().mockRejectedValueOnce(new WorkflowError("plan_changed"));
    approve.mockResolvedValue(detail());
    await show(<RequestPage />, fakeApi({ getRequest, listItems, approve }), at);
    await click(button("Next page"));
    await click(approveButton());

    expect(text()).toContain("The plan changed while you were reading it");
    expect(text()).not.toContain("PLAN-1-row");
    expect(window.location.search).toBe("");
    expect(listItems).toHaveBeenLastCalledWith("id-1", "", expect.anything());
    expect(approveButton().disabled).toBe(true);
    await click(approveButton());
    expect(approve).toHaveBeenCalledTimes(1);

    await act(async () => answer(planRows("PLAN-2-row")));
    await flush();
    expect(text()).toContain("PLAN-2-row");
    expect(approveButton().disabled).toBe(false);
    await click(approveButton());
    expect(approve).toHaveBeenLastCalledWith("id-1", "hash-2", "");
  });

  it("says so when a polled plan differs, and drops the pending code", async () => {
    vi.useFakeTimers();
    const state = { state: "awaiting_run" as const };
    const getRequest = vi
      .fn()
      .mockResolvedValueOnce(detail({}, state))
      .mockResolvedValue(detail({ planHash: "hash-2" }, state));
    const listItems = vi
      .fn()
      .mockResolvedValueOnce(planRows("PLAN-1-row"))
      .mockResolvedValue(planRows("PLAN-2-row"));
    const approve = vi.fn().mockRejectedValue(new WorkflowError("step_up_required"));
    await show(<RequestPage />, fakeApi({ getRequest, listItems, approve }), at);
    await click(approveButton());
    expect(host.querySelector('input[autocomplete="one-time-code"]')).not.toBeNull();
    await act(async () => {
      vi.advanceTimersByTime(3100);
    });
    await flush();
    expect(text()).toContain("The plan changed while you were reading it");
    expect(text()).toContain("PLAN-2-row");
    expect(host.querySelector('input[autocomplete="one-time-code"]')).toBeNull();
    expect(approve).toHaveBeenCalledTimes(1);
  });

  it("keeps the page and the typed reason when a poll fails", async () => {
    vi.useFakeTimers();
    const state = { state: "awaiting_run" as const };
    const getRequest = vi
      .fn()
      .mockResolvedValueOnce(detail({}, state))
      .mockRejectedValue(new WorkflowError("failed"));
    await show(<RequestPage />, fakeApi({ getRequest }), at);
    expect(text()).toContain("Approved, waiting to be run");
    expect(text()).not.toContain("Approved, running");
    await act(async () => {
      vi.advanceTimersByTime(3100);
    });
    await flush();
    expect(text()).toContain("Showing the last answer");
    expect(button("Approve request")).not.toBeNull();
  });

  it.each([
    ["conflict", "The server refused your decision"],
    ["not_approver", "You are no longer an approver"],
    ["self_approval", "You cannot approve your own request"],
    ["assignee_changed", "The approvers of this request changed"],
    ["workflows_off", "Approval workflows were turned off"],
  ] as const)("explains a refused decision: %s", async (kind, words) => {
    const approve = vi.fn().mockRejectedValue(new WorkflowError(kind));
    await show(<RequestPage />, fakeApi({ approve }), at);
    await click(button("Approve request"));
    expect(text()).toContain(words);
  });

  it("keeps the form and reports an unexpected failure", async () => {
    const approve = vi.fn().mockRejectedValue(new WorkflowError("failed"));
    await show(<RequestPage />, fakeApi({ approve }), at);
    await click(button("Approve request"));
    expect(text()).toContain("Your decision was not recorded");
    expect(button("Approve request")).toBeDefined();
  });

  it.each([
    ["conflict", "the request is not awaiting this decision; reload it"],
    ["failed", "running an approved request is not built"],
    ["forbidden", "you may not approve every item of this request"],
  ] as const)("shows the server's words for a %s refusal and re-reads", async (kind, words) => {
    const approve = vi.fn().mockRejectedValue(new WorkflowError(kind, "9f3c", words));
    const api = fakeApi({ approve });
    await show(<RequestPage />, api, at);
    await click(button("Approve request"));
    expect(text()).toContain("The server refused your decision");
    expect(text()).toContain(words);
    expect(text()).toContain("Trace 9f3c");
    expect(text()).not.toContain("Your decision was not recorded");
    expect(api.getRequest.mock.calls.length).toBeGreaterThan(1);
  });

  it("withdraws after a confirmation that names the effect, focus on the safe choice", async () => {
    const api = fakeApi({
      getRequest: vi.fn(async () => detail({}, { canDecide: false, canWithdraw: true })),
    });
    await show(<RequestPage />, api, at);
    expect(text()).toContain("Nothing runs until an approver decides.");
    await click(button("Withdraw request"));
    expect(text()).toContain("Withdraw this request?");
    expect(api.withdraw).not.toHaveBeenCalled();
    await click(button("Keep request"));
    expect(text()).not.toContain("Withdraw this request?");
    await click(button("Withdraw request"));
    const confirm = [...host.querySelectorAll("button")].filter(
      (b) => b.textContent === "Withdraw request",
    );
    await click(confirm[0]);
    expect(api.withdraw).toHaveBeenCalledWith("id-1");
  });

  it("shows a partial failure and retries only the failed changes, then opens the new request", async () => {
    const api = fakeApi({
      getRequest: vi.fn(async () =>
        detail(
          { outcome: "partial" },
          { state: "closed", canDecide: false, canRetryFailedItems: true },
        ),
      ),
    });
    await show(<RequestPage />, api, at);
    expect(text()).toContain("Partly failed");
    expect(text()).not.toContain("Plan valid until");
    await click(button("Retry failed changes"));
    expect(api.retryFailed).toHaveBeenCalledWith("id-1");
    expect(window.location.pathname).toBe("/requests/id-new");
  });

  it("shows a failed request in words and a retry error with its trace", async () => {
    const api = fakeApi({
      getRequest: vi.fn(async () =>
        detail(
          { outcome: "failed" },
          { state: "closed", canDecide: false, canRetryFailedItems: true },
        ),
      ),
      retryFailed: vi.fn().mockRejectedValue(new WorkflowError("failed", "77aa")),
    });
    await show(<RequestPage />, api, at);
    expect(text()).toContain("The approved changes did not apply.");
    await click(button("Retry failed changes"));
    expect(text()).toContain("That did not go through");
    expect(text()).toContain("Trace 77aa");
  });

  it("shows a completed request without decision controls", async () => {
    const api = fakeApi({
      getRequest: vi.fn(async () =>
        detail({ outcome: "completed" }, { state: "closed", canDecide: false }),
      ),
    });
    await show(<RequestPage />, api, at);
    expect(text()).toContain("The approved changes were applied.");
    expect(text()).toContain("What was asked for");
    expect(button(/Approve|Reject/)).toBeUndefined();
  });

  it("follows a running request by itself", async () => {
    vi.useFakeTimers();
    const getRequest = vi
      .fn()
      .mockResolvedValueOnce(detail({}, { state: "executing", canDecide: false }))
      .mockResolvedValue(detail({ outcome: "completed" }, { state: "closed", canDecide: false }));
    await show(<RequestPage />, fakeApi({ getRequest }), at);
    expect(text()).toContain("This page updates by itself.");
    await act(async () => {
      vi.advanceTimersByTime(3100);
    });
    await flush();
    expect(getRequest.mock.calls.length).toBeGreaterThan(1);
    expect(text()).not.toContain("This page updates by itself.");
  });

  it("pages the items by cursor held in the URL", async () => {
    const api = fakeApi();
    await show(<RequestPage />, api, at);
    await click(button("Next page"));
    expect(window.location.search).toBe("?items=c2");
    expect(api.listItems).toHaveBeenLastCalledWith("id-1", "c2", expect.anything());
  });

  it("shows loading, error with retry, and not found", async () => {
    await show(
      <RequestPage />,
      fakeApi({ getRequest: vi.fn(() => new Promise<RequestDetail>(() => undefined)) }),
      at,
    );
    expect(host.querySelector('[role="status"][aria-label="Loading the request"]')).not.toBeNull();

    const get = vi.fn().mockRejectedValueOnce(new WorkflowError("failed", "9b02d7c1"));
    get.mockResolvedValue(detail());
    await show(<RequestPage />, fakeApi({ getRequest: get }), at);
    expect(text()).toContain("Couldn't load this request");
    expect(text()).toContain("Trace 9b02d7c1");
    await click(button("Try again"));
    expect(text()).toContain("Create users (bulk)");

    await show(
      <RequestPage />,
      fakeApi({ getRequest: vi.fn().mockRejectedValue(new WorkflowError("not_found")) }),
      "/requests/nope",
    );
    expect(text()).toContain("Request not found");
    expect(host.querySelector('a[href="/requests"]')).not.toBeNull();
  });

  it("renders directory strings as text, never as markup", async () => {
    const api = fakeApi({
      getRequest: vi.fn(async () => detail({}, { actionName: "<img src=x onerror=alert(1)>" })),
    });
    await show(<RequestPage />, api, at);
    expect(host.querySelector("img")).toBeNull();
    expect(text()).toContain("<img src=x onerror=alert(1)>");
  });
});

describe("Failed-change alerts and resubmit", () => {
  const alert = {
    class: "item_failed" as const,
    raisedAt: "2026-12-11T08:00:00Z",
    acknowledged: false,
    counts: { failed: 13, total: 200 },
  };
  const closed = (over: Partial<RequestDetail> = {}) =>
    detail({ outcome: "partial", ...over }, { state: "closed", canDecide: false });

  it("lists the attention box with the server's count", async () => {
    const api = fakeApi({ getCounts: vi.fn(async () => counts({ attention: 3 })) });
    await show(<RequestsPage />, api, "/requests?box=attention");
    expect(text()).toContain("Needs attention (3)");
    expect(api.listRequests).toHaveBeenCalledWith(
      expect.objectContaining({ box: "attention" }),
      expect.anything(),
    );
  });

  it("says when nothing needs attention", async () => {
    const api = fakeApi({
      listRequests: vi.fn(async () => page([])),
      getCounts: vi.fn(async () => counts({ attention: 0 })),
    });
    await show(<RequestsPage />, api, "/requests?box=attention");
    expect(text()).toContain("No failed changes to check");
  });

  it("shows the alert with its counts and acknowledges it", async () => {
    const getRequest = vi
      .fn()
      .mockResolvedValueOnce(closed({ alert }))
      .mockResolvedValue(closed({ alert: { ...alert, acknowledged: true } }));
    const api = fakeApi({ getRequest });
    await show(<RequestPage />, api, "/requests/id-1");
    expect(text()).toContain("13 of 200 items failed.");
    await click(button("Acknowledge alert"));
    expect(api.acknowledgeAlert).toHaveBeenCalledWith("id-1");
    expect(text()).toContain("You have acknowledged this alert.");
    expect(button("Acknowledge alert")).toBeUndefined();
  });

  it("leaves out counts the server withheld and reports a refused acknowledge", async () => {
    const bare = {
      class: alert.class,
      raisedAt: alert.raisedAt,
      acknowledged: alert.acknowledged,
    };
    const api = fakeApi({
      getRequest: vi.fn(async () => closed({ alert: bare })),
      acknowledgeAlert: vi.fn().mockRejectedValue(new WorkflowError("failed", "7a1e")),
    });
    await show(<RequestPage />, api, "/requests/id-1");
    expect(text()).not.toContain("items failed");
    await click(button("Acknowledge alert"));
    expect(text()).toContain("That did not go through");
    expect(text()).toContain("Trace 7a1e");
  });

  it("offers resubmit only when the server does, then opens the new request", async () => {
    const api = fakeApi({
      getRequest: vi.fn(async () =>
        detail({}, { state: "rejected", canDecide: false, canResubmit: true }),
      ),
    });
    await show(<RequestPage />, api, "/requests/id-1");
    await click(button("Resubmit request"));
    expect(api.resubmit).toHaveBeenCalledWith("id-1");
    expect(window.location.pathname).toBe("/requests/id-again");

    await show(<RequestPage />, fakeApi(), "/requests/id-1");
    expect(button("Resubmit request")).toBeUndefined();
  });
});

describe("Needs you card", () => {
  const ready = (count: number, n = count) => ({
    status: "ready" as const,
    value: { count, items: Array.from({ length: Math.min(n, 5) }, (_, i) => summary(i + 1)) },
  });
  const mount = async (state: Parameters<typeof NeedsYouCard>[0]["state"], onRetry = vi.fn()) => {
    await act(async () => root.render(<NeedsYouCard state={state} onRetry={onRetry} />));
  };

  it("shows nothing at zero", async () => {
    await mount(ready(0));
    expect(host.innerHTML).toBe("");
  });
  it("shows the count and a link per request", async () => {
    await mount(ready(1));
    expect(text()).toContain("1 request is waiting for your decision");
    expect(host.querySelector('a[href="/requests/id-1"]')?.textContent).toBe("Review");
    expect(text()).toContain("Open Requests");
  });
  it("shows at most five and links to the rest", async () => {
    await mount(ready(8, 8));
    expect(host.querySelectorAll("li")).toHaveLength(5);
    expect(text()).toContain("Showing 5 of 8.");
    expect(text()).toContain("Open all 8 requests");
  });
  it("shows loading and an error with retry", async () => {
    await mount({ status: "loading" });
    expect(host.querySelector('[role="status"]')).not.toBeNull();
    const retry = vi.fn();
    await mount({ status: "failed", error: new WorkflowError("failed", "abc") }, retry);
    expect(text()).toContain("Couldn't check what needs you");
    await click(button("Try again"));
    expect(retry).toHaveBeenCalled();
  });
});

describe("module registration", () => {
  it("registers the routes, a nav entry with a badge hook and a palette entry", () => {
    const c = collectContributions([workflowModule]);
    expect(c.routes.map((r) => r.path)).toEqual([
      "/requests",
      "/requests/*",
      "/automation/workflows",
      "/approvals",
    ]);
    expect(c.nav[0]).toMatchObject({ id: "workflow.requests", route: "/requests" });
    expect(typeof c.nav[0]?.useCount).toBe("function");
    expect(c.palette[0]?.route).toBe("/requests");
  });
});

describe("accessibility", () => {
  const serious = async () =>
    (await axe.run(host, { rules: { "color-contrast": { enabled: false } } })).violations
      .filter((v) => v.impact === "serious" || v.impact === "critical")
      .map((v) => v.id);
  it("the list, the request page and the step-up form have no serious violations", async () => {
    await show(<RequestsPage />, fakeApi(), "/requests");
    expect(await serious()).toEqual([]);
    const approve = vi.fn().mockRejectedValueOnce(new WorkflowError("step_up_required"));
    await show(<RequestPage />, fakeApi({ approve }), "/requests/id-1");
    await click(button("Approve request"));
    expect(await serious()).toEqual([]);
    expect(host.querySelector("label[for]")).not.toBeNull();
  });
});

describe("failed-change alert settings", () => {
  const box = (name: RegExp) =>
    [...host.querySelectorAll("label")]
      .find((l) => name.test(l.textContent ?? ""))
      ?.querySelector("input") as HTMLInputElement;

  it("shows the three switches and the last change from the API", async () => {
    const api = fakeApi({
      getAlertSettings: vi.fn(async () => ({
        alertsEnabled: true,
        notifyAdmins: false,
        emailEnabled: true,
        lastChange: {
          at: "2026-12-14T09:30:00Z",
          actorAccountId: "a",
          actorDisplayName: "Priya Raman",
          reduced: false,
        },
      })),
    });
    await show(<AlertSettingsPage />, api, "/automation/workflows");
    expect(text()).not.toContain("turned down");
    expect(box(/Alert the people involved/).checked).toBe(true);
    expect(box(/Alert workflow administrators/).checked).toBe(false);
    expect(text()).toContain("Priya Raman");
    expect(button("Save alert settings")?.disabled).toBe(true);
  });

  it("shows the reduction banner for 14 days and drops it after", async () => {
    const reduced = (at: string) => ({
      alertsEnabled: false,
      notifyAdmins: true,
      emailEnabled: true,
      lastChange: { at, actorAccountId: "a", actorDisplayName: "Priya Raman", reduced: true },
    });
    await show(
      <AlertSettingsPage />,
      fakeApi({ getAlertSettings: vi.fn(async () => reduced(new Date().toISOString())) }),
      "/automation/workflows",
    );
    expect(text()).toContain("Failed-change alerts were turned down");
    expect(text()).toContain("Priya Raman");
    await show(
      <AlertSettingsPage />,
      fakeApi({ getAlertSettings: vi.fn(async () => reduced("2020-01-01T00:00:00Z")) }),
      "/automation/workflows",
    );
    expect(text()).not.toContain("turned down");
  });

  it("saves a widening change without a code", async () => {
    const api = fakeApi({
      getAlertSettings: vi.fn(async () => ({
        alertsEnabled: true,
        notifyAdmins: false,
        emailEnabled: true,
      })),
    });
    await show(<AlertSettingsPage />, api, "/automation/workflows");
    await click(box(/Alert workflow administrators/));
    await click(button("Save alert settings"));
    expect(api.setAlertSettings).toHaveBeenCalledWith({
      alertsEnabled: true,
      notifyAdmins: true,
      emailEnabled: true,
    });
    expect(api.confirmStepUp).not.toHaveBeenCalled();
    expect(text()).toContain("Alert settings saved.");
  });

  it("asks for the authenticator code when the server wants step-up, then retries the same save", async () => {
    const set = vi
      .fn()
      .mockRejectedValueOnce(new WorkflowError("step_up_required"))
      .mockImplementation(async (b: Record<string, boolean>) => ({ ...b }));
    const api = fakeApi({ setAlertSettings: set });
    await show(<AlertSettingsPage />, api, "/automation/workflows");
    await click(box(/Send alerts by email/));
    await click(button("Save alert settings"));
    expect(text()).toContain("Authenticator code");
    await type(host.querySelector("input[maxlength='6']") as HTMLInputElement, "123456");
    await click(button("Confirm and save"));
    expect(api.confirmStepUp).toHaveBeenCalledWith("123456");
    expect(set).toHaveBeenCalledTimes(2);
    expect(set).toHaveBeenLastCalledWith({
      alertsEnabled: true,
      notifyAdmins: true,
      emailEnabled: false,
    });
    expect(text()).toContain("Alert settings saved.");
  });

  it("keeps the choice and says so when a code is wrong", async () => {
    const api = fakeApi({
      setAlertSettings: vi.fn(async () => {
        throw new WorkflowError("step_up_required");
      }),
      confirmStepUp: vi.fn(async () => {
        throw new WorkflowError("invalid_code");
      }),
    });
    await show(<AlertSettingsPage />, api, "/automation/workflows");
    await click(box(/Send alerts by email/));
    await click(button("Save alert settings"));
    await type(host.querySelector("input[maxlength='6']") as HTMLInputElement, "000000");
    await click(button("Confirm and save"));
    expect(text()).toContain("That code was not accepted");
    expect(box(/Send alerts by email/).checked).toBe(false);
  });

  it("shows a retry when the settings cannot be read", async () => {
    const api = fakeApi({
      getAlertSettings: vi.fn(async () => {
        throw new WorkflowError("unavailable");
      }),
    });
    await show(<AlertSettingsPage />, api, "/automation/workflows");
    expect(button("Try again")).toBeDefined();
  });

  it("is registered as a route", () => {
    const routes = collectContributions([workflowModule]).routes.map((r) => r.path);
    expect(routes).toContain("/automation/workflows");
  });
});
