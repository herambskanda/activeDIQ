// @vitest-environment jsdom
import axe from "axe-core";
import { act, type ReactElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { collectContributions } from "../../app/modules";
import { workflowModule } from ".";
import { WorkflowApiProvider } from "./api-context";
import { NeedsYouCard } from "./needs-you";
import { RequestPage } from "./request-page";
import { RequestsPage } from "./requests-page";
import {
  type NeedsYou,
  type RequestDetail,
  type RequestList,
  type RequestSummary,
  WorkflowError,
  type WorkflowApi,
  type WorkflowSettings,
} from "./types";
import { formatQuery, parseQuery } from "./query";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// Fixtures live in tests only (CLAUDE.md rule 6).
const summary = (n: number, over: Partial<RequestSummary> = {}): RequestSummary => ({
  id: `id-${n}`,
  number: `R-${String(n).padStart(4, "0")}`,
  title: `Create ${n} users`,
  kind: "Create users",
  state: "waiting",
  requestedBy: "Priya Raman",
  raisedAt: "2026-12-10T03:44:00Z",
  ...over,
});
const list = (items: RequestSummary[], over: Partial<RequestList> = {}): RequestList => ({
  items,
  total: items.length,
  nextCursor: null,
  facets: {
    states: ["waiting", "completed"],
    kinds: ["Create users"],
    requesters: ["Priya Raman"],
  },
  counts: { approve: items.length, mine: 0 },
  ...over,
});
const detail = (over: Partial<RequestDetail> = {}): RequestDetail => ({
  id: "id-1",
  number: "R-0112",
  title: "Create 20 users: January Finance intake",
  kind: "Create users",
  state: "waiting",
  requestedBy: "Priya Raman",
  raisedAt: "2026-12-10T03:44:00Z",
  objectCount: 20,
  objectNoun: "Users",
  planVersion: "v1",
  planValidUntil: "2026-12-14T03:44:00Z",
  effects: [
    { label: "Creates", summary: "18 users will be created.", count: 18, tone: "normal" },
    { label: "Blocked", summary: "2 users cannot be created.", count: 2, tone: "warn" },
  ],
  approvers: "Stage 1 of 1, any one member of GG-Workflow-Approvers",
  whyYou: "You are a member of that group.",
  viewer: {
    canDecide: true,
    canWithdraw: false,
    canRetry: false,
    approveCount: 18,
    retryCount: 0,
  },
  timeline: [{ id: "t1", title: "Raised by Priya Raman", at: "2026-12-10T03:44:00Z" }],
  ...over,
});

type Fake = WorkflowApi & Record<keyof WorkflowApi, ReturnType<typeof vi.fn>>;

function fakeApi(over: Partial<WorkflowApi> = {}): Fake {
  const base = {
    getSettings: vi.fn(async (): Promise<WorkflowSettings> => ({ enabled: true })),
    listRequests: vi.fn(async () => list([summary(112), summary(111, { state: "completed" })])),
    getRequest: vi.fn(async () => detail()),
    listItems: vi.fn(async () => ({
      items: [
        {
          id: "u1",
          name: "Amara Nwosu",
          identifier: "anwosu",
          upn: "anwosu@example.test",
          container: "OU=Accounts Payable,DC=example,DC=test",
          effect: { label: "Will be created", tone: "muted" as const },
        },
      ],
      total: 20,
      nextCursor: "c2",
    })),
    decide: vi.fn(async () => undefined),
    confirmStepUp: vi.fn(async () => undefined),
    withdraw: vi.fn(async () => undefined),
    retryFailed: vi.fn(async () => undefined),
    getNeedsYou: vi.fn(async (): Promise<NeedsYou> => ({ count: 0, items: [] })),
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
      new URLSearchParams("box=all&q=fin&sort=title&order=asc&size=50&cursor=abc"),
    );
    expect(q).toMatchObject({
      box: "all",
      q: "fin",
      sort: "title",
      order: "asc",
      limit: 50,
      cursor: "abc",
    });
    expect(formatQuery(parseQuery(new URLSearchParams("")))).toBe("");
    expect(formatQuery(q)).toBe("?box=all&q=fin&sort=title&order=asc&size=50&cursor=abc");
  });
  it("falls back on unknown values", () => {
    expect(parseQuery(new URLSearchParams("box=x&sort=y&size=7"))).toMatchObject({
      box: "approve",
      sort: "raisedAt",
      limit: 25,
    });
  });
});

describe("Requests list", () => {
  it("shows rows, counts and a link per request, and asks the server for the box", async () => {
    const api = fakeApi();
    await show(<RequestsPage />, api, "/requests");
    expect(text()).toContain("R-0112");
    expect(text()).toContain("Waiting for approval");
    expect(text()).toContain("Completed");
    expect(text()).toContain("To approve (2)");
    expect(host.querySelector('a[href="/requests/id-112"]')).not.toBeNull();
    expect(api.listRequests.mock.calls[0]?.[0]).toMatchObject({ box: "approve", limit: 25 });
    expect(text()).not.toContain("All (");
  });

  it("shows the All box only when the server sent its count", async () => {
    const api = fakeApi({
      listRequests: vi.fn(async () =>
        list([summary(1)], { counts: { approve: 1, mine: 0, all: 5 } }),
      ),
    });
    await show(<RequestsPage />, api, "/requests?box=all");
    expect(text()).toContain("All (5)");
    expect(api.listRequests).toHaveBeenCalledWith(
      expect.objectContaining({ box: "all" }),
      expect.anything(),
    );
  });

  it("shows a loading skeleton while the list loads", async () => {
    const api = fakeApi({ listRequests: vi.fn(() => new Promise<RequestList>(() => undefined)) });
    await show(<RequestsPage />, api, "/requests");
    expect(host.querySelector('[role="status"][aria-label="Loading requests"]')).not.toBeNull();
  });

  it("shows the empty state per box", async () => {
    const api = fakeApi({
      listRequests: vi.fn(async () => list([], { counts: { approve: 0, mine: 0, all: 0 } })),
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
    fail.mockResolvedValue(list([summary(1)]));
    await show(<RequestsPage />, fakeApi({ listRequests: fail }), "/requests");
    expect(text()).toContain("Couldn't load requests");
    expect(text()).toContain("Trace 4f1c9a2e");
    expect(host.querySelector('[role="alert"]')).not.toBeNull();
    await click(button("Try again"));
    expect(text()).toContain("R-0001");
  });

  it("answers 'unavailable' honestly when no client is wired", async () => {
    window.history.replaceState(null, "", "/requests");
    await act(async () => root.render(<RequestsPage />));
    await flush();
    expect(text()).toContain("not available on this server yet");
    expect(button("Try again")).toBeDefined();
  });

  it("shows the off state and the settings-change banner instead of the boxes", async () => {
    const api = fakeApi({
      getSettings: vi.fn(async (): Promise<WorkflowSettings> => ({
        enabled: false,
        change: { enabled: false, by: "Tomasz W", at: "2026-12-09T12:50:00Z", closedRequests: 3 },
      })),
    });
    await show(<RequestsPage />, api, "/requests");
    expect(text()).toContain("Approval workflows are off");
    expect(text()).toContain("Approval workflows were turned off");
    expect(text()).toContain("3 open requests were closed");
    expect(host.querySelector('[role="tablist"]')).toBeNull();
  });

  it("puts filters, sort and page cursor in the URL and clears them", async () => {
    const api = fakeApi({
      listRequests: vi.fn(async (q) =>
        list([summary(1)], { nextCursor: q.cursor === "" ? "c2" : null }),
      ),
    });
    await show(<RequestsPage />, api, "/requests");
    const select = host.querySelector("select[aria-label], select") as HTMLSelectElement;
    expect(select).not.toBeNull();
    await click(button("Next page"));
    expect(window.location.search).toBe("?cursor=c2");
    expect(api.listRequests).toHaveBeenLastCalledWith(
      expect.objectContaining({ cursor: "c2" }),
      expect.anything(),
    );
    await click(button("First page"));
    expect(window.location.search).toBe("");
    const header = [...host.querySelectorAll("th[data-sortable]")].find((b) =>
      /Request number/.test(b.textContent ?? ""),
    );
    await click(header);
    expect(window.location.search).toContain("sort=number");
  });

  it("filters server-side on Enter in the search box and offers Clear when nothing matches", async () => {
    const api = fakeApi({
      listRequests: vi.fn(async (q) => (q.q === "zzz" ? list([]) : list([summary(1)]))),
    });
    await show(<RequestsPage />, api, "/requests");
    const input = host.querySelector('input[type="search"]') as HTMLInputElement;
    await type(input, "zzz");
    await act(async () => {
      input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    });
    await flush();
    expect(window.location.search).toBe("?q=zzz");
    expect(text()).toContain("No requests match");
    await click(button("Clear filters"));
    expect(window.location.search).toBe("");
    expect(text()).toContain("R-0001");
  });
});

describe("Request page", () => {
  const at = "/requests/id-1";

  it("shows the plan, objects, why and timeline from the API", async () => {
    const api = fakeApi();
    await show(<RequestPage />, api, at);
    expect(api.getRequest).toHaveBeenCalledWith("id-1", expect.anything());
    expect(text()).toContain("Create 20 users: January Finance intake");
    expect(text()).toContain("18 users will be created.");
    expect(text()).toContain("2 users cannot be created.");
    expect(text()).toContain("Amara Nwosu");
    expect(text()).toContain("Users (20)");
    expect(text()).toContain("Plan valid until");
    expect(text()).toContain("GG-Workflow-Approvers");
    expect(text()).toContain("Raised by Priya Raman");
    expect(button("Approve 18 changes")).toBeDefined();
  });

  it("offers no decision controls unless the server says the viewer can decide", async () => {
    const api = fakeApi({
      getRequest: vi.fn(async () =>
        detail({
          viewer: {
            canDecide: false,
            canWithdraw: false,
            canRetry: false,
            approveCount: 0,
            retryCount: 0,
          },
        }),
      ),
    });
    await show(<RequestPage />, api, at);
    expect(button(/Approve/)).toBeUndefined();
    expect(button("Reject request")).toBeUndefined();
    expect(button("Withdraw request")).toBeUndefined();
  });

  it("approves without a reason and sends the plan version", async () => {
    const api = fakeApi();
    await show(<RequestPage />, api, at);
    await click(button("Approve 18 changes"));
    expect(api.decide).toHaveBeenCalledWith("id-1", {
      decision: "approve",
      reason: "",
      planVersion: "v1",
    });
    expect(api.getRequest.mock.calls.length).toBeGreaterThan(1);
  });

  it("requires a reason to reject, next to the field", async () => {
    const api = fakeApi();
    await show(<RequestPage />, api, at);
    await click(button("Reject request"));
    expect(api.decide).not.toHaveBeenCalled();
    expect(text()).toContain("Enter a reason before you reject.");
    const box = host.querySelector("textarea") as HTMLTextAreaElement;
    expect(box.getAttribute("aria-invalid")).toBe("true");
    expect(document.activeElement).toBe(box);
    await type(box, "Wrong OU");
    await click(button("Reject request"));
    expect(api.decide).toHaveBeenCalledWith("id-1", {
      decision: "reject",
      reason: "Wrong OU",
      planVersion: "v1",
    });
  });

  it("asks for an authenticator code inline when the server wants step-up, then confirms", async () => {
    const decide = vi.fn().mockRejectedValueOnce(new WorkflowError("step_up_required"));
    decide.mockResolvedValue(undefined);
    const api = fakeApi({ decide });
    await show(<RequestPage />, api, at);
    await click(button("Approve 18 changes"));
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
    expect(decide).toHaveBeenCalledTimes(2);
    expect(host.querySelector('input[autocomplete="one-time-code"]')).toBeNull();
  });

  it("keeps the code field and says so when the code is wrong; Cancel returns", async () => {
    const decide = vi.fn().mockRejectedValueOnce(new WorkflowError("step_up_required"));
    const api = fakeApi({
      decide,
      confirmStepUp: vi.fn().mockRejectedValue(new WorkflowError("invalid_code")),
    });
    await show(<RequestPage />, api, at);
    await click(button("Approve 18 changes"));
    await type(
      host.querySelector('input[autocomplete="one-time-code"]') as HTMLInputElement,
      "000000",
    );
    await click(button("Confirm and approve"));
    expect(text()).toContain("That code was not accepted");
    await click(button("Cancel"));
    expect(button("Approve 18 changes")).toBeDefined();
  });

  it("reloads the new plan and keeps the reason when the plan changed", async () => {
    const decide = vi.fn().mockRejectedValue(new WorkflowError("plan_changed"));
    const api = fakeApi({ decide });
    await show(<RequestPage />, api, at);
    await type(host.querySelector("textarea") as HTMLTextAreaElement, "Looks right");
    await click(button("Approve 18 changes"));
    expect(text()).toContain("The plan changed while you were reading it");
    expect((host.querySelector("textarea") as HTMLTextAreaElement).value).toBe("Looks right");
    expect(api.getRequest.mock.calls.length).toBeGreaterThan(1);
  });

  it("says who decided first", async () => {
    const decide = vi
      .fn()
      .mockRejectedValue(new WorkflowError("decided_elsewhere", undefined, "Marcus Lindqvist"));
    await show(<RequestPage />, fakeApi({ decide }), at);
    await click(button("Approve 18 changes"));
    expect(text()).toContain("Someone else decided first");
    expect(text()).toContain("Marcus Lindqvist decided this request a moment ago");
  });

  it("explains when the viewer is no longer an approver", async () => {
    const decide = vi.fn().mockRejectedValue(new WorkflowError("not_approver"));
    await show(<RequestPage />, fakeApi({ decide }), at);
    await click(button("Approve 18 changes"));
    expect(text()).toContain("You are no longer an approver");
  });

  it("keeps the form and reports an unexpected failure", async () => {
    const decide = vi.fn().mockRejectedValue(new WorkflowError("failed"));
    await show(<RequestPage />, fakeApi({ decide }), at);
    await click(button("Approve 18 changes"));
    expect(text()).toContain("Your decision was not recorded");
    expect(button("Approve 18 changes")).toBeDefined();
  });

  it("withdraws after a confirmation that names the effect, focus on the safe choice", async () => {
    const api = fakeApi({
      getRequest: vi.fn(async () =>
        detail({
          viewer: {
            canDecide: false,
            canWithdraw: true,
            canRetry: false,
            approveCount: 0,
            retryCount: 0,
          },
        }),
      ),
    });
    await show(<RequestPage />, api, at);
    expect(text()).toContain("You cannot approve your own request.");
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

  it("shows a partial failure and retries only the failed changes", async () => {
    const api = fakeApi({
      getRequest: vi.fn(async () =>
        detail({
          state: "partly_failed",
          viewer: {
            canDecide: false,
            canWithdraw: false,
            canRetry: true,
            approveCount: 0,
            retryCount: 2,
          },
          outcome: {
            tone: "warn",
            title: "18 of 20 users created, 2 failed",
            text: "The target OU refused the write (LDAP result 50).",
          },
        }),
      ),
    });
    await show(<RequestPage />, api, at);
    expect(text()).toContain("Partly failed");
    expect(text()).toContain("18 of 20 users created, 2 failed");
    expect(text()).not.toContain("Plan valid until");
    await click(button("Retry 2 failed changes"));
    expect(api.retryFailed).toHaveBeenCalledWith("id-1");
    expect(text()).toContain("Retry started");
    expect(button("Retry 2 failed changes")?.getAttribute("disabled")).not.toBeNull();
  });

  it("shows a completed request without decision controls", async () => {
    const api = fakeApi({
      getRequest: vi.fn(async () =>
        detail({
          state: "completed",
          viewer: {
            canDecide: false,
            canWithdraw: false,
            canRetry: false,
            approveCount: 0,
            retryCount: 0,
          },
          outcome: {
            tone: "ok",
            title: "20 of 20 users created",
            text: "Priya Raman can see the result.",
          },
          operationId: "op-7f3a21",
        }),
      ),
    });
    await show(<RequestPage />, api, at);
    expect(text()).toContain("20 of 20 users created");
    expect(text()).toContain("What was asked for");
    expect(text()).toContain("op-7f3a21");
    expect(button(/Approve|Reject/)).toBeUndefined();
  });

  it("follows a running request by itself", async () => {
    vi.useFakeTimers();
    const getRequest = vi
      .fn()
      .mockResolvedValueOnce(
        detail({ state: "running", viewer: { ...detail().viewer, canDecide: false } }),
      )
      .mockResolvedValue(
        detail({ state: "completed", viewer: { ...detail().viewer, canDecide: false } }),
      );
    await show(<RequestPage />, fakeApi({ getRequest }), at);
    expect(text()).toContain("This page updates by itself.");
    await act(async () => {
      vi.advanceTimersByTime(3100);
    });
    await flush();
    expect(getRequest.mock.calls.length).toBeGreaterThan(1);
    expect(text()).not.toContain("This page updates by itself.");
  });

  it("pages the objects by cursor held in the URL", async () => {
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
    expect(text()).toContain("Create 20 users");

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
      getRequest: vi.fn(async () => detail({ title: "<img src=x onerror=alert(1)>" })),
    });
    await show(<RequestPage />, api, at);
    expect(host.querySelector("img")).toBeNull();
    expect(text()).toContain("<img src=x onerror=alert(1)>");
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
  it("registers both routes, a nav entry with a badge hook and a palette entry", () => {
    const c = collectContributions([workflowModule]);
    expect(c.routes.map((r) => r.path)).toEqual(["/requests", "/requests/*"]);
    expect(c.nav[0]).toMatchObject({ id: "workflow.requests", route: "/requests" });
    expect(typeof c.nav[0]?.badge).toBe("function");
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
    const decide = vi.fn().mockRejectedValueOnce(new WorkflowError("step_up_required"));
    await show(<RequestPage />, fakeApi({ decide }), "/requests/id-1");
    await click(button("Approve 18 changes"));
    expect(await serious()).toEqual([]);
    expect(host.querySelector("label[for]")).not.toBeNull();
  });
});
