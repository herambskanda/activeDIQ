// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { RequestTimeline, timelineEvents } from "./timeline";
import type { RequestDetail } from "./types";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// Fixture follows the generated contract; fixtures live in tests only.
const detail = (over: Partial<RequestDetail> = {}, state = "in_approval"): RequestDetail => ({
  request: {
    requestId: "id-1",
    number: 1,
    actionId: "ad.user.create",
    state,
    priority: "normal",
    linkedOperationId: "op-1",
    actionName: "Create users",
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
  },
  planHash: "h",
  planCounts: [],
  irreversibleCount: 0,
  blockedCount: 0,
  definitionName: null,
  definitionVersion: null,
  previousRequestId: null,
  externalTicket: null,
  decisions: [],
  ...over,
});
const decision = (by: string, kind: string, at: string, comment: string | null = null) => ({
  comment,
  decidedAt: at,
  decider: { accountId: by, displayName: by },
  decision: kind,
  planHash: "h",
  stageIndex: 1,
});

describe("timelineEvents", () => {
  it("orders submission then decisions by time, and ends with the closing state", () => {
    const d = detail(
      {
        decisions: [
          decision("Marcus Bell", "approve", "2026-12-11T09:00:00Z"),
          decision("Lena Ortiz", "pass", "2026-12-10T10:00:00Z"),
        ],
        outcome: "completed",
      },
      "closed",
    );
    expect(timelineEvents(d).map((e) => e.kind)).toEqual([
      "submitted",
      "decision",
      "decision",
      "finished",
    ]);
    const second = timelineEvents(d)[2];
    expect(second?.kind === "decision" && second.decision.decider.displayName).toBe("Marcus Bell");
  });
  it("has no closing entry while the request is open, and links the earlier request", () => {
    const kinds = timelineEvents(detail({ previousRequestId: "id-0" })).map((e) => e.kind);
    expect(kinds).toEqual(["follows", "submitted"]);
  });
});

describe("RequestTimeline", () => {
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

  it("renders each entry as words, with the comment and a link to the earlier request", async () => {
    const d = detail(
      {
        previousRequestId: "id-0",
        decisions: [decision("Marcus Bell", "reject", "2026-12-11T09:00:00Z", "Wrong OU")],
      },
      "rejected",
    );
    await act(async () => root.render(<RequestTimeline detail={d} />));
    const text = host.textContent ?? "";
    expect(text).toContain("Submitted by Priya Raman");
    expect(text).toContain("Rejected by Marcus Bell");
    expect(text).toContain("Wrong OU");
    expect(text).toContain("Finished: Rejected");
    expect(host.querySelectorAll("li")).toHaveLength(4);
    expect(host.querySelector('a[href="/requests/id-0"]')).not.toBeNull();
    expect(host.querySelectorAll("time[datetime]")).toHaveLength(2);
  });
});
