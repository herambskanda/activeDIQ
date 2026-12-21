import { describe, expect, it } from "vitest";

import {
  actorLine,
  changeHeadline,
  historyQueryOf,
  historyTypeOf,
  isShownChange,
  memberCountsLine,
  type ObjectChange,
  readHistory,
} from "./object-history-model";
import { MalformedObjectError } from "./object-model";

// Fixtures live in tests only (CLAUDE.md rule 6).
const change = (over: Partial<ObjectChange> = {}): ObjectChange => ({
  changeId: "6d0a4c1e-52b7-4f93-8a2e-9b1c3d5e7f01",
  source: "change",
  changeKind: "edited",
  attributesChanged: [],
  observedAt: "2026-11-14T10:42:00Z",
  actor: { kind: "notRecorded" },
  dn: null,
  membersAdded: 0,
  membersRemoved: 0,
  membersAddedOutOfScope: 0,
  membersRemovedOutOfScope: 0,
  ...over,
});

describe("changeHeadline", () => {
  it("names attributes for an edit, never values", () => {
    expect(changeHeadline(change({ attributesChanged: ["title", "department"] }))).toBe(
      "Edited: title, department",
    );
    expect(changeHeadline(change())).toBe("Edited");
  });
  it("shows the one stored DN of a move or rename, and says nothing else when there is none", () => {
    expect(changeHeadline(change({ changeKind: "moved", dn: "OU=Sales,DC=x" }))).toBe(
      "Moved to OU=Sales,DC=x",
    );
    expect(changeHeadline(change({ changeKind: "renamed", dn: null }))).toBe("Renamed");
    // The server withholds the DN from a caller who does not hold the whole domain.
    expect(changeHeadline(change({ changeKind: "moved", dn: null }))).toBe("Moved");
  });
  it("says Changed for a kind it does not know", () => {
    expect(changeHeadline(change({ changeKind: "future-kind" }))).toBe("Changed");
  });
});

describe("actorLine", () => {
  it("names the principal only for an activeDIQ operation", () => {
    expect(actorLine(change({ actor: { kind: "activediq", principal: "CORP\\operator" } }))).toBe(
      "via activeDIQ by CORP\\operator",
    );
  });
  it("says who is not recorded for a native change and names no one", () => {
    expect(actorLine(change())).toBe("who: not recorded (needs DC event collection)");
    expect(actorLine(change({ actor: { kind: "someday" } }))).toContain("not recorded");
  });
});

describe("memberCountsLine", () => {
  it("is absent when no members moved", () => {
    expect(memberCountsLine(change())).toBeUndefined();
  });
  it("totals what was added and removed and says how many are not shown", () => {
    expect(
      memberCountsLine(change({ membersAdded: 2, membersAddedOutOfScope: 1, membersRemoved: 1 })),
    ).toBe("Group changed: 3 members added, 1 removed (1 not shown)");
    expect(
      memberCountsLine(
        change({
          membersAdded: 2,
          membersAddedOutOfScope: 1,
          membersRemoved: 0,
          membersRemovedOutOfScope: 1,
        }),
      ),
    ).toBe("Group changed: 3 members added, 1 removed (2 not shown)");
  });
});

describe("address parameters", () => {
  it("accepts only a known type and cuts the filter text", () => {
    expect(historyTypeOf("moved")).toBe("moved");
    expect(historyTypeOf("zzz")).toBeUndefined();
    expect(historyTypeOf(null)).toBeUndefined();
    expect(historyQueryOf(null)).toBe("");
    expect(historyQueryOf("x".repeat(300))).toHaveLength(256);
  });
});

describe("readHistory", () => {
  const ok = {
    object: { kind: "user", state: "live", name: "n", dn: "d" },
    items: [change()],
    nextCursor: null,
    retention: { policy: "sinceFirstSync", since: null },
  };
  it("passes a well-formed page", () => {
    expect(readHistory(ok, undefined).items).toHaveLength(1);
  });
  it("refuses anything else as malformed, with the trace ID", () => {
    expect(() => readHistory({ ...ok, items: "no" }, "t-1")).toThrow(MalformedObjectError);
    expect(() => readHistory({ ...ok, items: [{}] }, undefined)).toThrow(MalformedObjectError);
    expect(() => readHistory(null, undefined)).toThrow(MalformedObjectError);
  });
});

describe("the sync's own bookkeeping", () => {
  it("is never named as an edit, and a change of only that is not shown", () => {
    const only = change({ changeKind: "edited", attributesChanged: ["attrRead"] });
    expect(isShownChange(only)).toBe(false);
    const mixed = change({ changeKind: "edited", attributesChanged: ["attrRead", "title"] });
    expect(isShownChange(mixed)).toBe(true);
    expect(changeHeadline(mixed)).toBe("Edited: title");
    expect(isShownChange(change({ changeKind: "created", attributesChanged: [] }))).toBe(true);
  });
  it("never shows a milestone code", () => {
    expect(actorLine(change())).not.toMatch(/\bM\d\b/);
  });
});
