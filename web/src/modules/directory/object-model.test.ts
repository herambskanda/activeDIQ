import { describe, expect, it } from "vitest";

import { ApiError } from "../../api/client";
import {
  identityLine,
  initialsOf,
  memberHref,
  objectFailureOf,
  objectRouteOf,
  objectTabOf,
  overviewRows,
} from "./object-model";

const GUID = "3f9c1e52-7a4b-4d0e-9b1a-0c5e8d2a6f10";

describe("objectRouteOf", () => {
  it("reads the kind and a canonical GUID from /directory/users/{guid}", () => {
    expect(objectRouteOf(`/directory/users/${GUID}`)).toEqual({ kind: "users", guid: GUID });
    expect(objectRouteOf(`/directory/users/${GUID.toUpperCase()}`)).toEqual({
      kind: "users",
      guid: GUID,
    });
  });
  it("refuses everything else, so no request is made for it", () => {
    for (const p of [
      "/directory/users",
      "/directory/users/",
      "/directory/users/not-a-guid",
      `/directory/users/${GUID}/extra`,
      `/directory/users/CN=Pat,DC=x`,
      `/directory/users/{${GUID}}`,
      `/directory/ous/${GUID}`,
    ]) {
      expect(objectRouteOf(p), p).toBeUndefined();
    }
  });
});

describe("objectTabOf", () => {
  it("defaults to overview and knows only the built tabs", () => {
    expect(objectTabOf("users", null)).toBe("overview");
    expect(objectTabOf("users", "attributes")).toBe("attributes");
    expect(objectTabOf("users", "history")).toBe("history");
    expect(objectTabOf("users", "zzz")).toBe("overview");
  });
});

const problem = (status: number, extra: Record<string, unknown> = {}) =>
  new ApiError({ type: "about:blank", title: "t", status, ...extra }, status);

describe("objectFailureOf", () => {
  it("maps each status to one kind and never to the object's identity", () => {
    expect(objectFailureOf(problem(404)).kind).toBe("not-found");
    expect(objectFailureOf(problem(401)).kind).toBe("unauthenticated");
    expect(objectFailureOf(problem(403)).kind).toBe("denied");
    expect(objectFailureOf(problem(429)).kind).toBe("rate-limited");
    expect(objectFailureOf(problem(500)).kind).toBe("error");
    expect(objectFailureOf(problem(503)).kind).toBe("error");
    expect(objectFailureOf(problem(501)).kind).toBe("error");
    expect(objectFailureOf(new TypeError("fetch failed")).kind).toBe("unreachable");
  });
  it("carries the trace ID and the not-found copy does not claim the object exists", () => {
    const f = objectFailureOf(problem(404, { traceId: "tr-1" }));
    expect(f.traceId).toBe("tr-1");
    expect(`${f.title} ${f.detail}`).toMatch(/not found/i);
    expect(`${f.title} ${f.detail}`).toMatch(/access/i);
  });
});

describe("overviewRows", () => {
  const base = {
    objectGuid: GUID,
    kind: "user",
    state: "live",
    displayName: "Pat Example",
    name: "Pat Example",
    dn: "CN=Pat,DC=x",
    connection: { id: GUID, name: "corp.example.test" },
    asOf: null,
    locked: null,
  } as const;
  it("shows what is stored and says 'Not known' or 'Not set' for what is not, never a guess", () => {
    const rows = Object.fromEntries(
      overviewRows("users", base).flatMap((c) => c.rows.map((r) => [r.label, r.value])),
    );
    expect(rows["Enabled"]).toBe("Not known");
    expect(rows["Locked"]).toBe("Not known");
    expect(rows["Title"]).toBe("Not set");
    expect(rows["Account expires"]).toBe("Not set");
  });
  it("shows booleans as Yes and No", () => {
    const rows = Object.fromEntries(
      overviewRows("users", { ...base, enabled: true, locked: false }).flatMap((c) =>
        c.rows.map((r) => [r.label, r.value]),
      ),
    );
    expect(rows["Enabled"]).toBe("Yes");
    expect(rows["Locked"]).toBe("No");
  });
});

describe("the other kinds", () => {
  it("names each kind from the address", () => {
    const guid = "3f9c1e52-7a4b-4d0e-9b1a-0c5e8d2a6f10";
    for (const kind of ["groups", "computers", "contacts"]) {
      expect(objectRouteOf(`/directory/${kind}/${guid}`)).toEqual({ kind, guid });
    }
    expect(objectRouteOf(`/directory/ous/${guid}`)).toBeUndefined();
  });

  it("opens a group on Members and never shows it an Overview", () => {
    expect(objectTabOf("groups", null)).toBe("members");
    expect(objectTabOf("groups", "overview")).toBe("members");
    expect(objectTabOf("computers", "members")).toBe("overview");
  });
});

describe("memberHref", () => {
  const guid = "11111111-2222-3333-4444-555555555555";
  it("opens the object page of a member on the group's connection", () => {
    expect(memberHref({ kind: "user", objectGuid: guid }, "c1")).toBe(
      `/directory/users/${guid}?connection=c1`,
    );
    expect(memberHref({ kind: "group", objectGuid: guid }, undefined)).toBe(
      `/directory/groups/${guid}`,
    );
  });
  it("has no link for a kind with no page or a bad id", () => {
    expect(memberHref({ kind: "ou", objectGuid: guid }, undefined)).toBeUndefined();
    expect(memberHref({ kind: "user", objectGuid: "x" }, undefined)).toBeUndefined();
  });
});

describe("initialsOf", () => {
  it("takes the first letters of the first two words", () => {
    expect(initialsOf("Pat Example")).toBe("PE");
    expect(initialsOf("administrator")).toBe("A");
    expect(initialsOf("")).toBe("");
  });
});

describe("identityLine", () => {
  const base = { objectGuid: GUID, dn: "CN=x", displayName: "" } as never;
  it("leaves out a fact that only repeats the name", () => {
    const user = {
      ...(base as object),
      displayName: "Administrator",
      samAccountName: "Administrator",
    };
    expect(identityLine("users", user as never)).toBe("User");
    const group = {
      ...(base as object),
      displayName: "Domain Admins",
      samAccountName: "Domain Admins",
      groupScope: "global",
      groupType: "security",
    };
    expect(identityLine("groups", group as never)).toBe("Group · Global · Security");
  });
  it("keeps an account name that differs from the name", () => {
    const user = { ...(base as object), displayName: "Ada Lovelace", samAccountName: "ada" };
    expect(identityLine("users", user as never)).toBe("User · ada");
  });
});
