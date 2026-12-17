import { describe, expect, it } from "vitest";

import type {
  DirectorySearchChip,
  DirectorySearchHit,
  DirectorySearchResult,
} from "./palette-wiring";
import {
  buildPaletteGroups,
  formatDate,
  hitHref,
  indexHits,
  formatTime,
  isRecoveryPassword,
  isRefusedQuery,
  looksLikeRecoveryPasswordPrefix,
  showAllHref,
  mapHitToPaletteItem,
  suggestedPages,
  mapStatusChip,
  matchPages,
  RECOVERY_PASSWORD_MESSAGE,
} from "./palette-wiring";
import { collectContributions, matchRoute, type PaletteEntry, type RouteSpec } from "./modules";
import { webModules } from "./modules.gen";

describe("palette-wiring: isRecoveryPassword", () => {
  it("refuses 48-digit recovery passwords in plain, dashed, and full-width formats", () => {
    const plain48 = "123456789012345678901234567890123456789012345678";
    expect(isRecoveryPassword(plain48)).toBe(true);

    const dashed48 = "123456-789012-345678-901234-567890-123456-789012-345678";
    expect(isRecoveryPassword(dashed48)).toBe(true);

    const spaced48 = "123456 789012 345678 901234 567890 123456 789012 345678";
    expect(isRecoveryPassword(spaced48)).toBe(true);

    // Full-width decimal digits
    const fullWidth48 =
      "１２３４５６７８９０１２３４５６７８９０１２３４５６７８９０１２３４５６７８９０１２３４５６７８";
    expect(isRecoveryPassword(fullWidth48)).toBe(true);

    expect(RECOVERY_PASSWORD_MESSAGE).toBe(
      "That looks like a recovery password. Search by the 8-character key ID instead.",
    );
  });

  it("does not refuse 47 digits or normal queries", () => {
    const plain47 = "12345678901234567890123456789012345678901234567";
    expect(isRecoveryPassword(plain47)).toBe(false);
    expect(isRecoveryPassword("alovelace")).toBe(false);
    expect(isRecoveryPassword("Ada Lovelace")).toBe(false);
    expect(isRecoveryPassword("12345678")).toBe(false);
  });
});

describe("palette-wiring: recovery password prefixes", () => {
  const blocks = ["111111", "222222", "333333", "444444", "555555", "666666", "777777", "888888"];

  it.each([
    ["dash", "-"],
    ["space", " "],
    ["no", ""],
  ])("refuses every prefix typed block by block with %s separators", (_name, sep) => {
    // From the first complete block plus its separator onward; with no separators, from the ninth digit.
    let typed = "";
    for (const [i, b] of blocks.entries()) {
      typed += (i > 0 ? sep : "") + b;
      const withSep = typed + sep;
      if (sep !== "") expect(isRefusedQuery(withSep), withSep).toBe(true);
      if (sep === "" && typed.length >= 9) expect(isRefusedQuery(typed), typed).toBe(true);
      if (i > 0) expect(isRefusedQuery(typed), typed).toBe(true);
    }
  });

  // T-1269: the separator class is every punctuation, symbol, white space and invisible format
  // character, not only dashes. Mirrors Test_Prepare_recovery_password_any_separator in searchkey.
  const separators = [
    ".",
    "_",
    "/",
    ":",
    ";",
    ",",
    "|",
    "\\",
    "+",
    "=",
    "*",
    "#",
    "~",
    "^",
    "$",
    "%",
    "&",
    "@",
    "!",
    "?",
    "(",
    ")",
    "[",
    "]",
    "{",
    "}",
    "<",
    ">",
    "'",
    '"',
    "`",
    "·",
    "。",
    "．",
    "＿",
    "／",
    "：",
    "、",
    "‐",
    "–",
    "—",
    "−",
    "\u200b",
    "\u00ad",
    "\u2060",
    "\t",
    "\u00a0",
    "\u3000",
    "\u0001",
    " - ",
    ".-",
    "._/",
    " . ",
    "\u200b-\u200b",
  ];
  const digitSets = [
    ["ASCII", blocks],
    [
      "Devanagari",
      blocks.map((b) => [...b].map((d) => String.fromCodePoint(0x966 + Number(d))).join("")),
    ],
    [
      "full-width",
      blocks.map((b) => [...b].map((d) => String.fromCodePoint(0xff10 + Number(d))).join("")),
    ],
  ] as const;

  it.each(separators.flatMap((sep) => digitSets.map(([name, bs]) => [sep, name, bs] as const)))(
    "refuses the whole password and every typed prefix past 6 digits with separator %j in %s digits",
    (sep, _name, bs) => {
      expect(isRecoveryPassword(bs.join(sep))).toBe(true);
      expect(isRefusedQuery(bs.join(sep))).toBe(true);
      // Typed key by key: once a prefix holds more than 6 digits with a separator between digits,
      // or a complete first block plus a separator, it is refused and so is every longer one.
      const full = bs.join(sep);
      for (let n = 1; n <= full.length; n++) {
        const prefix = full.slice(0, n);
        const norm = prefix.normalize("NFKC");
        const digits = (norm.match(/\p{Nd}/gu) ?? []).length;
        const interior = /\p{Nd}[^\p{Nd}]+\p{Nd}/u.test(norm);
        if (digits > 6 && interior)
          expect(isRefusedQuery(prefix), JSON.stringify(prefix)).toBe(true);
      }
    },
  );

  it("refuses mixed punctuation", () => {
    const mixed = "111111.222222_333333/444444:555555;666666,777777|888888";
    expect(isRecoveryPassword(mixed)).toBe(true);
    expect(isRefusedQuery("111111.222222_")).toBe(true);
    expect(isRefusedQuery("111111.222")).toBe(true);
    expect(isRefusedQuery("1111111.2")).toBe(true);
    expect(isRefusedQuery("111111/")).toBe(true);
  });

  it("does not refuse 47 digits as a recovery password, nor a letter or mark that ends the run", () => {
    expect(isRecoveryPassword("1".repeat(46) + ".1")).toBe(false);
    expect(isRecoveryPassword("1".repeat(24) + "_x_" + "1".repeat(24))).toBe(false);
    expect(isRecoveryPassword("1".repeat(24) + "\u0301" + "1".repeat(24))).toBe(false);
  });

  it("refuses full-width digits the same way", () => {
    expect(looksLikeRecoveryPasswordPrefix("１１１１１１-２２２２２２")).toBe(true);
    expect(looksLikeRecoveryPasswordPrefix("１１１１１１ ")).toBe(true);
    expect(looksLikeRecoveryPasswordPrefix("１２３４５６７８９")).toBe(true);
  });

  it("still allows an 8-digit key ID, a lone 6-digit number and ordinary names", () => {
    for (const q of [
      "12345678",
      "12345678 ",
      "111111",
      "alovelace",
      "Ada Lovelace",
      "jsmith2",
      "A1B2C3D4",
    ]) {
      expect(isRefusedQuery(q), q).toBe(false);
    }
  });

  // T-1284: a label in front of the password must not be a way past the prefix guard. Typed key by
  // key, no prefix holding more than the first 6 digits may be sent.
  const labels = [
    "pw: ",
    "x ",
    "x",
    "recovery key = ",
    "pw:",
    "BitLocker pw - ",
    "ключ: ",
    "パス ",
  ];
  const labelSeps = ["-", " ", ".", "_", "/", "\u2013", "\u200b"];

  function digitsIn(s: string): number {
    return (s.normalize("NFKC").match(/\p{Nd}/gu) ?? []).length;
  }

  it.each(
    labels.flatMap((label) =>
      labelSeps.flatMap((sep) => digitSets.map(([name, bs]) => [label, sep, name, bs] as const)),
    ),
  )(
    "label %j: typed key by key with separator %j in %s digits, nothing past 6 digits is sent",
    (label, sep, _name, bs) => {
      const full = label + bs.join(sep);
      const chars = Array.from(full);
      for (let n = 1; n <= chars.length; n++) {
        const prefix = chars.slice(0, n).join("");
        if (!isRefusedQuery(prefix)) {
          // This prefix would be sent: it may hold at most the first 6 digits of the password,
          // plus at most the label's own characters, never a 7th digit of the password.
          expect(digitsIn(prefix), JSON.stringify(prefix)).toBeLessThanOrEqual(8);
          // With a separator in the password, the sendable prefix never goes past 6 digits.
          if (sep !== "") expect(digitsIn(prefix), JSON.stringify(prefix)).toBeLessThanOrEqual(6);
        }
      }
      expect(isRecoveryPassword(full)).toBe(true);
      expect(isRefusedQuery(full)).toBe(true);
    },
  );

  it("refuses a label followed by a password with no separators from the ninth digit", () => {
    const full = "pw: " + blocks.join("");
    for (let n = 1; n <= full.length; n++) {
      const prefix = full.slice(0, n);
      if (!isRefusedQuery(prefix)) expect(digitsIn(prefix), prefix).toBeLessThanOrEqual(8);
    }
  });

  it("refuses the examples from the bug: 'x 111111-…' and 'pw: 111111-…' at every length from 7 digits", () => {
    for (const label of ["x ", "pw: "]) {
      const full = label + blocks.join("-");
      for (let n = label.length + 7; n <= full.length; n++) {
        const prefix = full.slice(0, n);
        // 47 digits of 48 is the case the ticket reproduced.
        if (digitsIn(prefix) >= 7 && /\d[^\d]+\d/.test(prefix)) {
          expect(isRefusedQuery(prefix), prefix).toBe(true);
        }
      }
      expect(isRefusedQuery(label + blocks.slice(0, 7).join("-") + "-88888")).toBe(true);
      expect(isRefusedQuery(label + blocks.slice(0, 7).join("-") + "-8888888")).toBe(true);
    }
  });

  it("still sends ordinary searches that hold letters and a short number", () => {
    for (const q of [
      "host 10",
      "host10",
      "user1234567",
      "user12345678",
      "user 1234567",
      "pw: 12345678",
      "key 12345678",
      "ws-123456",
      "ws 111111",
      "room 111111",
      "dc01 corp",
      "srv-12 rack 4",
      "A1B2C3D4",
      "Ada 42",
      "ada1-2",
      "user 12-34",
    ]) {
      expect(isRefusedQuery(q), q).toBe(false);
    }
  });

  it("looks only at the trailing run: digits before a letter do not count towards the prefix", () => {
    expect(looksLikeRecoveryPasswordPrefix("111111-222222 ada")).toBe(false);
    expect(looksLikeRecoveryPasswordPrefix("ada 111111-")).toBe(true);
    expect(looksLikeRecoveryPasswordPrefix("a\u0301 111111-")).toBe(true);
    expect(looksLikeRecoveryPasswordPrefix("")).toBe(false);
  });

  it("showAllHref gives no destination for a refused query, and builds the URL otherwise", () => {
    expect(showAllHref("111111-222222", "users")).toBeUndefined();
    expect(showAllHref("111111-222222", "exact")).toBeUndefined();
    expect(showAllHref(" ada ", "exact")).toBe("/search?q=ada");
    expect(showAllHref("ada", "users")).toBe("/search?q=ada&type=users");
  });
});

describe("palette-wiring: formatters and status chips", () => {
  it("formats time and date predictably in UTC", () => {
    expect(formatTime("2026-11-01T09:12:00Z")).toBe("09:12");
    expect(formatDate("2026-11-01T09:12:00Z")).toBe("1 Nov");
    expect(formatDate("2027-03-31T00:00:00Z")).toBe("31 Mar");
  });

  it("maps every status chip kind correctly", () => {
    const lockedWithTime: DirectorySearchChip = { kind: "locked", at: "2026-11-01T09:12:00Z" };
    expect(mapStatusChip(lockedWithTime)).toEqual({ tone: "warn", label: "Locked 09:12" });

    const lockedNoTime: DirectorySearchChip = { kind: "locked" };
    expect(mapStatusChip(lockedNoTime)).toEqual({ tone: "warn", label: "Locked" });

    const disabled: DirectorySearchChip = { kind: "disabled" };
    expect(mapStatusChip(disabled)).toEqual({ tone: "muted", label: "Disabled" });

    const expired: DirectorySearchChip = { kind: "passwordExpired" };
    expect(mapStatusChip(expired)).toEqual({ tone: "crit", label: "Password expired" });

    const expiresIn3d: DirectorySearchChip = { kind: "passwordExpiresInDays", days: 3 };
    expect(mapStatusChip(expiresIn3d)).toEqual({
      tone: "warn",
      label: "Password expires in 3 days",
    });

    const acctExpires: DirectorySearchChip = {
      kind: "accountExpires",
      at: "2027-03-31T00:00:00Z",
    };
    expect(mapStatusChip(acctExpires)).toEqual({ tone: "warn", label: "Expires 31 Mar" });

    const deleted: DirectorySearchChip = { kind: "deleted", at: "2026-10-01T16:42:00Z" };
    expect(mapStatusChip(deleted)).toEqual({ tone: "muted", label: "Deleted 1 Oct" });

    const tier0: DirectorySearchChip = { kind: "tier0" };
    expect(mapStatusChip(tier0)).toEqual({ tone: "crit", label: "TIER 0" });

    const cloudOnly: DirectorySearchChip = { kind: "cloudOnly" };
    expect(mapStatusChip(cloudOnly)).toEqual({ tone: "muted", label: "Cloud only" });
  });
});

describe("palette-wiring: mapHitToPaletteItem", () => {
  it("maps user hit with secondary identifier, disambiguator, and chips", () => {
    const hit: DirectorySearchHit = {
      objectId: "00000000-0000-4000-8000-000000000001",
      type: "users",
      displayName: "Priya Raman",
      samAccountName: "praman",
      userPrincipalName: "priya.raman@corp.example.test",
      distinguishedName: "CN=Priya Raman,OU=Staff,DC=corp,DC=example,DC=test",
      domain: "corp.example.test",
      matchClass: "exact",
      disambiguator: {
        title: "Service desk lead",
        office: "London",
      },
      status: [{ kind: "locked", at: "2026-11-01T09:12:00Z" }],
      highlights: [],
    };

    const item = mapHitToPaletteItem(hit);
    expect(item.id).toBe("00000000-0000-4000-8000-000000000001");
    expect(item.typeTag).toBe("User");
    expect(item.name).toBe("Priya Raman");
    expect(item.identifier).toBe("praman · priya.raman@corp.example.test");
    expect(item.disambiguator).toBe("Service desk lead · London");
    expect(item.dn).toBe("CN=Priya Raman,OU=Staff,DC=corp,DC=example,DC=test");
    expect(item.domain).toBe("corp.example.test");
    expect(item.chips).toEqual([{ tone: "warn", label: "Locked 09:12" }]);
  });

  it("does not show the DN or the account name again when the name already is it", () => {
    const dn = "CN=Ghost,OU=Staff,DC=corp,DC=example,DC=test";
    const noName = mapHitToPaletteItem({
      objectId: "00000000-0000-4000-8000-000000000002",
      type: "groups",
      displayName: "",
      distinguishedName: dn,
      matchClass: "prefix",
      highlights: [],
    } as unknown as DirectorySearchHit);
    expect(noName.name).toBe(dn);
    expect(noName.dn).toBeUndefined();
    const same = mapHitToPaletteItem({
      objectId: "00000000-0000-4000-8000-000000000003",
      type: "groups",
      displayName: "Domain Admins",
      samAccountName: "Domain Admins",
      matchClass: "prefix",
      highlights: [],
    } as unknown as DirectorySearchHit);
    expect(same.identifier).toBeUndefined();
  });
});

describe("palette-wiring: suggestedPages", () => {
  it("offers the registered pages whose route exists, and nothing when none does", () => {
    const routes: RouteSpec[] = [{ path: "/reports", component: () => null }];
    const entries: PaletteEntry[] = [
      { id: "a", label: "Reports", keywords: [], route: "/reports" },
      { id: "b", label: "Gone", keywords: [], route: "/gone" },
    ];
    expect(suggestedPages(entries, routes)).toEqual([
      { id: "pages", label: "Pages", items: [{ id: "page:a", typeTag: "Page", name: "Reports" }] },
    ]);
    expect(suggestedPages(entries, [])).toEqual([]);
  });
});

describe("palette-wiring: matchPages and buildPaletteGroups", () => {
  const routes: RouteSpec[] = [
    { path: "/directory/users", component: () => null },
    { path: "/reports", component: () => null },
    { path: "/reports/*", component: () => null },
  ];

  const paletteEntries: PaletteEntry[] = [
    {
      id: "directory.search-users",
      label: "Search users",
      keywords: ["find", "user", "account", "people"],
      route: "/directory/users",
    },
    {
      id: "reports.library",
      label: "Reports library",
      keywords: ["definitions", "compliance"],
      route: "/reports",
    },
    {
      id: "dead.page",
      label: "Nonexistent screen",
      keywords: ["ghost"],
      route: "/nonexistent-route",
    },
  ];

  it("lists only registered entries whose route exists and matches query", () => {
    // Match by label
    const byLabel = matchPages(paletteEntries, routes, "reports");
    expect(byLabel).toHaveLength(1);
    expect(byLabel[0]?.name).toBe("Reports library");

    // Match by keyword
    const byKeyword = matchPages(paletteEntries, routes, "people");
    expect(byKeyword).toHaveLength(1);
    expect(byKeyword[0]?.name).toBe("Search users");

    // Ghost route is ignored even if keyword matches
    const ghost = matchPages(paletteEntries, routes, "ghost");
    expect(ghost).toHaveLength(0);
  });

  it("shows no invented count when the server sent none, only that there is more", () => {
    const hit = (n: number) => ({
      objectId: `g-${n}`,
      type: "groups" as const,
      displayName: `G${n}`,
      distinguishedName: `CN=G${n},DC=corp,DC=test`,
      domain: "corp.test",
      matchClass: "prefix" as const,
      status: [],
      highlights: [],
    });
    const groups = buildPaletteGroups(
      {
        asOf: null,
        refine: false,
        groups: [{ type: "groups", more: true, items: [hit(1), hit(2), hit(3)] }],
      } as DirectorySearchResult,
      [],
      [],
      "g",
    );
    expect(groups[0]?.total).toBeUndefined();
    expect(groups[0]?.more).toBe(true);
  });

  it("builds groups in order: Exact first, then Users, Groups, Computers, Contacts, Pages", () => {
    const mockResult: DirectorySearchResult = {
      asOf: "2026-11-01T15:00:00Z",
      refine: false,
      groups: [
        {
          type: "users",
          count: 6,
          items: [
            {
              objectId: "u-exact",
              type: "users",
              displayName: "Exact User",
              samAccountName: "euser",
              distinguishedName: "CN=Exact User,DC=corp,DC=test",
              domain: "corp.test",
              matchClass: "exact",
              status: [],
              highlights: [],
            },
            {
              objectId: "u-prefix",
              type: "users",
              displayName: "Prefix User",
              samAccountName: "puser",
              distinguishedName: "CN=Prefix User,DC=corp,DC=test",
              domain: "corp.test",
              matchClass: "prefix",
              status: [],
              highlights: [],
            },
          ],
        },
        {
          type: "groups",
          count: 1,
          items: [
            {
              objectId: "g-1",
              type: "groups",
              displayName: "Engineers",
              samAccountName: "GG-Engineers",
              distinguishedName: "CN=Engineers,DC=corp,DC=test",
              domain: "corp.test",
              matchClass: "prefix",
              status: [],
              highlights: [],
            },
          ],
        },
      ],
    };

    const groups = buildPaletteGroups(mockResult, paletteEntries, routes, "user");
    expect(groups.map((g) => g.id)).toEqual(["exact", "users", "groups", "pages"]);
    expect(groups[0]?.label).toBe("Exact");
    expect(groups[0]?.items[0]?.name).toBe("Exact User");
    expect(groups[1]?.label).toBe("Users");
    expect(groups[1]?.items[0]?.name).toBe("Prefix User");
    expect(groups[2]?.label).toBe("Groups");
    expect(groups[3]?.label).toBe("Pages");
    // Verify no actions group exists
    expect(groups.some((g) => g.id === "actions")).toBe(false);
  });
});

describe("palette-wiring: the real registered entries", () => {
  it("every palette entry the console boots with resolves to a registered route", () => {
    const { routes, palette } = collectContributions(webModules);
    expect(palette.length).toBeGreaterThan(0);
    for (const entry of palette) {
      expect(matchRoute(routes, entry.route), `${entry.id} -> ${entry.route}`).toBeDefined();
    }
  });

  it("every real entry is offered as a Pages row when its label is typed", () => {
    const { routes, palette } = collectContributions(webModules);
    for (const entry of palette) {
      const rows = matchPages(palette, routes, entry.label);
      expect(
        rows.map((r) => r.id),
        entry.id,
      ).toContain(`page:${entry.id}`);
    }
  });
});

describe("palette-wiring: hit destinations", () => {
  const base = {
    objectId: "o-1",
    displayName: "Priya · Raman",
    distinguishedName: "CN=P,DC=corp,DC=test",
    domain: "corp.test",
    matchClass: "exact" as const,
    status: [],
    highlights: [],
  };

  it("opens every kind on its object page", () => {
    for (const type of ["users", "groups", "computers", "contacts"] as const) {
      expect(hitHref({ ...base, type, samAccountName: "x" })).toBe(`/directory/${type}/o-1`);
    }
  });

  it("sends a gMSA to the full results, never to a computer page", () => {
    expect(
      hitHref({ ...base, type: "computers", samAccountName: "svc$", managedServiceAccount: true }),
    ).toBe("/search?q=svc%24&type=computers");
  });

  it("indexes the hits of every group by object id", () => {
    const map = indexHits({
      asOf: null,
      refine: false,
      groups: [
        { type: "users", count: 1, items: [{ ...base, objectId: "a", type: "users" }] },
        { type: "groups", count: 1, items: [{ ...base, objectId: "b", type: "groups" }] },
      ],
    } as DirectorySearchResult);
    expect([...map.keys()]).toEqual(["a", "b"]);
  });
});

describe("palette-wiring: a stray character typed inside a recovery password (T-1288)", () => {
  const block = (d: string) => d.repeat(6);
  const digitSets: Array<[string, string]> = [
    ["ascii", "0123456789"],
    ["full-width", "０１２３４５６７８９"],
    ["devanagari", "०१२३४५६७८९"],
  ];
  const strays = ["x", "Q", "é", "́", "я", "ー"];

  it.each(digitSets)("sends no more than 6 digits at any stray position (%s)", (_n, ds) => {
    const blocks = Array.from({ length: 8 }, (_, i) => block(ds[i + 1] as string));
    for (const sep of ["-", " ", ".", "–"]) {
      const pw = blocks.join(sep);
      for (const stray of strays) {
        for (let at = 1; at <= pw.length; at++) {
          const typed = pw.slice(0, at) + stray + pw.slice(at);
          let sent = 0;
          for (let n = 1; n <= typed.length; n++) {
            const prefix = typed.slice(0, n);
            if (isRefusedQuery(prefix)) continue;
            sent = Math.max(sent, (prefix.normalize("NFKC").match(/\p{Nd}/gu) ?? []).length);
          }
          expect(sent, `${sep} ${stray} @${at}`).toBeLessThanOrEqual(6);
        }
      }
    }
  });

  it("refuses the exact example from the bug", () => {
    expect(isRefusedQuery("111111-222222-33x")).toBe(true);
    expect(isRefusedQuery("111111-222222-33x3")).toBe(true);
    expect(isRefusedQuery("111x111-222222")).toBe(true);
    expect(isRefusedQuery("111111-222222-x")).toBe(true);
    expect(isRefusedQuery("111111-222222- x")).toBe(true);
    expect(isRefusedQuery("111111-222222-33-x")).toBe(true);
  });

  it("declared limit: two stray characters in a row read as a word", () => {
    expect(isRefusedQuery("111111-222222-33xy")).toBe(false);
  });

  it("still sends ordinary searches, an 8-character key ID and a word after digits", () => {
    for (const q of [
      "12345B78",
      "1A2B3C4D",
      "AB12CD34",
      "123456x",
      "x123456",
      "111111-222222 ada",
      "host 10",
      "room 111111",
      "pw: 12345678",
      "user1234567",
      "ws-12345",
      "ada1-2",
      "srv-12 rack 4",
    ]) {
      expect(isRefusedQuery(q), q).toBe(false);
    }
  });
});
