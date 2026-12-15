import { describe, expect, it } from "vitest";

import { objectName } from "./object-name";

describe("objectName", () => {
  it("is the display name, else the account name, the name, then the DN", () => {
    const all = {
      displayName: "Pat Example",
      samAccountName: "pexample",
      name: "Pat",
      distinguishedName: "CN=Pat,DC=example,DC=test",
    };
    expect(objectName(all)).toBe("Pat Example");
    expect(objectName({ ...all, displayName: "" })).toBe("pexample");
    expect(objectName({ ...all, displayName: "", samAccountName: "" })).toBe("Pat");
    expect(objectName({ displayName: "", distinguishedName: all.distinguishedName })).toBe(
      all.distinguishedName,
    );
  });
});
