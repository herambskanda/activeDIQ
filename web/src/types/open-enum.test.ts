import { describe, expect, it } from "vitest";
import { createApiClient, unwrap } from "../api/client";
import type { components } from "../api/schema.gen";

type DirectorySearchHit = components["schemas"]["DirectorySearchHit"];

// openapi-fetch maps a response through `Readable<T>`, which used to rebuild the open-enum member
// `(string & {})` as a copy of `String`. Assigning the data to the declared type is the compile-time
// proof that open enums flow through `unwrap()` unchanged (tsc fails here if the helper shim in
// `openapi-typescript-helpers.d.ts` stops applying); the run proves a value from a newer server survives.
describe("open enums in responses", () => {
  it("reach the declared type without a cast, known value or not", async () => {
    const wire = {
      groups: [{ type: "users", items: [hit("exact"), hit("a-class-from-a-newer-server")] }],
      refine: false,
      asOf: "2026-11-01T10:00:00Z",
    };
    const client = createApiClient({
      baseUrl: "http://localhost/api/v1",
      fetch: () =>
        Promise.resolve(
          new Response(JSON.stringify(wire), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        ),
    });

    const answer = await unwrap(client.POST("/directory/search", { body: { q: "a" } }));
    const hits: readonly DirectorySearchHit[] = answer.groups.flatMap((g) => g.items);

    expect(hits.map((h) => h.matchClass)).toEqual(["exact", "a-class-from-a-newer-server"]);
  });
});

function hit(matchClass: string) {
  return {
    objectId: "00000000-0000-0000-0000-000000000001",
    type: "users",
    displayName: "Ada",
    distinguishedName: "CN=Ada,DC=example,DC=test",
    domain: "",
    samAccountName: "ada",
    userPrincipalName: "ada@example.test",
    matchClass,
    highlights: [],
    status: [],
  };
}
