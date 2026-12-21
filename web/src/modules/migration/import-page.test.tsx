// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { API_BASE_URL, createApiClient } from "../../api/client";
import { collectContributions } from "../../app/modules";
import { migrationModule } from ".";
import { ImportPage } from "./import-page";
import { reasonText } from "./model";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// Fixtures live in tests only.
const JOB = "11111111-1111-4111-8111-111111111111";
const counts = { exact: 1, changed: 0, manual: 1, notSupported: 0 };
const item = (name: string, cls: string, reason: string) => ({
  kind: "column",
  name,
  class: cls,
  reason,
});
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const problem = (status: number, code?: string) =>
  json(
    { type: "about:blank", title: "x", status, errors: code ? [{ in: "body", code }] : [] },
    status,
  );
const page1 = () =>
  json({ items: [item("givenName", "exact", "")], counts, page: { nextCursor: "c2" } });
const page2 = () =>
  json({ items: [item("memberOf", "manual", "separate_action")], counts, page: {} });

let root: Root;
let host: HTMLElement;
let sent: Request[];

beforeEach(() => {
  host = document.body.appendChild(document.createElement("div"));
  root = createRoot(host);
  sent = [];
  window.history.replaceState(null, "", "/migration");
});
afterEach(() => {
  act(() => root.unmount());
  host.remove();
});

const settle = () => act(() => new Promise<void>((r) => setTimeout(r, 20)));

async function render(
  handle: (r: Request, url: URL) => Response | Promise<Response>,
  permissions = ["migration.import"],
) {
  const client = createApiClient({
    baseUrl: `http://console.test${API_BASE_URL}`,
    fetch: async (r) => {
      const url = new URL(r.url);
      if (url.pathname.endsWith("/auth/session")) return json({ permissions });
      sent.push(r);
      return handle(r, url);
    },
  });
  act(() => root.render(<ImportPage client={client} />));
  await settle();
}

async function choose(size?: number) {
  const input = host.querySelector<HTMLInputElement>('input[type="file"]');
  if (!input) throw new Error("no file input");
  const file = new File(["givenName,memberOf\n"], "users.csv", { type: "text/csv" });
  if (size !== undefined) Object.defineProperty(file, "size", { value: size });
  Object.defineProperty(input, "files", { value: [file], configurable: true });
  act(() => void input.dispatchEvent(new Event("change", { bubbles: true })));
  await settle();
}

const button = (text: string) =>
  [...host.querySelectorAll("button")].find((b) => b.textContent?.includes(text));
const click = async (text: string) => {
  act(() => button(text)?.click());
  await settle();
};
const text = () => host.textContent ?? "";

describe("import page", () => {
  it("registers a nav entry that needs migration.import", () => {
    expect(collectContributions([migrationModule]).nav[0]).toMatchObject({
      route: "/migration",
      requires: "migration.import",
    });
  });

  it("starts empty with the sample label and a file button", async () => {
    await render(() => problem(500));
    expect(text()).toContain(
      "The checks are based on the columns ManageEngine documents for its user export.",
    );
    expect(button("Choose a CSV file")).toBeDefined();
    expect(sent).toHaveLength(0);
  });

  it("shows the three steps, an empty review and a sample that uploads the sample file", async () => {
    await render(() => json({ jobId: JOB, columns: 9, counts }, 201));
    expect(text()).toContain("1. Get your export");
    expect(text()).toContain("2. Upload it");
    expect(text()).toContain("3. Review");
    expect(text()).toContain("Nothing to review yet");
    expect(host.querySelector("a[download]")).not.toBeNull();
    await click("Use the sample");
    expect(sent[0]?.method).toBe("POST");
  });

  it("offers nothing without the permission", async () => {
    await render(() => problem(500), []);
    expect(text()).toContain("You cannot import files");
    expect(host.querySelector("button, input")).toBeNull();
  });

  it("shows progress while uploading", async () => {
    await render(() => new Promise<Response>(() => undefined));
    await choose();
    expect(host.querySelector('[role="status"]')?.getAttribute("aria-label")).toContain(
      "users.csv",
    );
  });

  it("uploads raw bytes, reads every page and filters by result", async () => {
    await render((r, url) => {
      if (r.method === "POST") return json({ jobId: JOB, columns: 2, counts }, 201);
      return url.searchParams.get("cursor") === "c2" ? page2() : page1();
    });
    await choose();
    expect(sent[0]?.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(window.location.search).toBe(`?job=${JOB}`);
    expect(text()).toContain("users.csv · 2 columns checked · nothing in your directory");
    expect(host.querySelectorAll("tbody tr")).toHaveLength(2);
    expect(text()).toContain("Done as a separate step");
    expect(button("Upload another file")).toBeDefined();
    await click("You decide");
    expect(host.querySelectorAll("tbody tr")).toHaveLength(1);
    expect(window.location.search).toContain("show=manual");
  });

  it("keeps the loaded rows when a later page fails, and retry resumes there", async () => {
    window.history.replaceState(null, "", `/migration?job=${JOB}`);
    let fail = true;
    await render((_, url) => {
      if (url.searchParams.get("cursor") !== "c2") return page1();
      return fail ? problem(500) : page2();
    });
    expect(text()).toContain("Only 1 column is shown");
    expect(host.querySelectorAll("tbody tr")).toHaveLength(1);
    fail = false;
    await click("Try again");
    expect(host.querySelectorAll("tbody tr")).toHaveLength(2);
    expect(text()).not.toContain("Only 1 column");
    expect(sent).toHaveLength(3);
  });

  it("retries a report that failed to load at all", async () => {
    window.history.replaceState(null, "", `/migration?job=${JOB}`);
    await render(() => problem(500));
    expect(text()).toContain("The report could not be loaded");
    expect(button("Try again")).toBeDefined();
  });

  it("says a missing import was not found, without a retry", async () => {
    window.history.replaceState(null, "", `/migration?job=${JOB}`);
    await render(() => problem(404));
    expect(text()).toContain("This import was not found");
    expect(button("Try again")).toBeUndefined();
  });

  it.each([
    [400, "secret_column", "password-like column"],
    [400, "unrecognised_header", "does not look like an ADManager Plus"],
    [400, "unreadable_file", "could not be read"],
    [409, undefined, "cannot start right now"],
    [413, undefined, "too large"],
    [403, undefined, "You cannot import files"],
    [500, undefined, "The upload did not finish"],
  ])("explains an upload refused with %i %s", async (status, code, message) => {
    await render(() => problem(status, code));
    await choose();
    expect(host.querySelector('[role="alert"]')?.textContent).toContain(message);
    if (code === "secret_column") expect(text()).toContain("Nothing was stored");
    expect(button("Choose a CSV file")).toBeDefined();
  });

  it("refuses a file over 10 MiB without sending it", async () => {
    await render(() => problem(500));
    await choose(10 * 1024 * 1024 + 1);
    expect(text()).toContain("The file is too large");
    expect(sent).toHaveLength(0);
  });
});

describe("reason codes", () => {
  it.each([
    ["set_at_create_only", "only when the user is created"],
    ["separate_action", "separate step"],
    ["chosen_by_id_not_by_name", "instead of by name"],
    ["naming_not_mapped", "Naming rules"],
    ["column_not_recognised", "does not recognise"],
    ["attribute_not_writable", "cannot write this yet"],
    ["something_new", "cannot carry this over"],
  ])("%s has a plain sentence", (code, words) => {
    expect(reasonText(code)).toContain(words);
  });

  it("says nothing for an exact column", () => {
    expect(reasonText("")).toBe("");
  });
});
