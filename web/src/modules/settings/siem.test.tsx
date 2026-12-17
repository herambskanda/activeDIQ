// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { API_BASE_URL, createApiClient } from "../../api/client";
import { collectContributions } from "../../app/modules";
import { settingsModule } from ".";
import { IntegrationsPage, SiemDetailPage } from "./siem-pages";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const ID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";
const tls = {
  id: ID,
  host: "siem.lab.test",
  port: 6514,
  transport: "tls",
  tlsVerified: true,
  plaintextOptIn: false,
};
const tcp = {
  id: "4f2504e0-4f89-11d3-9a0c-0305e82c3302",
  host: "old.lab.test",
  port: 514,
  transport: "tcp",
  tlsVerified: false,
  plaintextOptIn: true,
  warning: "Events cross the network unencrypted.",
};

let calls: { method: string; path: string }[];
let answer: (path: string) => Response;
let container: HTMLElement;
let root: Root;
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": status >= 400 ? "application/problem+json" : "application/json" },
  });
const client = createApiClient({
  baseUrl: "http://localhost/api/v1",
  fetch: async (r) => {
    const path = new URL(r.url).pathname.replace(API_BASE_URL, "");
    calls.push({ method: r.method, path });
    return answer(path);
  },
});
beforeEach(() => {
  calls = [];
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});
afterEach(() => {
  act(() => root.unmount());
  container.remove();
});
const flush = async () => {
  for (let i = 0; i < 6; i++) await act(async () => new Promise((r) => setTimeout(r, 0)));
};
const text = () => document.body.textContent ?? "";

describe("SIEM destinations", () => {
  it("registers the page gated by siem.destination.read", () => {
    const got = collectContributions([settingsModule]);
    expect(got.nav.find((n) => n.id === "settings.integrations")).toMatchObject({
      route: "/settings/integrations",
      requires: "siem.destination.read",
      section: "settings",
    });
    expect(got.routes.map((r) => r.path)).toContain("/settings/integrations/siem/*");
  });

  it("lists destinations read-only, with a link to each and a warning chip for plaintext", async () => {
    answer = () => json(200, { items: [tls, tcp] });
    act(() => root.render(<IntegrationsPage client={client} />));
    expect(document.querySelector('[aria-label="Loading SIEM destinations"]')).not.toBeNull();
    await flush();
    expect(text()).toContain("siem.lab.test");
    expect(text()).toContain("Not verified");
    expect(document.querySelector("tbody a")?.getAttribute("href")).toBe(
      `/settings/integrations/siem/${ID}`,
    );
    expect(document.querySelectorAll("button")).toHaveLength(0);
    expect(calls.every((c) => c.method === "GET")).toBe(true);
  });

  it("shows the empty, no-access and error states", async () => {
    answer = () => json(200, { items: [] });
    act(() => root.render(<IntegrationsPage client={client} />));
    await flush();
    expect(text()).toContain("No SIEM destination is set");
    answer = () => json(403, { type: "about:blank", title: "Forbidden", status: 403 });
    act(() =>
      root.render(
        <IntegrationsPage
          client={createApiClient({
            baseUrl: "http://localhost/api/v1",
            fetch: async () => answer(""),
          })}
        />,
      ),
    );
    await flush();
    expect(text()).toContain("You do not have access to SIEM destinations");
    answer = () => json(500, { type: "about:blank", title: "Down", status: 500 });
    act(() =>
      root.render(
        <IntegrationsPage
          client={createApiClient({
            baseUrl: "http://localhost/api/v1",
            fetch: async () => answer(""),
          })}
        />,
      ),
    );
    await flush();
    expect(text()).toContain("Down");
    expect([...document.querySelectorAll("button")].map((b) => b.textContent)).toEqual([
      "Try again",
    ]);
  });

  it("shows one destination, including the server's warning", async () => {
    window.history.replaceState(null, "", `/settings/integrations/siem/${tcp.id}`);
    answer = () => json(200, tcp);
    act(() => root.render(<SiemDetailPage client={client} />));
    await flush();
    expect(calls[0]?.path).toBe(`/notify/siem-destinations/${tcp.id}`);
    expect(text()).toContain("SIEM destination old.lab.test");
    expect(text()).toContain("Events cross the network unencrypted.");
    expect(text()).toContain("TCP (unencrypted)");
  });

  it("says a destination was not found on 404", async () => {
    window.history.replaceState(null, "", `/settings/integrations/siem/${ID}`);
    answer = () => json(404, { type: "about:blank", title: "Not found", status: 404 });
    act(() => root.render(<SiemDetailPage client={client} />));
    await flush();
    expect(text()).toContain("This SIEM destination was not found");
  });
});
