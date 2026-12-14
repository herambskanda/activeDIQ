// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it } from "vitest";

import { Reports } from "./Reports";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

afterEach(() => document.body.replaceChildren());

describe("Reports prototype chrome", () => {
  it("shows the interaction counter without a sample-data tag", () => {
    const host = document.createElement("div");
    document.body.append(host);
    act(() => createRoot(host).render(<Reports />));

    expect(host.querySelector(".pt__meter")?.textContent).toContain("Interactions:");
    expect(host.textContent).not.toContain("sample data");
    expect(host.querySelector(".pt__tag")).toBeNull();
  });
});

describe("Reports search combobox", () => {
  function search(query: string) {
    const host = document.createElement("div");
    document.body.append(host);
    act(() => createRoot(host).render(<Reports initial={{ searchOpen: true, query }} />));
    const input = host.querySelector('input[role="combobox"]');
    if (!input) throw new Error("no search combobox");
    return { host, input };
  }

  it("aria-controls only with hits", () => {
    const hit = search("password");
    const list = hit.host.querySelector('[role="listbox"]');
    if (!list) throw new Error("no listbox for a query with hits");
    expect(hit.input.getAttribute("aria-expanded")).toBe("true");
    expect(hit.input.getAttribute("aria-controls")).toBe(list.id);
    document.body.replaceChildren();

    const none = search("zzzzqqqq");
    expect(none.host.querySelector('[role="listbox"]')).toBeNull();
    expect(none.input.getAttribute("aria-expanded")).toBe("false");
    expect(none.input.hasAttribute("aria-controls")).toBe(false);
  });
});
