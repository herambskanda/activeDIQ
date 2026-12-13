// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Console } from "./Console";
import { SAMPLE_CODE } from "./fixtures";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

afterEach(() => document.body.replaceChildren());

function mount(initial: React.ComponentProps<typeof Console>["initial"] = {}) {
  const host = document.createElement("div");
  document.body.append(host);
  act(() => createRoot(host).render(<Console initial={initial} />));
  return host;
}

describe("Console prototype banner (CEO Q-A, 2026-12-07)", () => {
  it("has no 'Prototype · sample data' label but keeps the interaction counter", () => {
    const host = mount();
    const meter = host.querySelector(".pt__meter");
    expect(meter).not.toBeNull();
    expect(meter?.textContent?.toLowerCase()).not.toContain("sample data");
    expect(meter?.textContent).toContain("Interactions this task: 0 of 7");
  });

  it("counts interactions and Restart resets the counter and the stage count", () => {
    const host = mount({ user: "priya.raman" });
    const stage = () => host.querySelector(".pt__meter")?.textContent ?? "";
    expect(stage()).toContain("From the user page: 0 of 3");
    const reset = [...host.querySelectorAll("button")].find((b) =>
      b.textContent?.includes("Reset & unlock"),
    );
    if (!reset) throw new Error("no Reset & unlock button on the user page");
    act(() => reset.click());
    expect(stage()).toContain("Interactions this task: 1 of 7");
    const restart = [...host.querySelectorAll("button")].find((b) => b.textContent === "Restart");
    if (!restart) throw new Error("no Restart button");
    act(() => restart.click());
    expect(stage()).toContain("Interactions this task: 0 of 7");
    expect(stage()).toContain("No interactions yet");
  });

  it("resets and unlocks from the user page in 3 interactions", () => {
    const host = mount({ user: "priya.raman" });
    const text = () => host.querySelector(".pt__meter")?.textContent ?? "";
    const reset = [...host.querySelectorAll("button")].find((b) =>
      b.textContent?.includes("Reset & unlock"),
    );
    if (!reset) throw new Error("no Reset & unlock button");
    act(() => reset.click());
    const code = document.querySelector<HTMLInputElement>("input#code");
    if (!code) throw new Error("no code field");
    const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    act(() => {
      setValue?.call(code, SAMPLE_CODE);
      code.dispatchEvent(new Event("input", { bubbles: true }));
    });
    const form = document.querySelector<HTMLFormElement>("form.pt__form");
    if (!form) throw new Error("no form");
    act(() => form.requestSubmit());
    expect(text()).toContain("From the user page: 3 of 3");
    expect(document.body.textContent).toMatch(/unlocked/i);
  });
});

describe("Console search combobox", () => {
  afterEach(() => vi.useRealTimers());

  function search(query: string, failFirstSearch = false, settle = true) {
    vi.useFakeTimers();
    const host = document.createElement("div");
    document.body.append(host);
    act(() =>
      createRoot(host).render(
        <Console initial={{ searchOpen: true, query }} failFirstSearch={failFirstSearch} />,
      ),
    );
    if (settle) act(() => void vi.runOnlyPendingTimers());
    const input = host.querySelector('input[role="combobox"]');
    if (!input) throw new Error("no search combobox");
    return { host, input };
  }

  it("combobox points at the list while it shows", () => {
    const { host, input } = search("priya");
    const list = host.querySelector('[role="listbox"]');
    if (!list) throw new Error("no listbox for a query with matches");
    expect(input.getAttribute("aria-expanded")).toBe("true");
    expect(input.getAttribute("aria-controls")).toBe(list.id);
  });

  it.each([
    ["no match", "zzzzqqqq", false, true],
    ["loading", "priya", false, false],
    ["error", "priya", true, true],
    ["idle", "", false, true],
  ])("no aria-controls without a list: %s", (_state, query, fail, settle) => {
    const { host, input } = search(query, fail, settle);
    expect(host.querySelector('[role="listbox"]')).toBeNull();
    expect(input.getAttribute("aria-expanded")).toBe("false");
    for (const el of host.querySelectorAll("[aria-controls]")) {
      // The tab strips point at their own panel; only ids that exist are allowed.
      expect(document.getElementById(el.getAttribute("aria-controls") ?? "")).not.toBeNull();
    }
    expect(input.hasAttribute("aria-controls")).toBe(false);
  });
});
