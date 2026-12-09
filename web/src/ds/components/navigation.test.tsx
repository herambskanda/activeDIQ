// @vitest-environment jsdom
import { act, useState } from "react";
import { createRoot } from "react-dom/client";
import { describe, expect, it, vi } from "vitest";

import { Breadcrumb, Tabs } from "./index";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

function render(node: React.ReactNode): HTMLElement {
  const host = document.createElement("div");
  document.body.append(host);
  act(() => createRoot(host).render(node));
  return host;
}

const key = (el: Element, k: string) =>
  act(() => {
    el.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true }));
  });

function Harness({ onChange }: { readonly onChange?: (id: string) => void }) {
  const [value, setValue] = useState("overview");
  return (
    <Tabs
      label="Object"
      value={value}
      onChange={(id) => {
        setValue(id);
        onChange?.(id);
      }}
      tabs={[
        { id: "overview", label: "Overview", panel: <p>over</p> },
        { id: "attributes", label: "Attributes", panel: <p>attrs</p> },
        { id: "history", label: "History", panel: <p>hist</p> },
      ]}
    />
  );
}

describe("Tabs", () => {
  it("is a labelled tablist whose tabs control their panels, with one tab in the tab order", () => {
    const host = render(<Harness />);
    const list = host.querySelector('[role="tablist"]');
    expect(list?.getAttribute("aria-label")).toBe("Object");
    const tabs = [...host.querySelectorAll<HTMLElement>('[role="tab"]')];
    expect(tabs.map((t) => t.getAttribute("aria-selected"))).toEqual(["true", "false", "false"]);
    expect(tabs.map((t) => t.tabIndex)).toEqual([0, -1, -1]);
    const panel = host.querySelector<HTMLElement>('[role="tabpanel"]');
    expect(panel?.id).toBe(tabs[0]?.getAttribute("aria-controls"));
    expect(panel?.getAttribute("aria-labelledby")).toBe(tabs[0]?.id);
    expect(panel?.textContent).toBe("over");
    expect(host.querySelectorAll('[role="tabpanel"]')).toHaveLength(1);
  });

  it("moves with the arrow keys, wraps, and Home and End jump; focus follows the selection", () => {
    const onChange = vi.fn();
    const host = render(<Harness onChange={onChange} />);
    const tab = (n: number) => host.querySelectorAll<HTMLElement>('[role="tab"]')[n] as HTMLElement;
    key(tab(0), "ArrowRight");
    expect(tab(1).getAttribute("aria-selected")).toBe("true");
    expect(document.activeElement).toBe(tab(1));
    key(tab(1), "End");
    expect(onChange).toHaveBeenLastCalledWith("history");
    key(tab(2), "ArrowRight");
    expect(onChange).toHaveBeenLastCalledWith("overview");
    key(tab(0), "ArrowLeft");
    expect(onChange).toHaveBeenLastCalledWith("history");
    key(tab(2), "Home");
    expect(onChange).toHaveBeenLastCalledWith("overview");
    expect(host.querySelector('[role="tabpanel"]')?.textContent).toBe("over");
  });

  it("selects a tab on click", () => {
    const host = render(<Harness />);
    act(() => host.querySelectorAll<HTMLElement>('[role="tab"]')[1]?.click());
    expect(host.querySelector('[role="tabpanel"]')?.textContent).toBe("attrs");
  });
});

describe("Breadcrumb", () => {
  it("is a labelled nav, links the earlier items and marks the last as the current page", () => {
    const host = render(
      <Breadcrumb
        label="Breadcrumb"
        items={[
          { label: "Directory", to: "/directory/users" },
          { label: "Users", to: "/directory/users" },
          { label: "corp.example.test" },
        ]}
      />,
    );
    expect(host.querySelector("nav")?.getAttribute("aria-label")).toBe("Breadcrumb");
    const links = host.querySelectorAll("a");
    expect(links).toHaveLength(2);
    const current = host.querySelector('[aria-current="page"]');
    expect(current?.textContent).toBe("corp.example.test");
    expect(current?.tagName).not.toBe("A");
  });
});
