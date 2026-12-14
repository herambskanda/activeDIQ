// @vitest-environment jsdom
import { act, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { Card } from "./card";
import { Icon, ICON_NAMES } from "./icon";
import { PageHeader } from "./page-header";
import { UnderDevelopment } from "./under-development";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let container: HTMLElement;
let root: Root;
const render = (node: ReactNode) => act(async () => root.render(node));
const q = (selector: string) => container.querySelector(selector);

beforeEach(() => {
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});
afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
});

describe("Icon", () => {
  it("is hidden from assistive technology unless it has a label", async () => {
    await render(<Icon name="home" />);
    expect(q("svg")?.getAttribute("aria-hidden")).toBe("true");
    await render(<Icon name="home" label="Overview" />);
    expect(q("svg")?.getAttribute("role")).toBe("img");
    expect(q("svg")?.getAttribute("aria-label")).toBe("Overview");
    expect(q("svg")?.hasAttribute("aria-hidden")).toBe(false);
  });

  it("has a path for every name", async () => {
    for (const name of ICON_NAMES) {
      await render(<Icon name={name} />);
      expect(q("path")?.getAttribute("d"), name).toMatch(/^M/);
    }
  });
});

describe("PageHeader", () => {
  it("renders one h1 with the breadcrumb, subtitle and actions", async () => {
    await render(
      <PageHeader
        title="Groups"
        subtitle="All groups."
        breadcrumb={{ label: "Breadcrumb", items: [{ label: "Directory" }, { label: "Groups" }] }}
        actions={<button type="button">New</button>}
      />,
    );
    expect(container.querySelectorAll("h1")).toHaveLength(1);
    expect(q("h1")?.textContent).toBe("Groups");
    expect(q('nav[aria-label="Breadcrumb"] [aria-current="page"]')?.textContent).toBe("Groups");
    expect(container.textContent).toContain("All groups.");
    expect(q("button")?.textContent).toBe("New");
  });

  it("leaves out what it is not given", async () => {
    await render(<PageHeader title="Overview" />);
    expect(q("nav")).toBeNull();
    expect(q("p")).toBeNull();
    expect(q(".diq-pagehead__actions")).toBeNull();
  });
});

describe("Card", () => {
  it("is a region named by its title", async () => {
    await render(<Card title="Needs you">Body</Card>);
    const id = q("section")?.getAttribute("aria-labelledby") ?? "";
    expect(document.getElementById(id)?.textContent).toBe("Needs you");
    expect(q("h2")).not.toBeNull();
  });

  it("has no title row or name without a title", async () => {
    await render(<Card flush>Body</Card>);
    expect(q("section")?.hasAttribute("aria-labelledby")).toBe(false);
    expect(q("header")).toBeNull();
    expect(q(".diq-panel__body--flush")).not.toBeNull();
  });
});

describe("UnderDevelopment", () => {
  it("shows the marker and description and offers no controls", async () => {
    await render(<UnderDevelopment label="Under development">Planned.</UnderDevelopment>);
    expect(container.textContent).toBe("Under developmentPlanned.");
    expect(q("button, a, input, select")).toBeNull();
  });
});
