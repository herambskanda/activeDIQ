// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { describe, expect, it, vi } from "vitest";

import {
  BulkBar,
  Button,
  EmptyState,
  ErrorState,
  ImpactPreview,
  NoAccessState,
  NoMatchState,
  NotFoundState,
  Table,
} from "./index";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

function render(node: React.ReactNode): HTMLElement {
  const host = document.createElement("div");
  document.body.append(host);
  act(() => createRoot(host).render(node));
  return host;
}
const q = (h: ParentNode, s: string) => h.querySelector<HTMLElement>(s);

describe("states kit", () => {
  it("renders a title and body for each state; only the error is an alert", () => {
    for (const el of [
      <EmptyState key="e">Create one.</EmptyState>,
      <NoMatchState key="m">Nothing matches.</NoMatchState>,
      <NoAccessState key="a">Ask an admin.</NoAccessState>,
      <NotFoundState key="n">Gone.</NotFoundState>,
    ]) {
      const h = render(el);
      expect(q(h, ".diq-state__title")?.textContent).toBeTruthy();
      expect(q(h, "[role=alert]")).toBeNull();
    }
    expect(q(render(<ErrorState>Failed.</ErrorState>), "[role=alert]")).not.toBeNull();
  });

  it("no-match offers Clear filters; error offers Try again and a details disclosure", () => {
    const onClear = vi.fn();
    const onRetry = vi.fn();
    const m = render(<NoMatchState onClear={onClear} />);
    act(() => q(m, "button")?.click());
    expect(onClear).toHaveBeenCalledOnce();
    const e = render(<ErrorState onRetry={onRetry} details="trace 7f3a" />);
    act(() => q(e, "button")?.click());
    expect(onRetry).toHaveBeenCalledOnce();
    expect(q(e, "details summary")?.textContent).toBe("Details");
  });
});

describe("BulkBar", () => {
  it("renders nothing at zero and counts in words otherwise", () => {
    expect(q(render(<BulkBar count={0} onClear={() => {}} />), ".diq-bulkbar")).toBeNull();
    const h = render(
      <BulkBar count={3} onClear={() => {}}>
        <Button>Disable 3 users</Button>
      </BulkBar>,
    );
    expect(q(h, ".diq-bulkbar__n")?.textContent).toBe("3 selected");
    expect(q(h, "[role=region]")?.getAttribute("aria-label")).toBe("Bulk actions");
  });

  it("offers select-all-matching, then reports it", () => {
    const onAll = vi.fn();
    const h = render(
      <BulkBar count={50} matching={5000} onSelectMatching={onAll} onClear={() => {}} />,
    );
    const btn = [...h.querySelectorAll("button")].find((b) =>
      b.textContent?.includes("Select all"),
    );
    act(() => btn?.click());
    expect(onAll).toHaveBeenCalledOnce();
    const done = render(
      <BulkBar
        count={50}
        matching={5000}
        allMatching
        onSelectMatching={onAll}
        onClear={() => {}}
      />,
    );
    expect(q(done, ".diq-bulkbar__n")?.textContent).toContain("matching selected");
    expect(done.textContent).not.toContain("Select all");
  });
});

describe("ImpactPreview", () => {
  it("lists exact values and says when it cannot be undone", () => {
    const h = render(
      <ImpactPreview
        title="Disable 12 users"
        tone="crit"
        items={[{ key: "a", label: "Accounts", value: "12" }]}
      >
        Two are in Tier 0.
      </ImpactPreview>,
    );
    expect(q(h, "section")?.getAttribute("aria-label")).toBe("Disable 12 users");
    expect(q(h, "dd")?.textContent).toBe("12");
    expect(h.textContent).toContain("Cannot be undone");
    expect(h.textContent).toContain("Two are in Tier 0.");
  });
});

describe("Table two-line cells", () => {
  it("renders the sub line under the cell", () => {
    const h = render(
      <Table
        caption="Users"
        rowKey={(r) => r.id}
        rows={[{ id: "1", n: "Abigail Baker", s: "abaker4" }]}
        columns={[{ key: "n", header: "Name", rowHeader: true, cell: (r) => r.n, sub: (r) => r.s }]}
      />,
    );
    expect(q(h, "tbody th .diq-table__sub")?.textContent).toBe("abaker4");
  });
});
