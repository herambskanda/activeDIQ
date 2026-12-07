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
