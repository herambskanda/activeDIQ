// @vitest-environment jsdom
import { act, useState } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it } from "vitest";

import { SCHEDULES, type Schedule } from "./fixtures";
import { Schedules } from "./Schedules";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

function Host() {
  const [schedules, setSchedules] = useState<Schedule[]>([...SCHEDULES]);
  const [open, setOpen] = useState<string | null>(null);
  return (
    <Schedules
      schedules={schedules}
      open={open}
      onOpen={setOpen}
      onChange={(n) => setSchedules(n)}
    />
  );
}

afterEach(() => document.body.replaceChildren());

describe("Schedules detail sheet focus", () => {
  it("moves focus into the sheet, closes on Esc and returns focus to the opener", () => {
    const host = document.createElement("div");
    document.body.append(host);
    act(() => createRoot(host).render(<Host />));

    const opener = host.querySelector<HTMLButtonElement>("button.rp__link");
    if (!opener) throw new Error("no schedule link rendered");
    act(() => opener.focus());
    act(() => opener.click());

    const dialog = document.querySelector<HTMLElement>('[role="dialog"]');
    expect(dialog).not.toBeNull();
    expect(dialog?.contains(document.activeElement)).toBe(true);

    act(() => {
      document.activeElement?.dispatchEvent(
        new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }),
      );
    });
    expect(document.querySelector('[role="dialog"]')).toBeNull();
    expect(document.activeElement).toBe(opener);
  });
});
