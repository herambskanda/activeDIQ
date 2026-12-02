import { useEffect, useRef } from "react";

/**
 * A one-key shortcut (design 4: `E` opens Export, `S` opens Schedule). It fires only on a bare key
 * press, never while typing in a field, and never with a layer (dialog, menu) open, so it can only do
 * what its button does.
 */
export function useShortcut(key: string, enabled: boolean, run: () => void): void {
  const latest = useRef(run);
  latest.current = run;
  useEffect(() => {
    if (!enabled) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() !== key || e.ctrlKey || e.metaKey || e.altKey || e.isComposing)
        return;
      const target = e.target instanceof HTMLElement ? e.target : null;
      if (
        target?.closest(
          "input, textarea, select, [contenteditable='true'], [role='dialog'], [role='menu']",
        )
      )
        return;
      if (document.querySelector("[role='dialog'], [role='menu']")) return;
      e.preventDefault();
      latest.current();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [key, enabled]);
}
