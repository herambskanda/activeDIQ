import { type KeyboardEvent, type ReactNode, useId, useRef } from "react";

export interface TabSpec {
  readonly id: string;
  readonly label: string;
  /** The panel body. Only the selected tab's panel is mounted, so a tab's data loads on demand. */
  readonly panel: ReactNode;
}

/**
 * A tab bar with its panel (WAI-ARIA tabs, automatic activation). The selected tab is the only one in the
 * tab order; the arrow keys, Home and End move the selection and the focus together, and wrap. Controlled:
 * the page owns `value` so the tab can live in the address bar.
 */
export function Tabs({
  label,
  tabs,
  value,
  onChange,
}: {
  readonly label: string;
  readonly tabs: readonly TabSpec[];
  readonly value: string;
  readonly onChange: (id: string) => void;
}) {
  const base = useId();
  const refs = useRef<Array<HTMLButtonElement | null>>([]);
  const selected = Math.max(
    0,
    tabs.findIndex((x) => x.id === value),
  );
  const tabId = (id: string) => `${base}-tab-${id}`;
  const panelId = (id: string) => `${base}-panel-${id}`;

  const move = (to: number) => {
    const next = tabs[(to + tabs.length) % tabs.length];
    if (next === undefined) return;
    onChange(next.id);
    refs.current[(to + tabs.length) % tabs.length]?.focus();
  };
  const onKeyDown = (e: KeyboardEvent, at: number) => {
    const target = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (target === undefined) return;
    e.preventDefault();
    move(target);
  };

  const current = tabs[selected];
  return (
    <div className="diq-tabs">
      <div role="tablist" aria-label={label} className="diq-tabs__list">
        {tabs.map((x, i) => (
          <button
            key={x.id}
            ref={(el) => {
              refs.current[i] = el;
            }}
            type="button"
            role="tab"
            id={tabId(x.id)}
            aria-selected={i === selected}
            aria-controls={panelId(x.id)}
            tabIndex={i === selected ? 0 : -1}
            className="diq-tabs__tab"
            onClick={() => onChange(x.id)}
            onKeyDown={(e) => onKeyDown(e, i)}
          >
            {x.label}
          </button>
        ))}
      </div>
      {current !== undefined && (
        <div
          role="tabpanel"
          id={panelId(current.id)}
          aria-labelledby={tabId(current.id)}
          className="diq-tabs__panel"
        >
          {current.panel}
        </div>
      )}
    </div>
  );
}
