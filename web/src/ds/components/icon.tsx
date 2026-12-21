// Stroke icons drawn on a 24px grid, copied from the design mockup (js/core/icons.js).
const PATHS = {
  panel: "M4 5h16v14H4zM9 5v14",
  home: "M3 11l9-8 9 8M5 10v10h5v-6h4v6h5V10",
  users:
    "M16 20v-1.5a4 4 0 00-4-4H7a4 4 0 00-4 4V20M9.5 11a3.5 3.5 0 100-7 3.5 3.5 0 000 7zM21 20v-1.5a4 4 0 00-3-3.9M16 4.2a3.5 3.5 0 010 6.6",
  user: "M19 20v-1.5a4 4 0 00-4-4H9a4 4 0 00-4 4V20M12 11a4 4 0 100-8 4 4 0 000 8z",
  group:
    "M12 12a3 3 0 100-6 3 3 0 000 6zM5 20a7 7 0 0114 0M4 10a2.5 2.5 0 100-5M20 10a2.5 2.5 0 100-5",
  computer: "M3 5h18v11H3zM8 20h8M12 16v4",
  contact:
    "M4 4h16v16H4zM9 11a2.5 2.5 0 100-5 2.5 2.5 0 000 5zM5.5 17.5a3.5 3.5 0 017 0M15 9h3M15 13h3",
  bulk: "M4 6h16M4 12h16M4 18h10M18 16l2 2 3-4",
  tree: "M12 3v6M5 21v-6h14v6M12 9v6M5 15v-3h14v3",
  shield: "M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6z",
  report: "M6 3h9l4 4v14H6zM14 3v5h5M9 13h6M9 17h6",
  clock: "M12 21a9 9 0 100-18 9 9 0 000 18zM12 7v5l3 2",
  inbox: "M3 13h5l1 3h6l1-3h5M5 5h14l2 8v6H3v-6z",
  swap: "M7 7h13M16 3l4 4-4 4M17 17H4M8 13l-4 4 4 4",
  database:
    "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3",
  bell: "M6 16V11a6 6 0 1112 0v5l2 2H4zM10 21h4",
  upload: "M12 16V4M7 9l5-5 5 5M4 20h16",
  settings:
    "M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 13a7.5 7.5 0 000-2l2-1.5-2-3.5-2.3 1a7.5 7.5 0 00-1.7-1L15 3.5h-4L10.6 6a7.5 7.5 0 00-1.7 1l-2.3-1-2 3.5 2 1.5a7.5 7.5 0 000 2l-2 1.5 2 3.5 2.3-1a7.5 7.5 0 001.7 1l.4 2.5h4l.4-2.5a7.5 7.5 0 001.7-1l2.3 1 2-3.5z",
  search: "M11 18a7 7 0 100-14 7 7 0 000 14zM20 20l-4-4",
  plus: "M12 5v14M5 12h14",
  check: "M5 12.5l4.5 4.5L19 7.5",
  info: "M12 21a9 9 0 100-18 9 9 0 000 18zM12 11v6M12 7.5h.01",
  menu: "M4 6h16M4 12h16M4 18h16",
  more: "M5 12h.01M12 12h.01M19 12h.01",
  x: "M6 6l12 12M18 6L6 18",
  chevronRight: "M9 6l6 6-6 6",
  broom: "M14 4l6 6M5 19l6-6M3 21l3-3M11 13l4-4 3 3-4 4zM8 16l-3 3",
  audit: "M5 4h14v16H5zM9 9h6M9 13h6M9 17h3",
  bolt: "M13 2L4 14h7l-1 8 9-12h-7z",
} as const;

export type IconName = keyof typeof PATHS;

export const ICON_NAMES = Object.keys(PATHS) as readonly IconName[];

export interface IconProps {
  readonly name: IconName;
  /** Width and height in px. */
  readonly size?: number;
  /** Accessible name. Omit it when the icon only decorates text that already says the same thing. */
  readonly label?: string;
}

/** A stroke icon in the current text colour. */
export function Icon({ name, size = 16, label }: IconProps) {
  return (
    <svg
      className="diq-icon"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      focusable="false"
      {...(label ? { role: "img", "aria-label": label } : { "aria-hidden": true })}
    >
      <path d={PATHS[name]} />
    </svg>
  );
}
