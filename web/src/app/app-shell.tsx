import { type ReactNode, useMemo, useState } from "react";

import "./app-shell.css";
import brandIcon from "../ds/brand/icon.svg";
import {
  Button,
  CommandPalette,
  Kbd,
  type PaletteGroup,
  type PaletteItem,
  type PaletteStatus,
  usePaletteShortcut,
} from "../ds/components";
import { navigate, useLocation } from "./location";
import type { PaletteEntry } from "./modules";
import { signOut, type SessionClient } from "./session";

/** The console's nav sections. Hand-maintained until a module can contribute its own nav entry. */
const HOME_PATH = "/directory/users";
const NAV_ITEMS: ReadonlyArray<{ readonly path: string; readonly label: string }> = [
  { path: HOME_PATH, label: "Users" },
  { path: "/reports", label: "Reports" },
];

/**
 * The signed-in console frame: the top bar (brand, search, sign out), the left-rail nav and the
 * global command palette, wrapped around whichever screen the address bar matches.
 */
export function AppShell({
  children,
  paletteEntries,
  client,
  onSignedOut,
}: {
  readonly children: ReactNode;
  readonly paletteEntries: readonly PaletteEntry[];
  readonly client: SessionClient;
  readonly onSignedOut: () => void;
}) {
  const { pathname } = useLocation();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [signingOut, setSigningOut] = useState(false);

  usePaletteShortcut(() => setOpen(true));

  const groups = useMemo<readonly PaletteGroup[]>(() => {
    const q = query.trim().toLowerCase();
    const matches = paletteEntries.filter(
      (e) => q === "" || e.label.toLowerCase().includes(q) || e.keywords.some((k) => k.toLowerCase().includes(q)),
    );
    if (matches.length === 0) return [];
    const items: PaletteItem[] = matches.map((e) => ({ id: e.id, typeTag: "Page", name: e.label }));
    return [{ id: "pages", label: "Pages", items }];
  }, [paletteEntries, query]);

  const status: PaletteStatus = query.trim() === "" && groups.length === 0 ? "idle" : "results";

  const select = (item: PaletteItem) => {
    const entry = paletteEntries.find((e) => e.id === item.id);
    setOpen(false);
    setQuery("");
    if (entry) navigate(entry.route);
  };

  const doSignOut = async () => {
    if (signingOut) return;
    setSigningOut(true);
    try {
      await signOut(client);
    } finally {
      setSigningOut(false);
      onSignedOut();
    }
  };

  return (
    <div className="shell">
      <header className="shell-topbar">
        {/* eslint-disable-next-line safe-primitives/safe-url-attributes -- HOME_PATH is a fixed console path, not user input */}
        <a className="shell-brand" href={HOME_PATH} onClick={(e) => (e.preventDefault(), navigate(HOME_PATH))}>
          <img className="shell-brand__icon" src={brandIcon} width={20} height={20} alt="" />
          <span className="diq-wordmark">
            <span className="diq-wordmark-a">active</span>
            <span className="diq-wordmark-b">DIQ</span>
          </span>
        </a>
        <button type="button" className="shell-search" onClick={() => setOpen(true)}>
          <span>Search pages</span>
          <Kbd>/</Kbd>
        </button>
        <Button onClick={() => void doSignOut()} loading={signingOut}>
          Sign out
        </Button>
      </header>
      <div className="shell-body">
        <nav className="shell-rail" aria-label="Console">
          <ul>
            {NAV_ITEMS.map((item) => {
              const active = pathname === item.path || pathname.startsWith(`${item.path}/`);
              return (
                <li key={item.path}>
                  <a
                    // eslint-disable-next-line safe-primitives/safe-url-attributes -- item.path comes from the hand-maintained NAV_ITEMS above, not user input
                    href={item.path}
                    aria-current={active ? "page" : undefined}
                    onClick={(e) => {
                      e.preventDefault();
                      navigate(item.path);
                    }}
                  >
                    {item.label}
                  </a>
                </li>
              );
            })}
          </ul>
        </nav>
        <main className="shell-main">{children}</main>
      </div>
      <CommandPalette
        label="Search"
        placeholder="Search pages"
        open={open}
        onClose={() => setOpen(false)}
        query={query}
        onQueryChange={setQuery}
        status={status}
        groups={groups}
        onSelect={select}
      />
    </div>
  );
}
