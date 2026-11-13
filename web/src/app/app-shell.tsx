import { type ReactNode, useState } from "react";

import "./app-shell.css";
import brandIcon from "../ds/brand/icon.svg";
import { Button, Kbd } from "../ds/components";
import type { NavEntry } from "./modules";
import { navigate, useLocation } from "./location";
import { signOut, type SessionClient } from "./session";

/**
 * The signed-in console frame: the top bar (brand, search trigger, sign out) and the left-rail nav,
 * wrapped around whichever screen the address bar matches. The command palette itself is owned by
 * the Shell (universal search, T-1101) and passed in as `palette`.
 */
export function AppShell({
  children,
  palette,
  onOpenSearch,
  nav,
  homePath,
  client,
  onSignedOut,
}: {
  readonly children: ReactNode;
  readonly palette: ReactNode;
  readonly onOpenSearch: () => void;
  /** The left-rail entries the registered modules contribute. */
  readonly nav: readonly NavEntry[];
  /** Where the brand link goes. */
  readonly homePath: string;
  readonly client: SessionClient;
  readonly onSignedOut: () => void;
}) {
  const { pathname } = useLocation();
  const [signingOut, setSigningOut] = useState(false);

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
        <a
          className="shell-brand"
          // eslint-disable-next-line safe-primitives/safe-url-attributes -- homePath comes from a module-registered route, not user input
          href={homePath}
          onClick={(e) => (e.preventDefault(), navigate(homePath))}
        >
          <img className="shell-brand__icon" src={brandIcon} width={20} height={20} alt="" />
          <span className="diq-wordmark">
            <span className="diq-wordmark-a">active</span>
            <span className="diq-wordmark-b">DIQ</span>
          </span>
        </a>
        <button
          type="button"
          className="shell-search"
          data-testid="top-bar-search"
          aria-label="Search"
          onClick={onOpenSearch}
        >
          <span>Search people, groups, computers and pages</span>
          <span>
            <Kbd>Ctrl</Kbd> <Kbd>K</Kbd>
          </span>
        </button>
        <Button onClick={() => void doSignOut()} loading={signingOut}>
          Sign out
        </Button>
      </header>
      <div className="shell-body">
        <nav className="shell-rail" aria-label="Console">
          <ul>
            {nav.map((item) => {
              const active = pathname === item.path || pathname.startsWith(`${item.path}/`);
              return (
                <li key={item.path}>
                  <a
                    // eslint-disable-next-line safe-primitives/safe-url-attributes -- item.path comes from a module-registered nav entry, not user input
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
      {palette}
    </div>
  );
}
