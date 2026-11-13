import { type ReactNode, useState } from "react";

import "./app-shell.css";
import brandIcon from "../ds/brand/icon.svg";
import { Button, Kbd } from "../ds/components";
import { navigate, useLocation } from "./location";
import { signOut, type SessionClient } from "./session";

/** The console's nav sections. Hand-maintained until a module can contribute its own nav entry. */
const HOME_PATH = "/directory/users";
const NAV_ITEMS: ReadonlyArray<{ readonly path: string; readonly label: string }> = [
  { path: HOME_PATH, label: "Users" },
  { path: "/reports", label: "Reports" },
];

/**
 * The signed-in console frame: the top bar (brand, search trigger, sign out) and the left-rail nav,
 * wrapped around whichever screen the address bar matches. The command palette itself is owned by
 * the Shell (universal search, T-1101) and passed in as `palette`.
 */
export function AppShell({
  children,
  palette,
  onOpenSearch,
  client,
  onSignedOut,
}: {
  readonly children: ReactNode;
  readonly palette: ReactNode;
  readonly onOpenSearch: () => void;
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
          // eslint-disable-next-line safe-primitives/safe-url-attributes -- HOME_PATH is a fixed console path, not user input
          href={HOME_PATH}
          onClick={(e) => (e.preventDefault(), navigate(HOME_PATH))}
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
      {palette}
    </div>
  );
}
