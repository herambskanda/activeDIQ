import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";

import "./shell.css";
import { api, type Problem } from "../api/client";
import {
  Banner,
  Button,
  CommandPalette,
  Icon,
  usePaletteShortcut,
  Kbd,
  Link,
  PageHeader,
  PopoverMenu,
  SideSheet,
  Skeleton,
  StatePanel,
  type PaletteGroup,
  type PaletteItem,
  type PaletteNotice,
  type PaletteStatus,
} from "../ds/components";
import { collectContributions, matchRoute, type NavEntry, type WebModule } from "./modules";
import {
  applyAccountProfile,
  loadPermissions,
  loadSession,
  signOut,
  SIGN_IN_PATH,
  type SessionClient,
  safeNext,
} from "./session";
import { SignInPage } from "./sign-in";
import { initLocale } from "./i18n";
import { navigate } from "./location";
import { SecurityBanner } from "./security-banner";
import { ConsoleContext } from "./console-context";
import { t } from "./messages";
import { currentEntry, SettingsSubnav, SideNav } from "./side-nav";
import {
  buildPaletteGroups,
  hitHref,
  indexHits,
  type DirectorySearchHit,
  formatTime,
  isRefusedQuery,
  QUERY_TTL_MS,
  RECOVERY_PASSWORD_MESSAGE,
  SEARCH_DEBOUNCE_MS,
  showAllHref,
  suggestedPages,
} from "./palette-wiring";

/** Where the console opens when the address names no screen. */
const HOME_PATH = "/";
/** User search; it used to be at "/", and bookmarks of it still are. */
const USERS_PATH = "/directory/users";

/** Below this width the side menu is a drawer over the page. */
const DRAWER_QUERY = "(max-width: 1023px)";
/** Below this width the side menu starts collapsed to its icons. */
const COMPACT_BELOW_PX = 1280;
const RAIL_KEY = "diq.rail";

function initialCompact(): boolean {
  try {
    const saved = window.localStorage.getItem(RAIL_KEY);
    if (saved !== null) return saved === "min";
  } catch {
    // Storage is blocked: the width decides.
  }
  return window.innerWidth < COMPACT_BELOW_PX;
}

function useNarrow(): boolean {
  const [narrow, setNarrow] = useState(() => window.matchMedia?.(DRAWER_QUERY).matches ?? false);
  useEffect(() => {
    const query = window.matchMedia?.(DRAWER_QUERY);
    if (!query) return;
    const onChange = () => setNarrow(query.matches);
    query.addEventListener("change", onChange);
    return () => query.removeEventListener("change", onChange);
  }, []);
  return narrow;
}

const initialsOf = (name: string) =>
  name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((w) => [...w][0])
    .join("")
    .toUpperCase();

function currentPath(): string {
  return window.location.pathname.replace(/\/+$/, "") || "/";
}

type Session = "checking" | "none" | "active" | "unreachable";

/**
 * The console shell. It checks that a session exists (no session: the sign-in screen, which returns
 * to the requested page), then mounts the screen whose route matches the address, from the routes
 * the registered modules contribute. An address no route matches says so rather than a blank page.
 *
 * When signed in, mounts the top-bar search trigger and the Ctrl+K / '/' universal command palette
 * (T-1101) wired to universal search and registered pages.
 */
export function Shell({
  modules,
  client = api,
}: {
  readonly modules: readonly WebModule[];
  readonly client?: SessionClient;
}) {
  const {
    routes,
    nav,
    palette: registeredPalette,
  } = useMemo(() => collectContributions(modules), [modules]);
  const [path, setPath] = useState(currentPath);
  const [session, setSession] = useState<Session>("checking");
  const [permissions, setPermissions] = useState<ReadonlySet<string>>(new Set());

  // Command palette state
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState<PaletteStatus>("idle");
  const [groups, setGroups] = useState<readonly PaletteGroup[]>([]);
  const [notice, setNotice] = useState<PaletteNotice | undefined>();
  const [asOf, setAsOf] = useState<string | null>(null);
  const [retryCount, setRetryCount] = useState(0);

  // The palette's open state is mirrored in a ref so the key handler decides outside any state
  // updater (updaters must be pure; StrictMode runs them twice).
  const paletteOpenRef = useRef(false);

  const lastQueryTimeRef = useRef<number>(0);
  const requestIdRef = useRef<number>(0);
  /** The hits behind the rendered rows, by item id: navigation reads the hit, never display text. */
  const hitsRef = useRef<ReadonlyMap<string, DirectorySearchHit>>(new Map());

  const check = useCallback(() => {
    setSession("checking");
    loadSession(client).then(
      (ok) => setSession(ok ? "active" : "none"),
      () => setSession("unreachable"),
    );
  }, [client]);

  useEffect(check, [check]);

  // Which permissions the session holds, to show only the navigation it can use.
  useEffect(() => {
    if (session !== "active") return;
    let live = true;
    loadPermissions(client).then((p) => {
      if (live) setPermissions(p);
    });
    return () => {
      live = false;
    };
  }, [session, client]);

  // The saved account language drives locale resolution once there is an account to ask; the same
  // answer names the account in the menu.
  const [displayName, setDisplayName] = useState<string>();
  useEffect(() => {
    if (session !== "active") return;
    let live = true;
    void applyAccountProfile(client).then((p) => {
      if (live) setDisplayName(p?.displayName);
    });
    return () => {
      live = false;
    };
  }, [session, client]);

  // The side menu: collapsed to icons on request, a drawer on a narrow window.
  const narrow = useNarrow();
  const [compact, setCompact] = useState(initialCompact);
  const [drawer, setDrawer] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const drawerOpen = narrow && drawer;
  const railRef = useRef<HTMLDivElement>(null);
  const menuButton = useRef<HTMLButtonElement>(null);
  const mainRef = useRef<HTMLElement>(null);

  const toggleCompact = () => {
    setCompact(!compact);
    try {
      window.localStorage.setItem(RAIL_KEY, compact ? "full" : "min");
    } catch {
      // Storage is blocked: the choice lasts until the page reloads.
    }
  };
  const closeDrawer = () => {
    setDrawer(false);
    // The button is outside the inert page, so it can take focus at once.
    menuButton.current?.focus();
  };

  useEffect(() => {
    if (!narrow) setDrawer(false);
  }, [narrow]);
  const shownPath = useRef(path);
  const drawerOpenRef = useRef(false);
  drawerOpenRef.current = drawerOpen;
  useEffect(() => {
    if (!drawerOpen) return;
    railRef.current?.querySelector<HTMLElement>("a[href], button")?.focus();
    // On the document: focus may be on the menu button or nowhere. A popover or the palette that
    // handles its own Escape comes first.
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !e.defaultPrevented && !paletteOpenRef.current) closeDrawer();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [drawerOpen]);

  // Sign-out: nothing of this session stays on screen or in the palette for whoever signs in next.
  const [signOutFailed, setSignOutFailed] = useState(false);
  const handleSignOut = async () => {
    setSignOutFailed(false);
    if (!(await signOut(client))) {
      setSignOutFailed(true);
      return;
    }
    paletteOpenRef.current = false;
    setPaletteOpen(false);
    setQuery("");
    setGroups([]);
    setNotice(undefined);
    setStatus("idle");
    setAsOf(null);
    hitsRef.current = new Map();
    lastQueryTimeRef.current = 0;
    setPermissions(new Set());
    setDisplayName(undefined);
    setDrawer(false);
    // The signed-out screen follows the browser, not the last account's saved language.
    initLocale({ account: undefined, accepted: navigator.languages });
    window.history.replaceState(null, "", SIGN_IN_PATH);
    setPath(SIGN_IN_PATH);
    setSession("none");
  };

  useEffect(() => {
    const onPop = () => {
      setPath(currentPath());
      // Any move to another screen (brand link, palette result, back) closes the drawer.
      if (!drawerOpenRef.current || currentPath() === shownPath.current) return;
      setDrawer(false);
      // The page is inert until the drawer has closed.
      setTimeout(() => {
        const at = document.activeElement;
        if (at === document.body || railRef.current?.contains(at)) mainRef.current?.focus();
      }, 0);
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  useEffect(() => {
    shownPath.current = path;
  }, [path]);

  // An old user-search bookmark ("/?q=name") goes to where the search is now.
  useEffect(() => {
    const { search } = window.location;
    if (session !== "active" || path !== HOME_PATH || !new URLSearchParams(search).has("q")) return;
    navigate(`${USERS_PATH}${search}`, { replace: true });
  }, [session, path]);

  // No session: move to the sign-in screen, remembering the requested address.
  useEffect(() => {
    if (session !== "none" || path === SIGN_IN_PATH) return;
    const target = window.location.pathname + window.location.search;
    window.history.replaceState(null, "", `${SIGN_IN_PATH}?next=${encodeURIComponent(target)}`);
    setPath(SIGN_IN_PATH);
  }, [session, path]);

  // Signed in but on the sign-in address: go on to the requested page.
  useEffect(() => {
    if (session !== "active" || path !== SIGN_IN_PATH) return;
    const next = safeNext(new URLSearchParams(window.location.search).get("next"), HOME_PATH);
    window.history.replaceState(null, "", next);
    setPath(currentPath());
  }, [session, path]);

  const openPalette = useCallback(() => {
    // 5-minute TTL: a query older than that is not kept.
    if (Date.now() - lastQueryTimeRef.current > QUERY_TTL_MS) {
      setQuery("");
      setGroups([]);
      hitsRef.current = new Map();
      setStatus("idle");
      setNotice(undefined);
    }
    paletteOpenRef.current = true;
    setPaletteOpen(true);
  }, []);

  const closePalette = useCallback(() => {
    paletteOpenRef.current = false;
    setPaletteOpen(false);
  }, []);

  const handleQueryChange = useCallback((newQuery: string) => {
    setQuery(newQuery);
    lastQueryTimeRef.current = Date.now();
  }, []);

  // Ctrl/Cmd+K anywhere and '/' outside a field: the design system's one shortcut matcher. A second
  // press closes the open palette.
  usePaletteShortcut(() => {
    if (paletteOpenRef.current) closePalette();
    else openPalette();
  }, session === "active");

  // Debounced universal directory search
  useEffect(() => {
    // Every run invalidates whatever request an earlier run left in flight, including runs that
    // send nothing (palette closed, cleared input, refused recovery password): only the latest
    // run may write state (AC 2, stale answers ignored).
    const reqId = ++requestIdRef.current;
    if (!paletteOpen) return;
    const trimmed = query.trim();
    if (trimmed === "") {
      setStatus("idle");
      setGroups(suggestedPages(registeredPalette, routes));
      setNotice(undefined);
      return;
    }

    // AC 5: a recovery password, or the start of one, is refused in the browser with the IA
    // message and never sent. This runs before the debounce timer is armed, so no prefix of a
    // password typed block by block reaches the server. The untrimmed text is checked so a
    // trailing separator counts.
    if (isRefusedQuery(query)) {
      lastQueryTimeRef.current = 0; // a refused query is not kept for the next open
      setStatus("error");
      setGroups([]);
      setNotice({
        title: "Recovery password refused",
        body: RECOVERY_PASSWORD_MESSAGE,
      });
      return;
    }

    setStatus("loading");
    setNotice(undefined);

    const timer = setTimeout(async () => {
      try {
        const res = await client.POST("/directory/search", {
          body: { q: trimmed },
        });

        // Ignore stale answers (AC 2)
        if (requestIdRef.current !== reqId) return;

        if (!res.response.ok) {
          const prob = res.error as Problem | undefined;
          const traceId = prob?.traceId;
          const traceEl = traceId ? (
            <p>
              Trace ID <span className="diq-mono">{traceId}</span>
            </p>
          ) : null;

          if (res.response.status === 403) {
            setStatus("denied");
            setGroups([]);
            setNotice({
              title: "Search forbidden",
              body: (
                <>
                  <p>You don't have permission to search the directory.</p>
                  {traceEl}
                </>
              ),
            });
          } else if (res.response.status === 429) {
            setStatus("error");
            setGroups([]);
            setNotice({
              title: "Too many searches",
              body: (
                <>
                  <p>Wait a moment, then retry.</p>
                  {traceEl}
                </>
              ),
            });
          } else {
            setStatus("error");
            setGroups([]);
            setNotice({
              title: "The search failed",
              body: (
                <>
                  <p>
                    The server could not answer. Retry; if it keeps failing, quote the trace ID to
                    your administrator.
                  </p>
                  {traceEl}
                </>
              ),
            });
          }
          return;
        }

        // Success 200
        const data = res.data;
        if (data) {
          setAsOf(data.asOf);
          const built = buildPaletteGroups(data, registeredPalette, routes, trimmed);
          hitsRef.current = indexHits(data);
          setGroups(built);
          setStatus("results");
          if (built.length === 0) {
            setNotice({
              title: `No objects match “${trimmed}” in your scope`,
              body: (
                <p>
                  If you expected a result, your scope may not cover it: ask activeDIQ
                  administrators.
                </p>
              ),
            });
          }
        }
      } catch {
        if (requestIdRef.current !== reqId) return;
        setStatus("error");
        setGroups([]);
        setNotice({
          title: "Can't reach the server",
          body: <p>Check your connection, then retry.</p>,
        });
      }
    }, SEARCH_DEBOUNCE_MS);

    return () => clearTimeout(timer);
  }, [paletteOpen, query, client, registeredPalette, routes, retryCount]);

  const handleRetry = useCallback(() => {
    setRetryCount((c) => c + 1);
  }, []);

  const handleSelect = useCallback(
    (item: PaletteItem) => {
      closePalette();
      // Page from registered palette entries
      if (item.id.startsWith("page:")) {
        const entryId = item.id.slice("page:".length);
        const entry = registeredPalette.find((p) => p.id === entryId);
        if (entry) navigate(entry.route);
        return;
      }
      const hit = hitsRef.current.get(item.id);
      if (hit) navigate(hitHref(hit));
    },
    [registeredPalette, closePalette],
  );

  const handleShowAll = useCallback(
    (group: PaletteGroup) => {
      closePalette();
      const href = showAllHref(query, group.id);
      if (href) navigate(href);
    },
    [query, closePalette],
  );

  if (session === "checking") {
    return (
      <main className="diq-page">
        <Skeleton label="Checking your session" />
      </main>
    );
  }
  if (session === "unreachable") {
    return (
      <main className="diq-page">
        <StatePanel tone="error" title="Can't reach the server">
          <p>Check your connection, then retry.</p>
          <Button variant="primary" onClick={check}>
            Retry
          </Button>
        </StatePanel>
      </main>
    );
  }
  if (session === "none") {
    return (
      <SignInPage
        client={client}
        onSignedIn={() => {
          const next = safeNext(new URLSearchParams(window.location.search).get("next"), HOME_PATH);
          window.history.pushState(null, "", next);
          setPath(currentPath());
          setSession("active");
        }}
      />
    );
  }

  if (path === SIGN_IN_PATH) return null; // signed in already: the effect above moves on
  if (routes.length === 0) return null;
  const route = matchRoute(routes, path);
  const allowed = nav.filter((n) => n.requires === undefined || permissions.has(n.requires));

  const footer = asOf ? (
    <span className="diq-hint">index as of {formatTime(asOf)}</span>
  ) : undefined;

  const name = displayName?.trim() || t("account");
  const railCompact = compact && !narrow;

  return (
    <ConsoleContext.Provider value={{ nav: allowed }}>
      <div className={railCompact ? "diq-shell diq-shell--compact" : "diq-shell"}>
        <a
          className="diq-shell__skip"
          href="#diq-content"
          onClick={(e) => {
            e.preventDefault();
            mainRef.current?.focus();
          }}
        >
          {t("skip")}
        </a>
        <header className="diq-shell__header" role="banner">
          {narrow && (
            <button
              ref={menuButton}
              type="button"
              className="diq-shell__iconbtn"
              aria-label={drawerOpen ? t("closeMenu") : t("openMenu")}
              aria-expanded={drawerOpen}
              onClick={() => (drawerOpen ? closeDrawer() : setDrawer(true))}
            >
              <Icon name={drawerOpen ? "x" : "menu"} size={18} />
            </button>
          )}
          <Link to={HOME_PATH} className="diq-shell__brand">
            <span className="diq-wordmark">
              <span className="diq-wordmark-a">active</span>
              <span className="diq-wordmark-b">DIQ</span>
            </span>
            <span className="diq-sr-only">{t("home")}</span>
          </Link>
          <button
            type="button"
            className="diq-shell__search"
            data-testid="top-bar-search"
            onClick={openPalette}
          >
            <Icon name="search" />
            <span className="diq-shell__search-placeholder">
              Search people, groups, computers and pages
            </span>
            <span className="diq-shell__search-kbd">
              <Kbd>Ctrl</Kbd> <Kbd>K</Kbd>
            </span>
          </button>
        </header>

        {permissions.has("security.alerts.read") && <SecurityBanner client={client} />}

        <div className="diq-shell__body">
          {drawerOpen && (
            <div className="diq-shell__scrim" aria-hidden="true" onClick={closeDrawer} />
          )}
          <div
            ref={railRef}
            className={drawerOpen ? "diq-shell__rail diq-shell__rail--open" : "diq-shell__rail"}
            inert={narrow && !drawerOpen}
          >
            {!narrow && (
              <div className="diq-shell__railhead">
                <button
                  type="button"
                  className="diq-shell__iconbtn"
                  aria-label={compact ? t("expand") : t("collapse")}
                  aria-expanded={!compact}
                  title={compact ? t("expand") : t("collapse")}
                  onClick={toggleCompact}
                >
                  <Icon name="panel" size={18} />
                </button>
              </div>
            )}
            <SideNav
              entries={allowed}
              path={path}
              compact={railCompact}
              onNavigate={() => {
                if (!drawerOpen) return;
                setDrawer(false);
                // The page is inert until the drawer has closed.
                setTimeout(() => mainRef.current?.focus(), 0);
              }}
            />
            <div className="diq-shell__account">
              <PopoverMenu
                label={t("helpMenu")}
                trigger={(p) => (
                  <button {...p} type="button" className="diq-shell__helpbtn">
                    <span className="diq-shell__avatar diq-shell__avatar--plain" aria-hidden="true">
                      <Icon name="info" />
                    </span>
                    <span className="diq-shell__name">{t("help")}</span>
                  </button>
                )}
                items={[
                  {
                    id: "shortcuts",
                    label: t("shortcuts"),
                    onSelect: () => setShortcutsOpen(true),
                  },
                ]}
              />
              <PopoverMenu
                label={t("accountMenu", { name })}
                trigger={(p) => (
                  <button {...p} type="button" className="diq-shell__profile">
                    <span className="diq-shell__avatar" aria-hidden="true">
                      {displayName?.trim() ? initialsOf(name) : <Icon name="user" />}
                    </span>
                    <span className="diq-shell__name">{name}</span>
                    <Icon name="more" />
                  </button>
                )}
                items={[
                  { id: "profile", label: t("myProfile"), onSelect: () => navigate("/me") },
                  { id: "sign-out", label: t("signOut"), onSelect: () => void handleSignOut() },
                ]}
              />
            </div>
          </div>
          <main
            id="diq-content"
            ref={mainRef}
            tabIndex={-1}
            className="diq-shell__content"
            inert={drawerOpen}
          >
            {signOutFailed && (
              <div role="alert" className="diq-shell__alert">
                <Banner tone="crit" title={t("signOutFailedTitle")}>
                  {t("signOutFailed")}
                </Banner>
              </div>
            )}
            {!route ? (
              <div className="diq-page">
                <PageHeader title={t("notFoundTitle")} subtitle={t("notFoundBody")} />
                <p>
                  <Link to={HOME_PATH}>{t("notFoundLink")}</Link>
                </p>
              </div>
            ) : (
              <PageBody entries={allowed} path={path}>
                <route.component />
              </PageBody>
            )}
          </main>
        </div>

        <SideSheet
          open={shortcutsOpen}
          onClose={() => setShortcutsOpen(false)}
          title={t("shortcuts")}
          description={t("shortcutsAbout")}
          closeLabel={t("close")}
        >
          <dl className="diq-shell__keys">
            <dt>{t("shortcutSearch")}</dt>
            <dd>
              <Kbd>Ctrl</Kbd> <Kbd>K</Kbd>
            </dd>
            <dt>{t("shortcutSearchAlt")}</dt>
            <dd>
              <Kbd>/</Kbd>
            </dd>
            <dt>{t("shortcutClose")}</dt>
            <dd>
              <Kbd>Esc</Kbd>
            </dd>
          </dl>
        </SideSheet>

        <CommandPalette
          open={paletteOpen}
          onClose={closePalette}
          query={query}
          onQueryChange={handleQueryChange}
          status={status}
          groups={groups}
          placeholder="Search people, groups, computers and pages"
          onSelect={handleSelect}
          onShowAll={handleShowAll}
          {...(isRefusedQuery(query) ? {} : { onRetry: handleRetry })}
          {...(notice ? { notice } : {})}
          {...(footer ? { footer } : {})}
        />
      </div>
    </ConsoleContext.Provider>
  );
}

/** A Settings page sits beside the Settings sub-menu; every other page fills the content area. */
function PageBody({
  entries,
  path,
  children,
}: {
  readonly entries: readonly NavEntry[];
  readonly path: string;
  readonly children: ReactNode;
}) {
  const current = currentEntry(entries, path);
  if (current?.section !== "settings") return <>{children}</>;
  return (
    <div className="diq-settings">
      <SettingsSubnav entries={entries} current={current} />
      <div className="diq-settings__canvas">{children}</div>
    </div>
  );
}
