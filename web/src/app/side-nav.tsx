import { type MouseEvent, useEffect, useId, useState } from "react";

import { Icon, type IconName, Popover } from "../ds/components";
import { navigate } from "./location";
import { t } from "./messages";
import { type NavEntry, type NavSection, SETTINGS_GROUPS } from "./modules";

/** The entry whose route names the longest part of `path`; "/" matches only itself. */
export function currentEntry(entries: readonly NavEntry[], path: string): NavEntry | undefined {
  let best: NavEntry | undefined;
  for (const n of entries) {
    const hit = path === n.route || (n.route !== "/" && path.startsWith(`${n.route}/`));
    if (hit && (!best || n.route.length > best.route.length)) best = n;
  }
  return best;
}

const inSection = (entries: readonly NavEntry[], section: NavSection | undefined) =>
  entries
    .filter((n) => n.section === section)
    .sort((a, b) => (a.order ?? Infinity) - (b.order ?? Infinity) || 0);

/** The Settings pages in the order of the sub-menu: by group, then by their own order. */
export function settingsEntries(entries: readonly NavEntry[]): NavEntry[] {
  const rank = (n: NavEntry) =>
    n.group ? SETTINGS_GROUPS.indexOf(n.group) : SETTINGS_GROUPS.length;
  return inSection(entries, "settings").sort((a, b) => rank(a) - rank(b));
}

interface LinkProps {
  readonly entry: NavEntry;
  readonly current: boolean;
  /** Icon only; the label stays as the accessible name. */
  readonly compact?: boolean;
  readonly sub?: boolean;
  readonly onNavigate: () => void;
}

function NoCount() {
  return null;
}

function Count({ useCount }: { readonly useCount: () => number | undefined }) {
  const n = useCount();
  if (!n) return <NoCount />;
  return (
    <span className="diq-nav__count">
      <span aria-hidden="true">{n}</span>
      <span className="diq-sr-only">{t("count", { n })}</span>
    </span>
  );
}

function NavLink({ entry, current, compact, sub, onNavigate }: LinkProps) {
  const onClick = (e: MouseEvent<HTMLAnchorElement>) => {
    if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    navigate(entry.route);
    onNavigate();
  };
  return (
    <a
      // eslint-disable-next-line safe-primitives/safe-url-attributes -- a route a module registered (checked at start-up), not a user-editable URL
      href={entry.route}
      className={sub ? "diq-shell__nav-link diq-nav__sublink" : "diq-shell__nav-link"}
      {...(current ? { "aria-current": "page" as const } : {})}
      {...(compact ? { title: entry.label } : {})}
      onClick={onClick}
    >
      {!sub && entry.icon && <Icon name={entry.icon} size={18} />}
      <span className={compact ? "diq-sr-only" : "diq-nav__label"}>{entry.label}</span>
      {entry.useCount && <Count useCount={entry.useCount} />}
    </a>
  );
}

interface SectionProps {
  readonly label: string;
  readonly icon: IconName;
  readonly entries: readonly NavEntry[];
  readonly current: NavEntry | undefined;
  readonly compact: boolean;
  readonly path: string;
  readonly onNavigate: () => void;
}

/** An expandable group of pages; in the collapsed menu it is an icon that opens a flyout. */
function Section({ label, icon, entries, current, compact, path, onNavigate }: SectionProps) {
  const listId = useId();
  const [chosen, setChosen] = useState<boolean>();
  const [flyout, setFlyout] = useState(false);
  const holdsCurrent = current !== undefined && entries.includes(current);
  const open = chosen ?? holdsCurrent;

  // A flyout does not outlive the page it was opened on.
  useEffect(() => setFlyout(false), [path, compact]);

  const list = (
    <ul id={listId} hidden={!compact && !open}>
      {entries.map((n, i) => (
        <li key={n.id}>
          {n.tool && !entries[i - 1]?.tool && (
            <p className="diq-nav__subhead">{t("subheadTools")}</p>
          )}
          <NavLink entry={n} current={n === current} sub onNavigate={onNavigate} />
        </li>
      ))}
    </ul>
  );
  const cls = holdsCurrent
    ? "diq-shell__nav-link diq-nav__toggle diq-nav__toggle--current"
    : "diq-shell__nav-link diq-nav__toggle";

  if (compact) {
    return (
      <li>
        <Popover
          label={label}
          open={flyout}
          onOpenChange={setFlyout}
          trigger={(p) => (
            <button {...p} type="button" className={cls} title={label}>
              <Icon name={icon} size={18} />
              <span className="diq-sr-only">{label}</span>
            </button>
          )}
        >
          <p className="diq-nav__subhead">{label}</p>
          {list}
        </Popover>
      </li>
    );
  }
  return (
    <li>
      <button
        type="button"
        className={cls}
        aria-expanded={open}
        aria-controls={listId}
        onClick={() => setChosen(!open)}
      >
        <Icon name={icon} size={18} />
        <span className="diq-nav__label">{label}</span>
        <Icon name="chevronRight" size={14} />
      </button>
      {list}
    </li>
  );
}

/**
 * The console's left menu as the mockup draws it: "Work" (Home, Requests, Directory) and "Govern" (Clean up, Reports, Audit, Automation), any entry that names no section, and Settings at the bottom. Only the entries the session may use are passed in.
 */
export function SideNav({
  entries,
  path,
  compact,
  onNavigate,
}: {
  readonly entries: readonly NavEntry[];
  readonly path: string;
  readonly compact: boolean;
  readonly onNavigate: () => void;
}) {
  const current = currentEntry(entries, path);
  const link = (n: NavEntry) => (
    <li key={n.id}>
      <NavLink entry={n} current={n === current} compact={compact} onNavigate={onNavigate} />
    </li>
  );
  const section = (id: NavSection, label: string, icon: IconName) => {
    const items = inSection(entries, id);
    return items.length === 0 ? null : (
      <Section
        label={label}
        icon={icon}
        entries={items}
        current={current}
        compact={compact}
        path={path}
        onNavigate={onNavigate}
      />
    );
  };
  const work = inSection(entries, "work");
  const other = inSection(entries, undefined);
  const directory = section("directory", t("sectionDirectory"), "users");
  const cleanup = section("cleanup", t("sectionCleanup"), "broom");
  const reports = section("reports", t("sectionReports"), "report");
  const requests = inSection(entries, "requests");
  const audit = section("audit", t("sectionAudit"), "audit");
  const automation = section("automation", t("sectionAutomation"), "bolt");
  const settingsList = settingsEntries(entries);
  const first = settingsList[0];
  // Settings is one link; its pages are listed in the Settings sub-menu beside the page.
  const settings =
    first === undefined ? null : (
      <li>
        <NavLink
          entry={{
            id: "settings",
            label: t("sectionSettings"),
            route: first.route,
            icon: "settings",
          }}
          current={current !== undefined && settingsList.includes(current)}
          compact={compact}
          onNavigate={onNavigate}
        />
      </li>
    );
  return (
    <nav className="diq-shell__nav" aria-label="Main">
      {(work.length > 0 || requests.length > 0 || directory) && (
        <div className="diq-nav__group">
          <p className="diq-nav__heading">{t("groupWork")}</p>
          <ul>
            {work.map(link)}
            {requests.map(link)}
            {directory}
          </ul>
        </div>
      )}
      {(cleanup || reports || audit || automation) && (
        <div className="diq-nav__group">
          <p className="diq-nav__heading">{t("groupGovern")}</p>
          <ul>
            {cleanup}
            {reports}
            {audit}
            {automation}
          </ul>
        </div>
      )}
      {other.length > 0 && (
        <div className="diq-nav__group">
          <ul>{other.map(link)}</ul>
        </div>
      )}
      {settings && (
        <div className="diq-nav__group diq-nav__group--end">
          <ul>{settings}</ul>
        </div>
      )}
    </nav>
  );
}

/** The Settings sub-menu: the Settings pages in Identity, Governance and System groups. */
export function SettingsSubnav({
  entries,
  current,
}: {
  readonly entries: readonly NavEntry[];
  readonly current: NavEntry | undefined;
}) {
  const list = settingsEntries(entries);
  const labels = {
    identity: t("groupIdentity"),
    governance: t("groupGovernance"),
    system: t("groupSystem"),
  } as const;
  return (
    <nav className="diq-settings__nav" aria-label={t("settingsAreas")}>
      {SETTINGS_GROUPS.map((g) => {
        const items = list.filter((n) => n.group === g);
        return items.length === 0 ? null : (
          <div key={g} className="diq-settings__group">
            <p className="diq-nav__subhead">{labels[g]}</p>
            <ul>
              {items.map((n) => (
                <li key={n.id}>
                  <NavLink entry={n} current={n === current} onNavigate={() => undefined} />
                </li>
              ))}
            </ul>
          </div>
        );
      })}
    </nav>
  );
}
