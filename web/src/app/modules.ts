import type { ComponentType } from "react";

import type { IconName } from "../ds/components/icon";

// EP-15, the web screen module (blueprint §4). A web module is the only way a screen enters the
// console: it registers routes, palette entries and search-result renderers through the Registrar.
// The shell (src/app) and the design system (src/ds) never import src/modules; the generated
// modules.gen.ts, added with the first module, is the only place that names one (blueprint §2
// rule 8).

export interface RouteSpec {
  /**
   * Absolute path, for example "/objects". A path ending in "/*" matches that path's children
   * ("/reports/*" matches "/reports/x" but not "/reports"); an exact path always wins over it.
   */
  readonly path: string;
  readonly component: ComponentType;
}

/**
 * A command-palette entry. It opens a screen, so it names the route it opens; start-up fails if no
 * module registered that route, which keeps a dead entry from shipping.
 */
export interface PaletteEntry {
  /** Unique across all modules, for example "directory.search-users". */
  readonly id: string;
  /** What the palette shows. */
  readonly label: string;
  /** Extra words the palette matches on besides the label. */
  readonly keywords: readonly string[];
  /** The absolute path of a registered route. */
  readonly route: string;
}

/**
 * Where an entry sits in the left menu: under the "Work" or "Govern" heading, or inside the
 * expandable "Directory" or "Settings" section. An entry without one is listed after "Govern".
 */
export type NavSection = "work" | "directory" | "govern" | "settings";

/** The groups of the Settings sub-menu, in the order they are shown. */
export const SETTINGS_GROUPS = ["identity", "governance", "system"] as const;
export type SettingsGroup = (typeof SETTINGS_GROUPS)[number];

/**
 * A navigation entry in the console's left menu. It opens a screen, so it names the route it opens;
 * start-up fails if no module registered that route. `requires` is a catalogue permission name: the
 * shell shows the entry only when the session holds it (display only; the API stays the authority).
 */
export interface NavEntry {
  /** Unique across all modules, for example "reports.library". */
  readonly id: string;
  readonly label: string;
  /**
   * The absolute path of a registered route; the entry is current while the address is under it and
   * no other entry names a longer part of the address.
   */
  readonly route: string;
  /** Permission the session must hold for the entry to show; absent means always shown. */
  readonly requires?: string;
  readonly section?: NavSection;
  readonly icon?: IconName;
  /** Position within the section, lowest first; entries without one keep registration order. */
  readonly order?: number;
  /** For Settings pages: the group of the Settings sub-menu the page sits in. */
  readonly group?: SettingsGroup;
  /** Listed under the section's "Tools" subheading. */
  readonly tool?: boolean;
  /** The page behind the entry is not built yet: the menu says so and Home does not link to it. */
  readonly underDevelopment?: boolean;
  /**
   * A count badge. A React hook, called on every render of the entry; undefined or 0 shows nothing.
   * Return a number only when the API provides it.
   */
  readonly useCount?: () => number | undefined;
}

/**
 * Renders one search result of a registered type. The shape of `result` is the API's search result
 * for that type, which the module that registers the renderer owns.
 */
export type SearchResultRenderer<T = unknown> = ComponentType<{ readonly result: T }>;

export interface Registrar {
  route(spec: RouteSpec): void;
  palette(entry: PaletteEntry): void;
  nav(entry: NavEntry): void;
  searchResults(type: string, renderer: SearchResultRenderer): void;
}

/** What the registered modules contribute, collected once at start-up. */
export interface Contributions {
  readonly routes: readonly RouteSpec[];
  readonly palette: readonly PaletteEntry[];
  /** Navigation entries in registration order. */
  readonly nav: readonly NavEntry[];
  /** Search-result renderers by result type. */
  readonly searchResults: ReadonlyMap<string, SearchResultRenderer>;
}

export interface WebModule {
  /** The module ID; it equals the server module ID and its OpenAPI tag. */
  readonly id: string;
  register(r: Registrar): void;
}

/**
 * Collects what the given modules register. A duplicate module ID, route path, palette entry ID or
 * search-result type throws, and so does a palette entry naming a route no module registered, so a
 * mistake fails at start-up rather than shadowing a screen or leaving a dead entry. A module that
 * registers no palette entry or renderer is unaffected.
 */
export function collectContributions(modules: readonly WebModule[]): Contributions {
  const ids = new Set<string>();
  const routes = new Map<string, RouteSpec>();
  const palette = new Map<string, { readonly entry: PaletteEntry; readonly module: string }>();
  const nav = new Map<string, { readonly entry: NavEntry; readonly module: string }>();
  const searchResults = new Map<string, SearchResultRenderer>();
  for (const m of modules) {
    if (ids.has(m.id)) throw new Error(`duplicate web module id "${m.id}"`);
    ids.add(m.id);
    m.register({
      route(spec) {
        if (!spec.path.startsWith("/")) {
          throw new Error(`module "${m.id}": route path "${spec.path}" must start with "/"`);
        }
        if (routes.has(spec.path)) {
          throw new Error(`module "${m.id}": route "${spec.path}" is already registered`);
        }
        routes.set(spec.path, spec);
      },
      palette(entry) {
        if (entry.id === "" || entry.label.trim() === "") {
          throw new Error(`module "${m.id}": palette entry "${entry.id}" needs an id and a label`);
        }
        const prior = palette.get(entry.id);
        if (prior) {
          throw new Error(
            `module "${m.id}": palette entry "${entry.id}" is already registered by module "${prior.module}"`,
          );
        }
        palette.set(entry.id, { entry, module: m.id });
      },
      nav(entry) {
        if (entry.id === "" || entry.label.trim() === "") {
          throw new Error(`module "${m.id}": nav entry "${entry.id}" needs an id and a label`);
        }
        const prior = nav.get(entry.id);
        if (prior) {
          throw new Error(
            `module "${m.id}": nav entry "${entry.id}" is already registered by module "${prior.module}"`,
          );
        }
        nav.set(entry.id, { entry, module: m.id });
      },
      searchResults(type, renderer) {
        if (type === "") throw new Error(`module "${m.id}": search-result type must not be empty`);
        if (searchResults.has(type)) {
          throw new Error(`module "${m.id}": search-result type "${type}" is already registered`);
        }
        searchResults.set(type, renderer);
      },
    });
  }
  // Routes of every module are known only now, so a palette entry may name another module's route.
  for (const { entry, module } of palette.values()) {
    if (!routes.has(entry.route)) {
      throw new Error(
        `module "${module}": palette entry "${entry.id}" names route "${entry.route}", which no module registered`,
      );
    }
  }
  for (const { entry, module } of nav.values()) {
    if (!routes.has(entry.route)) {
      throw new Error(
        `module "${module}": nav entry "${entry.id}" names route "${entry.route}", which no module registered`,
      );
    }
  }
  return {
    routes: [...routes.values()],
    nav: [...nav.values()].map((n) => n.entry),
    palette: [...palette.values()].map((p) => p.entry),
    searchResults,
  };
}

/** The route for `path`: an exact path first, then the longest "/*" prefix that contains it. */
export function matchRoute(routes: readonly RouteSpec[], path: string): RouteSpec | undefined {
  const exact = routes.find((r) => r.path === path);
  if (exact) return exact;
  let best: RouteSpec | undefined;
  for (const r of routes) {
    if (!r.path.endsWith("/*")) continue;
    const prefix = r.path.slice(0, -1); // keeps the trailing "/"
    if (path.startsWith(prefix) && (best === undefined || r.path.length > best.path.length)) {
      best = r;
    }
  }
  return best;
}
