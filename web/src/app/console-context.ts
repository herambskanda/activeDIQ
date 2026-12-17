import { createContext } from "react";

import type { NavEntry } from "./modules";

/** What the shell knows about the signed-in session, for the screens it owns (Home). */
export interface ConsoleSession {
  /** The menu entries this session may use. */
  readonly nav: readonly NavEntry[];
}

export const ConsoleContext = createContext<ConsoleSession>({ nav: [] });
