import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import "../ds/tokens.css";
import "../ds/base.css";
import "../ds/brand.css";
import "../ds/components/components.css";
import { initLocale, registerPseudoLocale } from "./i18n";
import { webModules } from "./modules.gen";
import { Shell } from "./shell";

const root = document.getElementById("root");
if (!root) throw new Error("index.html has no #root element");

// Locale: the account's saved language (no API field carries it yet), then Accept-Language.
// The pseudo-locale exists only in a build that asks for it (the Playwright suite).
const pseudo = import.meta.env["VITE_DIQ_PSEUDO_LOCALE"];
if (typeof pseudo === "string" && pseudo !== "") registerPseudoLocale(pseudo);
initLocale({ account: undefined, accepted: navigator.languages });

createRoot(root).render(
  <StrictMode>
    <Shell modules={webModules} />
  </StrictMode>,
);
