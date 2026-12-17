import { t } from "./messages";
import type { WebModule } from "./modules";
import { HomePage } from "./pages/home";

/** The screens the console owns itself: Home. Pages that are not built are not registered, so the menu shows only what works. */
export const consoleModule: WebModule = {
  id: "console",
  register(r) {
    r.route({ path: "/", component: HomePage });
    r.nav({
      id: "console.home",
      label: t("overview"),
      route: "/",
      section: "work",
      icon: "home",
      order: 0,
    });
  },
};
