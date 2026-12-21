import type { WebModule } from "../../app/modules";
import { t } from "./messages";
import { ObjectPage } from "./object-page";
import { SEARCH_PATH } from "./search-results-model";
import { SearchResultsPage } from "./search-results-page";
import { UserSearchPage } from "./user-search-page";

const USERS_PATH = "/directory/users";

/** The directory web module: user search (T-0670), the full search results page (T-1100) and the object page for users, groups, computers and contacts (M2a-F4). Its ID equals the server module and OpenAPI tag. */
export const directoryModule: WebModule = {
  id: "directory",
  register(r) {
    r.route({ path: USERS_PATH, component: UserSearchPage });
    for (const kind of ["users", "groups", "computers", "contacts"]) {
      r.route({ path: `/directory/${kind}/*`, component: ObjectPage });
    }
    r.route({ path: SEARCH_PATH, component: SearchResultsPage });
    r.nav({
      id: "directory.users",
      label: t("navUsers"),
      route: USERS_PATH,
      section: "directory",
      icon: "user",
      order: 10,
    });
    r.palette({
      id: "directory.search-users",
      label: t("paletteSearchUsers"),
      keywords: ["find", "user", "account", "people", "directory"],
      route: USERS_PATH,
    });
  },
};
