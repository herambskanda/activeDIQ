import type { WebModule } from "../../app/modules";
import { PERM_READ } from "./api";
import { ConnectionsPage } from "./connections-page";
import { DIRECTORIES_PATH } from "./paths";
import { DirectoryRoute } from "./directories-route";
import { t } from "./messages";

/** The directory connections screens (M2a-F3). Its ID equals the server module and OpenAPI tag. */
export const connectionsModule: WebModule = {
  id: "connections",
  register(r) {
    r.route({ path: DIRECTORIES_PATH, component: ConnectionsPage });
    r.route({ path: `${DIRECTORIES_PATH}/*`, component: DirectoryRoute });
    r.nav({
      id: "connections.list",
      label: t("title"),
      route: DIRECTORIES_PATH,
      requires: PERM_READ,
      section: "settings",
      group: "identity",
      icon: "database",
      order: 10,
    });
    r.palette({
      id: "connections.list",
      label: t("palette"),
      keywords: ["directory", "connection", "active directory", "forest", "connector"],
      route: DIRECTORIES_PATH,
    });
  },
};
