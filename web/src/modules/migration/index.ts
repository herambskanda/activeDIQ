import type { WebModule } from "../../app/modules";
import { ImportPage } from "./import-page";
import { t } from "./messages";

const MIGRATION_PATH = "/migration";

/** The ManageEngine importer's column report (M2c-F5). Its ID equals the server module and OpenAPI tag. */
export const migrationModule: WebModule = {
  id: "migration",
  register(r) {
    r.route({ path: MIGRATION_PATH, component: ImportPage });
    r.nav({
      id: "migration.import",
      label: t("navImport"),
      route: MIGRATION_PATH,
      requires: "migration.import",
      section: "settings",
      group: "system",
      icon: "upload",
      order: 50,
    });
  },
};
