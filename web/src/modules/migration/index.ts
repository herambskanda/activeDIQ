import { useEffect } from "react";

import { navigate, useLocation } from "../../app/location";
import type { WebModule } from "../../app/modules";
import { ImportPage } from "./import-page";
import { t } from "./messages";

const MIGRATION_PATH = "/migration";
/** The address the approved mockup uses; it opens the same page. */
const MOCKUP_PATH = "/settings/migration";

function MockupAddress() {
  const { search } = useLocation();
  useEffect(() => {
    const q = search.toString();
    navigate(q === "" ? MIGRATION_PATH : `${MIGRATION_PATH}?${q}`, { replace: true });
  }, [search]);
  return null;
}

/** The ManageEngine importer's column report (M2c-F5). Its ID equals the server module and OpenAPI tag. */
export const migrationModule: WebModule = {
  id: "migration",
  register(r) {
    r.route({ path: MIGRATION_PATH, component: ImportPage });
    r.route({ path: MOCKUP_PATH, component: MockupAddress });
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
