import type { WebModule } from "../../app/modules";
import { ActivityPage } from "./activity-page";
import { PERM_READ } from "./api";
import { t } from "./messages";

export const ACTIVITY_PATH = "/audit/activity";

/** The audit trail screens (the server's platform.audit). Its ID is the web module's own. */
export const auditModule: WebModule = {
  id: "audit",
  register(r) {
    r.route({ path: ACTIVITY_PATH, component: ActivityPage });
    r.nav({
      id: "audit.activity",
      label: t("nav"),
      route: ACTIVITY_PATH,
      requires: PERM_READ,
      section: "govern",
      icon: "report",
      order: 40,
    });
    r.palette({
      id: "audit.activity",
      label: t("palette"),
      keywords: ["audit", "activity", "events", "trail", "log", "who changed"],
      route: ACTIVITY_PATH,
    });
  },
};
