import type { WebModule } from "../../app/modules";
import { t } from "./messages";
import { LibraryPage } from "./library-page";
import { ReportRoute } from "./report-route";
import { SchedulesPage } from "./schedules-page";

const REPORTS_PATH = "/reports";

/**
 * The reports web module: library, `/` search, run and results (T-0966), export, run details and
 * schedules (T-0967). Its ID equals the server module and OpenAPI tag. The longest "/*" prefix wins,
 * so `/reports/schedules/*` is never taken for a report called "schedules".
 */
export const reportsModule: WebModule = {
  id: "reports",
  register(r) {
    r.route({ path: REPORTS_PATH, component: LibraryPage });
    r.route({ path: "/reports/schedules", component: SchedulesPage });
    r.route({ path: "/reports/schedules/*", component: SchedulesPage });
    r.route({ path: "/reports/*", component: ReportRoute });
    r.nav({
      id: "reports.library",
      label: t("navReports"),
      route: REPORTS_PATH,
      requires: "reports.run",
      section: "reports",
      icon: "report",
      order: 10,
    });
    r.nav({
      id: "reports.schedules",
      label: t("schedulesTitle"),
      route: "/reports/schedules",
      requires: "reports.run",
      section: "reports",
      icon: "clock",
      order: 20,
    });
    r.palette({
      id: "reports.library",
      label: t("paletteReports"),
      keywords: ["report", "library", "run", "export", "audit"],
      route: REPORTS_PATH,
    });
  },
};
