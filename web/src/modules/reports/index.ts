import type { WebModule } from "../../app/modules";
import { LibraryPage } from "./library-page";
import { ReportRoute } from "./report-route";
import { SchedulesPage } from "./schedules-page";

/**
 * The reports web module: library, `/` search, run and results (T-0966), export, run details and
 * schedules (T-0967). Its ID equals the server module and OpenAPI tag. The longest "/*" prefix wins,
 * so `/reports/schedules/*` is never taken for a report called "schedules".
 */
export const reportsModule: WebModule = {
  id: "reports",
  register(r) {
    r.route({ path: "/reports", component: LibraryPage });
    r.route({ path: "/reports/schedules", component: SchedulesPage });
    r.route({ path: "/reports/schedules/*", component: SchedulesPage });
    r.route({ path: "/reports/*", component: ReportRoute });
  },
};
