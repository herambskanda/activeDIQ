import { api } from "../../api/client";
import { useLocation } from "../../app/location";
import type { ApiClient } from "./api";
import { ReportPage } from "./report-page";
import { RunDetailsPage } from "./run-details";

/** `/reports/<id>` is a report; `/reports/<id>/runs/<runId>` is that run's details (design 5). */
export function ReportRoute({ client = api }: { readonly client?: ApiClient }) {
  const { pathname } = useLocation();
  const parts = pathname.split("/");
  if (parts[3] === "runs" && parts[4] !== undefined && parts[4] !== "") {
    return (
      <RunDetailsPage
        client={client}
        definitionId={decodeURIComponent(parts[2] ?? "")}
        runId={decodeURIComponent(parts[4])}
      />
    );
  }
  return <ReportPage client={client} />;
}
