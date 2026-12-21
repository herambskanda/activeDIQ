import type { WebModule } from "../../app/modules";
import { t, ti } from "./messages";
import { AlertSettingsPage } from "./alert-settings";
import { InboxPage } from "./inbox-page";
import { INBOX_PATH, REQUESTS_PATH, WORKFLOWS_PATH } from "./paths";
import { RequestPage } from "./request-page";
import { RequestsPage } from "./requests-page";
import { useNeedsYouCount } from "./needs-you";

export { NeedsYou, NeedsYouCard, useNeedsYou, useNeedsYouCount } from "./needs-you";
export { WorkflowApiProvider } from "./api-context";
export type { WorkflowApi } from "./types";

/**
 * The approval screens (M2d-F1 S1): the Requests list, the Request page and the Needs-you card.
 * The module's ID equals the server module and OpenAPI tag. Its data comes from a `WorkflowApi`
 * (see `types.ts`), implemented over the generated client in `api.ts`.
 */
export const workflowModule: WebModule = {
  id: "workflow",
  register(r) {
    r.route({ path: REQUESTS_PATH, component: RequestsPage });
    r.route({ path: `${REQUESTS_PATH}/*`, component: RequestPage });
    r.route({ path: WORKFLOWS_PATH, component: AlertSettingsPage });
    r.route({ path: INBOX_PATH, component: InboxPage });
    r.nav({
      id: "workflow.requests",
      label: t("title"),
      route: REQUESTS_PATH,
      section: "requests",
      icon: "inbox",
      order: 5,
      useCount: useNeedsYouCount,
    });
    r.palette({
      id: "workflow.requests",
      label: t("palette"),
      keywords: ["approval", "approve", "request", "workflow", "pending"],
      route: REQUESTS_PATH,
    });
    r.nav({
      id: "workflow.inbox",
      label: ti("title"),
      route: INBOX_PATH,
      section: "requests",
      icon: "inbox",
      order: 6,
      useCount: useNeedsYouCount,
    });
    r.palette({
      id: "workflow.inbox",
      label: ti("palette"),
      keywords: ["approve", "reject", "inbox", "pending", "waiting"],
      route: INBOX_PATH,
    });
  },
};
