import type { WebModule } from "../../app/modules";
import { t } from "./messages";
import { REQUESTS_PATH } from "./paths";
import { RequestPage } from "./request-page";
import { RequestsPage } from "./requests-page";
import { useNeedsYouCount } from "./needs-you";

export { NeedsYou, NeedsYouCard, useNeedsYou, useNeedsYouCount } from "./needs-you";
export { WorkflowApiProvider } from "./api-context";
export type { WorkflowApi } from "./types";

/**
 * The approval screens (M2d-F1 S1): the Requests list, the Request page and the Needs-you card.
 * The module's ID equals the server module and OpenAPI tag. Its data comes from a `WorkflowApi`
 * (see `types.ts`); until the generated client is wired in, every read answers "unavailable" and the
 * screens show their error state. It is not in `app/modules.gen.ts` yet, so no route or menu entry
 * reaches it before the API exists.
 */
export const workflowModule: WebModule = {
  id: "workflow",
  register(r) {
    r.route({ path: REQUESTS_PATH, component: RequestsPage });
    r.route({ path: `${REQUESTS_PATH}/*`, component: RequestPage });
    r.nav({
      id: "workflow.requests",
      label: t("title"),
      route: REQUESTS_PATH,
      badge: useNeedsYouCount,
    });
    r.palette({
      id: "workflow.requests",
      label: t("palette"),
      keywords: ["approval", "approve", "request", "workflow", "pending"],
      route: REQUESTS_PATH,
    });
  },
};
