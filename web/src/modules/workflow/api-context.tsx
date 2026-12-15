import { createContext, type ReactNode, useContext } from "react";

import { WorkflowError, type WorkflowApi } from "./types";

const refuse = (): Promise<never> => Promise.reject(new WorkflowError("unavailable"));

/**
 * What the screens use until the generated client is wired in: every call fails as "unavailable",
 * so a screen shows its error state with a retry and never invents data.
 */
export const unavailableApi: WorkflowApi = {
  getSettings: refuse,
  listRequests: refuse,
  getRequest: refuse,
  listItems: refuse,
  decide: refuse,
  confirmStepUp: refuse,
  withdraw: refuse,
  retryFailed: refuse,
  getNeedsYou: refuse,
};

const Ctx = createContext<WorkflowApi>(unavailableApi);

export function WorkflowApiProvider({
  api,
  children,
}: {
  readonly api: WorkflowApi;
  readonly children: ReactNode;
}) {
  return <Ctx.Provider value={api}>{children}</Ctx.Provider>;
}

export const useWorkflowApi = (): WorkflowApi => useContext(Ctx);
