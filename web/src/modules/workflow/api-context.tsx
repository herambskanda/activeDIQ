import { createContext, type ReactNode, useContext } from "react";

import { api } from "../../api/client";
import { createWorkflowApi } from "./api";
import type { WorkflowApi } from "./types";

/** The screens use the real client unless a test or story hands them another `WorkflowApi`. */
const Ctx = createContext<WorkflowApi>(createWorkflowApi(api));

export function WorkflowApiProvider({
  api: value,
  children,
}: {
  readonly api: WorkflowApi;
  readonly children: ReactNode;
}) {
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export const useWorkflowApi = (): WorkflowApi => useContext(Ctx);
