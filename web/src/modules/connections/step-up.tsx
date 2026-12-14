import { useState } from "react";

import { ApiError, unwrap } from "../../api/client";
import { TextInput } from "../../ds/components";
import type { ApiClient } from "./api";
import { t } from "./messages";

export const needsStepUp = (e: unknown): boolean =>
  e instanceof ApiError && e.problem.type.endsWith("/step-up-required");

/**
 * The inline step-up of a write: when the server asks for a fresh second factor, a code field shows
 * (`StepUpField`) and the next `run` re-verifies it before doing the write.
 */
export function useStepUp(client: ApiClient) {
  const [needed, setNeeded] = useState(false);
  const [code, setCode] = useState("");
  async function run<T>(write: () => Promise<T>): Promise<T> {
    if (needed) {
      await unwrap(client.POST("/auth/step-up", { body: { code: code.trim() } }));
      setNeeded(false);
      setCode("");
    }
    try {
      return await write();
    } catch (e) {
      if (needsStepUp(e)) setNeeded(true);
      throw e;
    }
  }
  return { needed, code, setCode, run };
}

export function StepUpField({ stepUp }: { readonly stepUp: ReturnType<typeof useStepUp> }) {
  if (!stepUp.needed) return null;
  return (
    <>
      <p className="diq-hint" role="status">
        {t("stepUpHint")}
      </p>
      <TextInput
        label={t("stepUpLabel")}
        autoComplete="one-time-code"
        inputMode="numeric"
        autoFocus
        value={stepUp.code}
        onChange={(e) => stepUp.setCode(e.target.value)}
      />
    </>
  );
}
