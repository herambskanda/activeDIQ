import { useId, useState } from "react";

import { Banner, Button, TextInput } from "../../ds/components";
import { useWorkflowApi } from "./api-context";
import { t } from "./messages";
import { type RequestDetail, WorkflowError } from "./types";

export const REASON_MAX = 1000;

/** What a refused decision tells the page to show above the request. */
export type DecisionNote =
  | { readonly kind: "plan_changed" }
  | { readonly kind: "decided_elsewhere" }
  | { readonly kind: "not_approver" }
  | { readonly kind: "self_approval" }
  | { readonly kind: "assignee_changed" }
  | { readonly kind: "workflows_off" }
  | { readonly kind: "failed" };

export function noteBanner(note: DecisionNote) {
  switch (note.kind) {
    case "plan_changed":
      return (
        <Banner tone="warn" title={t("staleTitle")}>
          {t("staleBody")}
        </Banner>
      );
    case "decided_elsewhere":
      return (
        <Banner tone="crit" title={t("decidedElsewhereTitle")}>
          {t("decidedElsewhereAnon")}
        </Banner>
      );
    case "not_approver":
      return (
        <Banner tone="warn" title={t("notApproverTitle")}>
          {t("notApproverBody")}
        </Banner>
      );
    case "self_approval":
      return (
        <Banner tone="warn" title={t("selfApprovalTitle")}>
          {t("selfApprovalBody")}
        </Banner>
      );
    case "assignee_changed":
      return (
        <Banner tone="warn" title={t("assigneeChangedTitle")}>
          {t("assigneeChangedBody")}
        </Banner>
      );
    case "workflows_off":
      return (
        <Banner tone="warn" title={t("switchedOffTitle")}>
          {t("switchedOffBody")}
        </Banner>
      );
    case "failed":
      return (
        <Banner tone="crit" title={t("decisionFailed")}>
          {t("decisionFailedBody")}
        </Banner>
      );
  }
}

const noteOf = (e: WorkflowError): DecisionNote => {
  switch (e.kind) {
    case "plan_changed":
    case "decided_elsewhere":
    case "not_approver":
    case "self_approval":
    case "assignee_changed":
    case "workflows_off":
      return { kind: e.kind };
    default:
      return { kind: "failed" };
  }
};

/**
 * Approve or Reject. Offered only when the server said the viewer can decide. A reason is required
 * on Reject only (FR-14). When the server asks for a fresh second factor, an authenticator-code
 * field appears inline and the pending decision is confirmed with it.
 */
export function DecisionPanel({
  detail,
  onNote,
  onDecided,
}: {
  readonly detail: RequestDetail;
  readonly onNote: (n: DecisionNote | null) => void;
  readonly onDecided: () => void;
}) {
  const api = useWorkflowApi();
  const [reason, setReason] = useState("");
  const [reasonError, setReasonError] = useState("");
  const [pending, setPending] = useState<"approve" | "reject" | null>(null);
  const [code, setCode] = useState("");
  const [codeError, setCodeError] = useState("");
  const [busy, setBusy] = useState(false);
  const reasonId = useId();

  async function submit(decision: "approve" | "reject", withCode: boolean) {
    if (decision === "reject" && reason.trim() === "") {
      setReasonError(t("reasonRequired"));
      document.getElementById(reasonId)?.focus();
      return;
    }
    if (withCode && !/^\d{6}$/.test(code.trim())) {
      setCodeError(t("codeInvalid"));
      return;
    }
    setReasonError("");
    setCodeError("");
    onNote(null);
    setBusy(true);
    try {
      if (withCode) await api.confirmStepUp(code.trim());
      if (decision === "approve")
        await api.approve(detail.request.requestId, detail.planHash, reason.trim());
      else await api.reject(detail.request.requestId, detail.planHash, reason.trim());
      setPending(null);
      setCode("");
      onDecided();
    } catch (e) {
      const err = e instanceof WorkflowError ? e : new WorkflowError("failed");
      if (err.kind === "step_up_required") {
        setPending(decision);
        setCode("");
      } else if (err.kind === "invalid_code") {
        setCodeError(t("codeWrong"));
      } else {
        setPending(null);
        onNote(noteOf(err));
        if (err.kind !== "failed") onDecided();
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="wf-card" aria-labelledby={`${reasonId}-h`}>
      <h2 id={`${reasonId}-h`}>{t("decisionTitle")}</h2>
      <div>
        <label className="diq-field__label" htmlFor={reasonId}>
          {t("reasonLabel")}
        </label>
        <textarea
          id={reasonId}
          className="diq-input wf-textarea"
          maxLength={REASON_MAX}
          value={reason}
          aria-invalid={reasonError !== ""}
          aria-describedby={reasonError === "" ? undefined : `${reasonId}-e`}
          onChange={(e) => setReason(e.target.value)}
        />
        <span className="wf-count diq-mono">
          {t("reasonCount", { n: reason.length, max: REASON_MAX })}
        </span>
        {reasonError !== "" && (
          <p id={`${reasonId}-e`} className="diq-field__error" role="alert">
            {reasonError}
          </p>
        )}
      </div>
      {pending !== null && (
        <form
          className="wf-gap"
          onSubmit={(e) => {
            e.preventDefault();
            void submit(pending, true);
          }}
        >
          <p className="diq-hint" role="status">
            {t("codeHint")}
          </p>
          <TextInput
            label={t("codeLabel")}
            className="diq-mono"
            inputMode="numeric"
            pattern="[0-9]*"
            maxLength={6}
            autoComplete="one-time-code"
            autoFocus
            value={code}
            error={codeError === "" ? undefined : codeError}
            onChange={(e) => setCode(e.target.value)}
          />
          <div className="wf-actions">
            <Button type="submit" variant="primary" loading={busy}>
              {pending === "approve" ? t("confirmApprove") : t("confirmReject")}
            </Button>
            <Button onClick={() => setPending(null)}>{t("cancel")}</Button>
          </div>
        </form>
      )}
      {pending === null && (
        <div className="wf-actions">
          <Button variant="primary" loading={busy} onClick={() => void submit("approve", false)}>
            {t("approveButton")}
          </Button>
          <Button loading={busy} onClick={() => void submit("reject", false)}>
            {t("rejectButton")}
          </Button>
        </div>
      )}
      <span className="diq-sr-only" role="status">
        {busy ? t("working") : ""}
      </span>
    </section>
  );
}
