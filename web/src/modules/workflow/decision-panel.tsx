import { useCallback, useId, useState } from "react";

import { Banner, Button, TextInput } from "../../ds/components";
import { useWorkflowApi } from "./api-context";
import { t } from "./messages";
import { type RequestDetail, WorkflowError } from "./types";

export const REASON_MAX = 1000;

interface Refusal {
  readonly detail?: string | undefined;
  readonly traceId?: string | undefined;
}

const serverWords = ({ detail, traceId }: Refusal) => (
  <>
    {detail}
    {traceId !== undefined && <span className="diq-mono"> {t("traceId", { id: traceId })}</span>}
  </>
);

/** What a refused decision tells the page to show above the request. */
export type DecisionNote =
  | { readonly kind: "plan_changed" }
  | { readonly kind: "plan_updated" }
  | ({ readonly kind: "conflict" } & Refusal)
  | { readonly kind: "not_approver" }
  | { readonly kind: "self_approval" }
  | { readonly kind: "assignee_changed" }
  | { readonly kind: "workflows_off" }
  | ({ readonly kind: "failed" } & Refusal);

export function noteBanner(note: DecisionNote) {
  switch (note.kind) {
    case "plan_changed":
      return (
        <Banner tone="warn" title={t("staleTitle")}>
          {t("staleBody")}
        </Banner>
      );
    case "plan_updated":
      return (
        <Banner tone="warn" title={t("staleTitle")}>
          {t("updatedBody")}
        </Banner>
      );
    case "conflict":
      return (
        <Banner tone="crit" title={t("decisionRefused")}>
          {serverWords(note)}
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
      // A release the server refuses leaves the decision recorded, so the server's answer is never
      // reworded as "not recorded": the re-read timeline shows what was.
      return note.detail === undefined ? (
        <Banner tone="crit" title={t("decisionFailed")}>
          {t("decisionFailedBody")}
        </Banner>
      ) : (
        <Banner tone="crit" title={t("decisionRefused")}>
          {serverWords(note)} {t("decisionCheckTimeline")}
        </Banner>
      );
  }
}

const noteOf = (e: WorkflowError): DecisionNote => {
  switch (e.kind) {
    case "plan_changed":
    case "not_approver":
    case "self_approval":
    case "assignee_changed":
    case "workflows_off":
      return { kind: e.kind };
    case "conflict":
      return { kind: "conflict", detail: e.detail, traceId: e.traceId };
    default:
      return { kind: "failed", detail: e.detail, traceId: e.traceId };
  }
};

type Verdict = "approve" | "reject";

/**
 * The state of one Approve or Reject decision, shared by the buttons in the page header and the
 * reason and code fields beside the plan. A reason is required on Reject only (FR-14). When the
 * server asks for a fresh second factor, the pending decision is confirmed with an authenticator code.
 */
export function useDecision(
  detail: RequestDetail,
  rowsShown: boolean,
  onNote: (n: DecisionNote | null) => void,
  onDecided: () => void,
) {
  const api = useWorkflowApi();
  const [reason, setReason] = useState("");
  const [reasonError, setReasonError] = useState("");
  const [pending, setPending] = useState<Verdict | null>(null);
  const [code, setCode] = useState("");
  const [codeError, setCodeError] = useState("");
  const [busy, setBusy] = useState(false);
  const reasonId = useId();
  const cancel = useCallback(() => setPending(null), []);

  async function submit(decision: Verdict, withCode: boolean) {
    // Never approve a plan whose rows the approver has not been shown.
    if (decision === "approve" && !rowsShown) return;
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
        onDecided();
      }
    } finally {
      setBusy(false);
    }
  }

  return {
    reason,
    setReason,
    reasonError,
    reasonId,
    pending,
    cancel,
    rowsShown,
    code,
    setCode,
    codeError,
    busy,
    submit,
  };
}

export type Decision = ReturnType<typeof useDecision>;

/**
 * Approve and Reject, in the page header. Rendered only when the server said the viewer can decide;
 * while an authenticator code is asked for, the code form's own buttons replace them.
 */
export function DecisionButtons({ decision }: { readonly decision: Decision }) {
  const { pending, busy, submit, rowsShown } = decision;
  if (pending !== null) return null;
  return (
    <div className="wf-actions wf-actions--head">
      <Button
        variant="primary"
        loading={busy}
        disabled={!rowsShown}
        onClick={() => void submit("approve", false)}
      >
        {t("approveButton")}
      </Button>
      <Button loading={busy} onClick={() => void submit("reject", false)}>
        {t("rejectButton")}
      </Button>
    </div>
  );
}

/** The reason field and, when the server wants step-up, the authenticator code. */
export function DecisionPanel({ decision }: { readonly decision: Decision }) {
  const {
    reason,
    setReason,
    reasonError,
    reasonId,
    pending,
    cancel,
    code,
    setCode,
    codeError,
    busy,
    submit,
    rowsShown,
  } = decision;

  return (
    <section className="wf-card wf-decision" aria-labelledby={`${reasonId}-h`}>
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
            <Button
              type="submit"
              variant="primary"
              loading={busy}
              disabled={pending === "approve" && !rowsShown}
            >
              {pending === "approve" ? t("confirmApprove") : t("confirmReject")}
            </Button>
            <Button onClick={cancel}>{t("cancel")}</Button>
          </div>
        </form>
      )}
      {!rowsShown && <p className="diq-hint">{t("approveNeedsRows")}</p>}
      <span className="diq-sr-only" role="status">
        {busy ? t("working") : ""}
      </span>
    </section>
  );
}
