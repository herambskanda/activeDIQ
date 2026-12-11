import { useRef, useState } from "react";

import { Banner, Button, Chip, type ChipTone, Table } from "../../ds/components";
import {
  activateConnection,
  type ApiClient,
  type Connection,
  type Failure,
  failureOf,
  PERM_MANAGE,
  PERM_VERIFY,
  type Verification,
  verifyConnection,
} from "./api";
import { t } from "./messages";
import { needsStepUp, StepUpField, useStepUp } from "./step-up";

function outcomeChip(outcome: Verification["checks"][number]["outcome"]) {
  const known: Record<string, { tone: ChipTone; text: string }> = {
    pass: { tone: "ok", text: t("outcomePass") },
    warn: { tone: "warn", text: t("outcomeWarn") },
    fail: { tone: "crit", text: t("outcomeFail") },
    could_not_verify: { tone: "warn", text: t("outcomeCouldNot") },
    not_run: { tone: "muted", text: t("outcomeNotRun") },
  };
  const c = known[outcome] ?? { tone: "muted" as const, text: String(outcome) };
  return <Chip tone={c.tone}>{c.text}</Chip>;
}

function verdictText(verdict: Verification["verdict"]): string {
  switch (verdict) {
    case "pass":
      return t("verdictPass");
    case "refused":
      return t("verdictRefused");
    case "could_not_verify":
      return t("verdictCouldNot");
    case "failed":
      return t("verdictFailed");
    default:
      return String(verdict);
  }
}

function Checks({ run }: { readonly run: Verification }) {
  return (
    <section aria-live="polite">
      <h2 className="cn-section">{verdictText(run.verdict)}</h2>
      <Table
        caption={t("checksCaption")}
        rows={run.checks}
        rowKey={(c) => c.check}
        columns={[
          { key: "check", header: t("colCheck"), rowHeader: true, cell: (c) => c.title },
          { key: "outcome", header: t("colOutcome"), cell: (c) => outcomeChip(c.outcome) },
          { key: "message", header: t("colMessage"), wrap: true, cell: (c) => c.message ?? "" },
          { key: "reason", header: t("colReason"), mono: true, cell: (c) => c.reason ?? "" },
          { key: "findings", header: t("colFindings"), mono: true, cell: (c) => c.findingCount },
        ]}
      />
    </section>
  );
}

/** Verify and activate a draft. Each button shows only to a session that may use it. */
export function DraftSetup({
  client,
  connection,
  held,
  onChanged,
}: {
  readonly client: ApiClient;
  readonly connection: Connection;
  readonly held: ReadonlySet<string>;
  readonly onChanged: (c: Connection) => void;
}) {
  const [run, setRun] = useState<Verification>();
  const [failure, setFailure] = useState<Failure>();
  const [busy, setBusy] = useState<"verify" | "activate">();
  const stepUp = useStepUp(client);
  // The request ID is reused only across a step-up retry: a replayed run answers its old verdict.
  const activateKey = useRef<string>(undefined);

  const blocked =
    run === undefined
      ? connection.verifiedAt === null
        ? t("activateNeedsRun")
        : undefined
      : run.verdict === "pass"
        ? undefined
        : t("activateNeedsPass");

  async function act(kind: "verify" | "activate") {
    if (busy !== undefined) return;
    setBusy(kind);
    setFailure(undefined);
    try {
      if (kind === "verify") {
        const r = await verifyConnection(client, connection.id, crypto.randomUUID());
        setRun(r.verification);
        onChanged(r.connection);
      } else {
        const key = (activateKey.current ??= crypto.randomUUID());
        const r = await stepUp.run(() => activateConnection(client, connection.id, key));
        onChanged(r.connection);
      }
    } catch (err) {
      if (!needsStepUp(err)) {
        activateKey.current = undefined;
        setFailure(failureOf(err));
      }
    }
    setBusy(undefined);
  }

  const mayVerify = held.has(PERM_VERIFY);
  const mayActivate = held.has(PERM_MANAGE);
  return (
    <section>
      <h2 className="cn-section">{t("setupTitle")}</h2>
      <ol className="cn-steps">
        <li>{t("stepCreated")}</li>
        <li>{t("stepConnector")}</li>
        <li>{t("stepVerify")}</li>
        <li>{t("stepActivate")}</li>
      </ol>
      <p className="diq-hint">{t("draftKeepAddress")}</p>
      <StepUpField stepUp={stepUp} />
      <div className="cn-actions">
        {mayVerify && (
          <Button loading={busy === "verify"} onClick={() => void act("verify")}>
            {t("verify")}
          </Button>
        )}
        {mayActivate && (
          <Button
            variant="primary"
            loading={busy === "activate"}
            disabled={blocked !== undefined}
            aria-describedby={blocked === undefined ? undefined : "cn-activate-why"}
            onClick={() => void act("activate")}
          >
            {t("activate")}
          </Button>
        )}
      </div>
      {mayActivate && blocked !== undefined && (
        <p id="cn-activate-why" className="diq-hint">
          {blocked}
        </p>
      )}
      {failure !== undefined && (
        <Banner tone="crit" title={failure.title}>
          <p>{failure.detail}</p>
          {failure.errors.length > 0 && (
            <ul>
              {failure.errors.map((e) => (
                <li key={`${e.pointer}-${e.code}`}>
                  {e.detail} <span className="diq-mono">{e.code}</span>
                </li>
              ))}
            </ul>
          )}
        </Banner>
      )}
      {run !== undefined && <Checks run={run} />}
    </section>
  );
}
