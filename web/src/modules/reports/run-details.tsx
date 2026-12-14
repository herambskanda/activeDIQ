import { useEffect, useState } from "react";

import { api, reportExportFileLink } from "../../api/client";
import { useLocation } from "../../app/location";
import { Banner, Button, Card, Chip, Link, Skeleton, StatePanel } from "../../ds/components";
import {
  type ApiClient,
  deleteExport,
  type ExportRecord,
  type Failure,
  failureOf,
  getExport,
  getRun,
  type Run,
} from "./api";
import { formatName } from "./export-control";
import { ReportsFrame } from "./frame";
import { t } from "./messages";
import { formatCount, formatTime } from "./model";

type Loaded =
  | { readonly status: "loading" }
  | { readonly status: "failed"; readonly failure: Failure }
  | { readonly status: "ready"; readonly run: Run };

type FileState =
  | { readonly status: "loading" }
  | { readonly status: "failed"; readonly failure: Failure }
  | { readonly status: "ready"; readonly record: ExportRecord };

function Fact({ label, children }: { readonly label: string; readonly children: React.ReactNode }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function FileRow({ client, id }: { readonly client: ApiClient; readonly id: string }) {
  const [file, setFile] = useState<FileState>({ status: "loading" });
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const c = new AbortController();
    getExport(client, id, c.signal).then(
      (record) => !c.signal.aborted && setFile({ status: "ready", record }),
      (e: unknown) => !c.signal.aborted && setFile({ status: "failed", failure: failureOf(e) }),
    );
    return () => c.abort();
  }, [client, id]);

  if (file.status === "loading") return <Skeleton label={t("runDetailsLoading")} rows={1} />;
  if (file.status === "failed") {
    return (
      <Banner tone="warn" title={file.failure.title}>
        <p>{file.failure.detail}</p>
      </Banner>
    );
  }
  const r = file.record;
  const stored = r.state === "succeeded";
  const safeLink = reportExportFileLink(r.id);
  const remove = () => {
    setBusy(true);
    setError(null);
    deleteExport(client, r.id).then(
      () => {
        setBusy(false);
        setAsking(false);
        setMessage(t("runDetailsDeleted"));
        setFile({ status: "ready", record: { ...r, state: "deleted" } });
      },
      (e: unknown) => {
        setBusy(false);
        setError(t("runDetailsDeleteFailed", { detail: failureOf(e).detail }));
      },
    );
  };
  return (
    <li className="rp-file">
      <h3 className="rp-file__name">
        {r.fileName ?? formatName(r.format)} <Chip tone={stored ? "ok" : "muted"}>{r.state}</Chip>
      </h3>
      <dl className="rp-strip">
        <Fact label={t("runDetailsRows")}>
          <span className="diq-mono">{r.rowCount === null ? "—" : formatCount(r.rowCount)}</span>
        </Fact>
        <Fact label={t("runDetailsSize")}>
          <span className="diq-mono">
            {r.byteSize === null ? "—" : t("runDetailsBytes", { n: r.byteSize })}
          </span>
        </Fact>
        {r.expiresAt !== null && (
          <Fact label={t("runDetailsExpiresFile")}>{formatTime(r.expiresAt)}</Fact>
        )}
        {r.digest !== null && (
          <Fact label={t("runDetailsDigest")}>
            <span className="diq-mono" title={r.digest}>
              {r.digest.slice(0, 16)}
            </span>
          </Fact>
        )}
      </dl>
      {stored ? (
        <p>
          <a className="diq-btn" href={safeLink.href} download>
            {t("exportDownload")}
          </a>{" "}
          {!asking && <Button onClick={() => setAsking(true)}>{t("runDetailsDelete")}</Button>}
        </p>
      ) : (
        <p className="diq-hint">{t("runDetailsFileGone")}</p>
      )}
      {asking && stored && (
        <Banner
          tone="warn"
          title={t("runDetailsDeleteConfirm", { name: r.fileName ?? formatName(r.format) })}
          actions={
            <>
              <Button variant="primary" loading={busy} onClick={remove}>
                {t("runDetailsDeleteYes")}
              </Button>
              <Button onClick={() => setAsking(false)}>{t("runDetailsDeleteNo")}</Button>
            </>
          }
        />
      )}
      {error !== null && (
        <p role="alert" className="rp-error">
          {error}
        </p>
      )}
      {message !== null && <p role="status">{message}</p>}
    </li>
  );
}

/**
 * `/reports/<id>/runs/<runId>`: the run record and the files made from it, with early deletion (FR-20).
 * There is no "list a run's exports" call yet, so the files are the ones named in the address
 * (`?export=<id>`), which the export control puts there; each is read from the API.
 */
export function RunDetailsPage({
  client = api,
  definitionId,
  runId,
}: {
  readonly client?: ApiClient;
  readonly definitionId: string;
  readonly runId: string;
}) {
  const { search } = useLocation();
  const exportIds = search.getAll("export");
  const [state, setState] = useState<Loaded>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const c = new AbortController();
    setState({ status: "loading" });
    getRun(client, runId, c.signal).then(
      (run) => !c.signal.aborted && setState({ status: "ready", run }),
      (e: unknown) => !c.signal.aborted && setState({ status: "failed", failure: failureOf(e) }),
    );
    return () => c.abort();
  }, [client, runId, attempt]);

  let body;
  if (state.status === "loading") body = <Skeleton label={t("runDetailsLoading")} rows={4} />;
  else if (state.status === "failed") {
    body = (
      <StatePanel
        tone="error"
        title={state.failure.title}
        actions={<Button onClick={() => setAttempt((n) => n + 1)}>{t("retry")}</Button>}
      >
        <p>{state.failure.detail}</p>
      </StatePanel>
    );
  } else {
    const r = state.run;
    body = (
      <>
        <dl className="rp-strip">
          <Fact label={t("stripRun")}>
            <span className="diq-mono">{r.id}</span>
          </Fact>
          <Fact label={t("runDetailsState")}>{r.state}</Fact>
          {r.rowCount !== null && (
            <Fact label={t("runDetailsRows")}>
              <span className="diq-mono">{formatCount(r.rowCount)}</span>
            </Fact>
          )}
          {r.asOf !== null && <Fact label={t("runDetailsAsOf")}>{formatTime(r.asOf)}</Fact>}
          {r.expiresAt !== null && (
            <Fact label={t("runDetailsExpires")}>{formatTime(r.expiresAt)}</Fact>
          )}
          {r.digest !== null && (
            <Fact label={t("runDetailsDigest")}>
              <span className="diq-mono" title={r.digest}>
                {r.digest.slice(0, 16)}
              </span>
            </Fact>
          )}
        </dl>
        <Card title={t("runDetailsFiles")}>
          {exportIds.length === 0 ? (
            <p className="diq-hint">{t("runDetailsNoFiles")}</p>
          ) : (
            <ul className="rp-files">
              {exportIds.map((id) => (
                <FileRow key={id} client={client} id={id} />
              ))}
            </ul>
          )}
        </Card>
      </>
    );
  }
  return (
    <ReportsFrame
      client={client}
      title={t("runDetailsTitle")}
      crumbs={[{ label: t("runDetailsTitle") }]}
    >
      <p>
        <Link to={`/reports/${encodeURIComponent(definitionId)}`}>{t("runDetailsBack")}</Link>
      </p>
      {body}
    </ReportsFrame>
  );
}
