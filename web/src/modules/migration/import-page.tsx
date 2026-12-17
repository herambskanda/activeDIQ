import { type ReactNode, useEffect, useRef, useState } from "react";

import "./migration.css";
import sampleText from "./admanager-plus-sample.csv?raw";
import sampleUrl from "./admanager-plus-sample.csv?url";
import { api } from "../../api/client";
import { navigate, useLocation } from "../../app/location";
import {
  Button,
  Card,
  Chip,
  Icon,
  PageHeader,
  Skeleton,
  StatePanel,
  Table,
} from "../../ds/components";
import { type ApiClient, getPermissions, MAX_UPLOAD_BYTES, uploadCsv } from "./api";
import { t } from "./messages";
import {
  classLabel,
  classTone,
  CLASSES,
  countOf,
  type Failure,
  reasonText,
  uploadFailure,
} from "./model";
import { useReport } from "./use-report";

/**
 * One example user CSV: the columns ManageEngine documents for a user export, one made-up row. It
 * carries no real person and no password column. A built file, so the console assembles nothing.
 */
const sampleFile = () => new File([sampleText], "admanager-plus-sample.csv");

type Upload =
  | { readonly status: "idle" }
  | { readonly status: "uploading"; readonly file: string }
  | { readonly status: "failed"; readonly failure: Failure };

function FailurePanel({
  failure,
  actions,
}: {
  readonly failure: Failure;
  readonly actions?: ReactNode;
}) {
  return (
    <StatePanel tone="error" title={failure.title} actions={actions}>
      <p>{failure.detail}</p>
      {failure.traceId !== undefined && (
        <p>
          {t("traceId")} <span className="diq-mono">{failure.traceId}</span>
        </p>
      )}
    </StatePanel>
  );
}

/** Whether the session may import. Display only: the API authorises every call again. */
function useMayImport(client: ApiClient): boolean | undefined {
  const [may, setMay] = useState<boolean>();
  useEffect(() => {
    const c = new AbortController();
    getPermissions(client, c.signal).then(
      (held) => !c.signal.aborted && setMay(held.includes("migration.import")),
      // The session could not be read: offer the upload and let the API answer.
      () => !c.signal.aborted && setMay(true),
    );
    return () => c.abort();
  }, [client]);
  return may;
}

/**
 * Upload an ADManager Plus CSV and see what happens to each column. The import's ID and the result
 * filter are in the address bar (`?job=&show=`); the file name is known only right after the upload.
 */
export function ImportPage({ client = api }: { readonly client?: ApiClient }) {
  const { search } = useLocation();
  const jobId = search.get("job") ?? "";
  const show = search.get("show") ?? "";
  const may = useMayImport(client);
  const [upload, setUpload] = useState<Upload>({ status: "idle" });
  const [sent, setSent] = useState<{ jobId: string; file: string; columns: number }>();
  const [dragging, setDragging] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const inFlight = useRef<AbortController>(null);
  useEffect(() => () => inFlight.current?.abort(), []);
  const { report, retry } = useReport(client, jobId);

  async function send(file: Blob & { readonly name?: string }) {
    if (file.size > MAX_UPLOAD_BYTES) {
      setUpload({
        status: "failed",
        failure: { title: t("tooLargeTitle"), detail: t("tooLargeDetail") },
      });
      return;
    }
    const c = new AbortController();
    inFlight.current = c;
    setUpload({ status: "uploading", file: file.name ?? "admanager-plus-sample.csv" });
    try {
      const r = await uploadCsv(client, file, c.signal);
      if (c.signal.aborted) return;
      setSent({
        jobId: r.jobId,
        file: file.name ?? "admanager-plus-sample.csv",
        columns: r.columns,
      });
      setUpload({ status: "idle" });
      navigate(`/migration?job=${encodeURIComponent(r.jobId)}`);
    } catch (e) {
      if (!c.signal.aborted) setUpload({ status: "failed", failure: uploadFailure(e) });
    }
  }

  const setShow = (c: string) => {
    const p = new URLSearchParams({ job: jobId });
    if (c !== show) p.set("show", c);
    navigate(`/migration?${p.toString()}`);
  };

  const uploading = upload.status === "uploading";
  const pick = (label: string) => (
    <Button variant="primary" loading={uploading} onClick={() => input.current?.click()}>
      <Icon name="upload" />
      {label}
    </Button>
  );
  const mine = sent?.jobId === jobId ? sent : undefined;
  const counts = report.counts;
  const columns =
    mine?.columns ??
    (counts === undefined ? 0 : CLASSES.reduce((n, c) => n + countOf(counts, c), 0));
  const rows = report.items
    .map((item, index) => ({ ...item, index }))
    .filter((r) => show === "" || r.class === show);

  let body: ReactNode;
  if (may === undefined) {
    body = <Skeleton label={t("checkingAccess")} />;
  } else if (!may) {
    body = (
      <StatePanel title={t("forbiddenTitle")}>
        <p>{t("forbiddenDetail")}</p>
      </StatePanel>
    );
  } else if (uploading) {
    body = <Skeleton label={t("uploading", { file: upload.file })} />;
  } else if (jobId === "") {
    body = <StatePanel title={t("nothingTitle")}>{t("nothingHint")}</StatePanel>;
  } else if (counts === undefined) {
    body =
      report.failure === undefined ? (
        <Skeleton label={t("loadingReport")} />
      ) : (
        <FailurePanel
          failure={report.failure}
          actions={report.failure.retryable && <Button onClick={retry}>{t("retry")}</Button>}
        />
      );
  } else {
    body = (
      <>
        <div role="group" aria-label={t("filterGroup")} className="mg-counts">
          {CLASSES.map((c) => (
            <Button
              key={c}
              className="mg-count"
              aria-pressed={show === c}
              onClick={() => setShow(c)}
            >
              <span className="mg-count__n diq-mono">{countOf(counts, c)}</span>
              <Chip tone={classTone(c)}>{classLabel(c)}</Chip>
            </Button>
          ))}
        </div>
        {report.failure !== undefined && (
          <FailurePanel
            failure={{ ...report.failure, title: t("partialTitle", { n: report.items.length }) }}
            actions={report.failure.retryable && <Button onClick={retry}>{t("retry")}</Button>}
          />
        )}
        <Table
          caption={t("tableCaption")}
          rows={rows}
          rowKey={(r) => String(r.index)}
          columns={[
            {
              key: "name",
              header: t("headColumn"),
              rowHeader: true,
              mono: true,
              cell: (r) => r.name,
              title: (r) => r.name,
            },
            {
              key: "class",
              header: t("headResult"),
              cell: (r) => <Chip tone={classTone(r.class)}>{classLabel(r.class)}</Chip>,
            },
            { key: "why", header: t("headWhy"), wrap: true, cell: (r) => reasonText(r.reason) },
          ]}
        />
        {report.loading && <Skeleton rows={2} label={t("loadingReport")} />}
        {!report.loading && report.failure === undefined && rows.length === 0 && (
          <p>{t("noneInClass")}</p>
        )}
      </>
    );
  }
  const reviewSubtitle =
    counts === undefined
      ? undefined
      : mine === undefined
        ? t("summary", { columns })
        : t("summaryWithFile", { file: mine.file, columns });
  return (
    <div className="diq-page mg-page">
      <PageHeader
        title={t("title")}
        subtitle={t("sub")}
        breadcrumb={{
          label: t("breadcrumb"),
          items: [{ label: t("crumbSettings") }, { label: t("crumbMigration") }],
        }}
      />
      {may === true && (
        <input
          ref={input}
          type="file"
          accept=".csv"
          className="diq-sr-only"
          tabIndex={-1}
          aria-label={t("fileInput")}
          onChange={(e) => {
            const file = e.target.files?.[0];
            e.target.value = "";
            if (file) void send(file);
          }}
        />
      )}
      {may === true && (
        <>
          <Card title={t("step1")}>
            <p>{t("step1Body")}</p>
            <div className="mg-actions">
              <a className="diq-btn" href={sampleUrl} download="admanager-plus-sample.csv">
                {t("sampleDownload")}
              </a>
            </div>
            <p className="diq-hint">{t("sampleLabel")}</p>
          </Card>
          <Card title={t("step2")}>
            <div
              className={dragging ? "mg-drop mg-drop--on" : "mg-drop"}
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragging(false);
                const file = e.dataTransfer.files[0];
                if (file && !uploading) void send(file);
              }}
            >
              <p>{t("dropHint")}</p>
              <div className="mg-actions">
                {pick(t("chooseFile"))}
                <Button disabled={uploading} onClick={() => void send(sampleFile())}>
                  {t("useSample")}
                </Button>
              </div>
            </div>
          </Card>
        </>
      )}
      {upload.status === "failed" && <FailurePanel failure={upload.failure} />}
      <Card
        title={t("step3")}
        {...(reviewSubtitle ? { subtitle: reviewSubtitle } : {})}
        {...(may === true && jobId !== "" && !uploading
          ? { actions: pick(t("uploadAnother")) }
          : {})}
      >
        {body}
      </Card>
    </div>
  );
}
