import { useCallback, useEffect, useRef, useState } from "react";

import { Banner, Button, Link, PopoverMenu, type PopoverMenuItem } from "../../ds/components";
import {
  type ApiClient,
  createExport,
  type Definition,
  type ExportFormat,
  type ExportRecord,
  type Failure,
  failureOf,
  getExport,
  type Run,
} from "./api";
import { reportExportFileLink } from "../../api/client";
import { t } from "./messages";
import { failureText } from "./model";
import { useShortcut } from "./shortcut";

/** How long to wait between looks at an export that has not finished. */
export const EXPORT_POLL_MS = 1000;

const ACCELERATOR: Record<string, string> = { csv: "c", xlsx: "x", pdf: "p", html: "h" };
export const formatName = (f: string) => {
  switch (f) {
    case "csv":
      return t("exportFormatCsv");
    case "xlsx":
      return t("exportFormatXlsx");
    case "pdf":
      return t("exportFormatPdf");
    case "html":
      return t("exportFormatHtml");
    default:
      return f.toUpperCase();
  }
};
const formatDescription = (f: string) => {
  switch (f) {
    case "csv":
      return t("exportDescCsv");
    case "xlsx":
      return t("exportDescXlsx");
    case "pdf":
      return t("exportDescPdf");
    case "html":
      return t("exportDescHtml");
    default:
      return undefined;
  }
};

type Job =
  | { readonly key: number; readonly format: string; readonly status: "starting" }
  | {
      readonly key: number;
      readonly format: string;
      readonly status: "refused";
      readonly failure: Failure;
    }
  | {
      readonly key: number;
      readonly format: string;
      readonly status: "record";
      readonly record: ExportRecord;
    };

const live = (r: ExportRecord) => r.state === "queued" || r.state === "running";

/**
 * Export (E): the menu lists the formats the server says this report can produce (nothing else), and a
 * format is one choice away, so a run exports in two interactions. The job runs on the server; this
 * follows it and offers the file when it exists. A refusal (row cap, too many jobs) is shown with its
 * reason and no file is created.
 */
export function ExportControl({
  client,
  definition,
  run,
}: {
  readonly client: ApiClient;
  readonly definition: Definition;
  readonly run: Run;
}) {
  const [jobs, setJobs] = useState<readonly Job[]>([]);
  const [open, setOpen] = useState(false);
  const next = useRef(0);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const patch = useCallback((key: number, job: Job) => {
    setJobs((all) => all.map((j) => (j.key === key ? job : j)));
  }, []);

  const start = (format: string) => {
    const key = next.current++;
    setJobs((all) => [
      ...all.filter((j) => j.format !== format),
      { key, format, status: "starting" },
    ]);
    const follow = async () => {
      let record = await createExport(client, run.id, format as ExportFormat);
      patch(key, { key, format, status: "record", record });
      while (live(record) && alive.current) {
        await new Promise((r) => setTimeout(r, EXPORT_POLL_MS));
        if (!alive.current) return;
        record = await getExport(client, record.id);
        patch(key, { key, format, status: "record", record });
      }
    };
    follow().catch((e: unknown) => {
      if (alive.current) patch(key, { key, format, status: "refused", failure: failureOf(e) });
    });
  };

  useShortcut("e", true, () => setOpen(true));

  const items: PopoverMenuItem[] = definition.exportFormats.map((f) => {
    const description = formatDescription(f);
    const accelerator = ACCELERATOR[f];
    return {
      id: f,
      label: formatName(f),
      ...(description ? { description } : {}),
      ...(accelerator ? { accelerator } : {}),
      onSelect: () => start(f),
    };
  });

  return (
    <>
      <PopoverMenu
        label={t("exportMenuLabel")}
        align="end"
        open={open}
        onOpenChange={setOpen}
        items={items}
        header={t("exportMenuNote")}
        footer={
          run.state === "expired" ? (
            <p className="diq-menu__note">{t("exportExpiredNote")}</p>
          ) : undefined
        }
        trigger={(p) => (
          <Button {...p} aria-keyshortcuts="E">
            {t("exportButton")}
          </Button>
        )}
      />
      {jobs.length > 0 && (
        <ul className="rp-exports" aria-label={t("exportTrayLabel")}>
          {jobs.map((j) => (
            <li key={j.key}>
              <ExportLine
                job={j}
                definitionId={definition.id}
                jobs={jobs}
                retry={() => start(j.format)}
              />
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

function ExportLine({
  job,
  definitionId,
  jobs,
  retry,
}: {
  readonly job: Job;
  readonly definitionId: string;
  readonly jobs: readonly Job[];
  readonly retry: () => void;
}) {
  const format = formatName(job.format);
  if (job.status === "starting") return <p role="status">{t("exportStarting", { format })}</p>;
  if (job.status === "refused") {
    return (
      <Banner
        tone="warn"
        title={job.failure.title}
        actions={
          job.failure.kind === "row-cap" || job.failure.kind === "forbidden" ? undefined : (
            <Button onClick={retry}>{t("exportRetry")}</Button>
          )
        }
      >
        <p>{t("exportRefused", { detail: job.failure.detail })}</p>
      </Banner>
    );
  }
  const r = job.record;
  if (live(r)) return <p role="status">{t("exportRunning", { format, state: r.state })}</p>;
  if (r.state === "failed") {
    const why = r.failure ? failureText(r.failure.reason, r.failure.message) : t("failInternal");
    return (
      <Banner
        tone="crit"
        title={t("exportFailed", { format, why })}
        actions={<Button onClick={retry}>{t("exportRetry")}</Button>}
      />
    );
  }
  if (r.state !== "succeeded") {
    return <p role="status">{t("runDetailsFileGone")}</p>;
  }
  const safeLink = reportExportFileLink(r.id);
  const ids = jobs.flatMap((j) =>
    j.status === "record" && j.record.runId === r.runId ? [j.record.id] : [],
  );
  const details = `/reports/${encodeURIComponent(definitionId)}/runs/${encodeURIComponent(r.runId)}?${ids
    .map((id) => `export=${encodeURIComponent(id)}`)
    .join("&")}`;
  return (
    <p role="status">
      {r.rerun
        ? t("exportReadyRerun", { format, name: r.fileName ?? "" })
        : t("exportReady", { format, name: r.fileName ?? "" })}{" "}
      <a className="diq-btn" href={safeLink.href} download>
        {t("exportDownload")}
      </a>{" "}
      <Link to={details}>{t("exportDetails")}</Link>
    </p>
  );
}
