import { useEffect, useState } from "react";

import "./settings.css";
import { api } from "../../api/client";
import { useLocation } from "../../app/location";
import {
  Button,
  Card,
  Chip,
  Link,
  PageHeader,
  Skeleton,
  StatePanel,
  Table,
} from "../../ds/components";
import {
  type ApiClient,
  type Failure,
  failureOf,
  getSiemDestination,
  listSiemDestinations,
  type SiemDestination,
} from "./api";
import { t } from "./messages";

export const INTEGRATIONS_PATH = "/settings/integrations";
export const PERM_SIEM_READ = "siem.destination.read";

type Loaded<T> =
  | { readonly status: "loading" }
  | { readonly status: "failed"; readonly failure: Failure }
  | { readonly status: "ready"; readonly value: T };

function useLoaded<T>(load: (signal: AbortSignal) => Promise<T>, dep: unknown) {
  const [state, setState] = useState<Loaded<T>>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const c = new AbortController();
    setState({ status: "loading" });
    load(c.signal).then(
      (value) => !c.signal.aborted && setState({ status: "ready", value }),
      (e: unknown) => !c.signal.aborted && setState({ status: "failed", failure: failureOf(e) }),
    );
    return () => c.abort();
  }, [dep, attempt]);
  return { state, retry: () => setAttempt((n) => n + 1) };
}

function FailurePanel({
  failure,
  retry,
}: {
  readonly failure: Failure;
  readonly retry: () => void;
}) {
  if (failure.kind === "forbidden") {
    return (
      <StatePanel title={t("siemNoAccessTitle")}>
        <p>{t("siemNoAccessDetail")}</p>
      </StatePanel>
    );
  }
  if (failure.kind === "not-found") {
    return (
      <StatePanel title={failure.title}>
        <p>{failure.detail}</p>
      </StatePanel>
    );
  }
  return (
    <StatePanel
      tone="error"
      title={failure.title}
      actions={
        <Button variant="primary" onClick={retry}>
          {t("retry")}
        </Button>
      }
    >
      <p>{failure.detail}</p>
      {failure.traceId !== undefined && (
        <p>
          {t("traceId")} <span className="diq-mono">{failure.traceId}</span>
        </p>
      )}
    </StatePanel>
  );
}

const transportName = (s: string) =>
  s === "tls" ? t("transportTls") : s === "tcp" ? t("transportTcp") : s;

const certificate = (d: SiemDestination) =>
  d.tlsVerified ? (
    <Chip tone="ok">{t("certVerified")}</Chip>
  ) : (
    <Chip tone="warn">{t("certNotVerified")}</Chip>
  );

const siemPath = (id: string) => `${INTEGRATIONS_PATH}/siem/${encodeURIComponent(id)}`;

/** Settings > Integrations: the SIEM syslog destinations (read-only). */
export function IntegrationsPage({ client = api }: { readonly client?: ApiClient }) {
  const { state, retry } = useLoaded((s) => listSiemDestinations(client, s), client);
  let body;
  if (state.status === "loading") {
    body = <Skeleton rows={4} label={t("siemLoading")} />;
  } else if (state.status === "failed") {
    body = <FailurePanel failure={state.failure} retry={retry} />;
  } else if (state.value.items.length === 0) {
    body = (
      <StatePanel title={t("siemEmptyTitle")}>
        <p>{t("siemEmptyBody")}</p>
      </StatePanel>
    );
  } else {
    body = (
      <Card title={t("siemHeading")} subtitle={t("siemSub")} flush>
        <Table
          caption={t("siemCaption")}
          rows={state.value.items}
          rowKey={(d) => d.id}
          columns={[
            {
              key: "host",
              header: t("colHost"),
              rowHeader: true,
              mono: true,
              cell: (d) => <Link to={siemPath(d.id)}>{d.host}</Link>,
              title: (d) => d.host,
            },
            { key: "port", header: t("colPort"), mono: true, cell: (d) => d.port },
            {
              key: "transport",
              header: t("colTransport"),
              cell: (d) => transportName(d.transport),
            },
            { key: "cert", header: t("colCertificate"), cell: certificate },
          ]}
        />
      </Card>
    );
  }
  return (
    <div className="diq-page st-page">
      <PageHeader
        title={t("integrationsTitle")}
        subtitle={t("integrationsSub")}
        breadcrumb={{
          label: t("breadcrumb"),
          items: [{ label: t("crumbSettings") }, { label: t("crumbIntegrations") }],
        }}
      />
      <div className="st-cards">{body}</div>
    </div>
  );
}

/** One SIEM destination, as stored. */
export function SiemDetailPage({ client = api }: { readonly client?: ApiClient }) {
  const { pathname } = useLocation();
  const id = decodeURIComponent(pathname.split("/").pop() ?? "");
  const { state, retry } = useLoaded((s) => getSiemDestination(client, id, s), id);
  const host = state.status === "ready" ? state.value.host : "";
  let body;
  if (state.status === "loading") {
    body = <Skeleton rows={4} label={t("siemLoading")} />;
  } else if (state.status === "failed") {
    body = <FailurePanel failure={state.failure} retry={retry} />;
  } else {
    const d = state.value;
    body = (
      <Card title={t("siemHeading")}>
        <dl className="st-list">
          <dt>{t("colHost")}</dt>
          <dd className="diq-mono">{d.host}</dd>
          <dt>{t("colPort")}</dt>
          <dd className="diq-mono">{d.port}</dd>
          <dt>{t("colTransport")}</dt>
          <dd>{transportName(d.transport)}</dd>
          <dt>{t("colCertificate")}</dt>
          <dd>{certificate(d)}</dd>
          <dt>{t("plaintextOptIn")}</dt>
          <dd>{d.plaintextOptIn ? t("yes") : t("plaintextNo")}</dd>
          {d.warning !== undefined && (
            <>
              <dt>{t("siemWarning")}</dt>
              <dd>{d.warning}</dd>
            </>
          )}
        </dl>
      </Card>
    );
  }
  return (
    <div className="diq-page st-page">
      <PageHeader
        title={state.status === "ready" ? t("siemDetailTitle", { host }) : t("siemHeading")}
        breadcrumb={{
          label: t("breadcrumb"),
          items: [
            { label: t("crumbSettings") },
            { label: t("crumbIntegrations"), to: INTEGRATIONS_PATH },
            { label: t("siemHeading") },
          ],
        }}
      />
      <div className="st-cards">{body}</div>
    </div>
  );
}
