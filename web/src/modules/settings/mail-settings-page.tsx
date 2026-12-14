import { useCallback, useEffect, useState } from "react";

import "./settings.css";
import { api } from "../../api/client";
import { mayDo, usePermissions } from "../../app/access";
import { Banner, Button, Card, PageHeader, Skeleton, StatePanel } from "../../ds/components";
import { type ApiClient, type Failure, failureOf, getMailSettings, type MailSettings } from "./api";
import { MailDrawer } from "./mail-drawer";
import { t } from "./messages";

export const PERM_UPDATE = "notify.settings.update";

type State =
  | { readonly status: "loading" }
  | { readonly status: "failed"; readonly failure: Failure }
  | { readonly status: "ready"; readonly settings: MailSettings };

const securityName = (s: string) =>
  s === "starttls" ? t("securityStarttls") : s === "tls" ? t("securityTls") : t("securityNone");

/** Settings > Notifications > Mail: the SMTP relay and the internal recipient domains. */
export function MailSettingsPage({ client = api }: { readonly client?: ApiClient }) {
  const [state, setState] = useState<State>({ status: "loading" });
  const [generation, setGeneration] = useState(0);
  const [editing, setEditing] = useState(false);
  const [saved, setSaved] = useState<number | null>(null);
  const perms = usePermissions(client);
  const canEdit = mayDo(perms, PERM_UPDATE);

  useEffect(() => {
    const c = new AbortController();
    getMailSettings(client, c.signal).then(
      (settings) => !c.signal.aborted && setState({ status: "ready", settings }),
      (e: unknown) => !c.signal.aborted && setState({ status: "failed", failure: failureOf(e) }),
    );
    return () => c.abort();
  }, [client, generation]);

  const refresh = useCallback(() => setGeneration((g) => g + 1), []);
  const retry = () => {
    setState({ status: "loading" });
    refresh();
  };
  const open = () => {
    setSaved(null);
    setEditing(true);
  };

  const relay = state.status === "ready" ? state.settings.relay : undefined;

  let body;
  if (state.status === "loading") {
    body = <Skeleton rows={6} label={t("loading")} />;
  } else if (state.status === "failed") {
    const f = state.failure;
    body =
      f.kind === "forbidden" ? (
        <StatePanel title={f.title}>
          <p>{f.detail}</p>
        </StatePanel>
      ) : (
        <StatePanel
          tone="error"
          title={f.title}
          actions={
            <Button variant="primary" onClick={retry}>
              {t("retry")}
            </Button>
          }
        >
          <p>{f.detail}</p>
          {f.traceId !== undefined && (
            <p>
              {t("traceId")} <span className="diq-mono">{f.traceId}</span>
            </p>
          )}
        </StatePanel>
      );
  } else {
    const domains = state.settings.allowedDomains;
    body = (
      <>
        {perms.status !== "loading" && !canEdit && <Banner tone="info">{t("readOnly")}</Banner>}
        {relay === undefined ? (
          <StatePanel
            title={t("emptyTitle")}
            actions={
              canEdit ? (
                <Button variant="primary" onClick={open}>
                  {t("setUp")}
                </Button>
              ) : undefined
            }
          >
            <p>{t("emptyBody")}</p>
          </StatePanel>
        ) : (
          <Card title={t("relayHeading")}>
            <dl className="st-list">
              <dt>{t("server")}</dt>
              <dd className="diq-mono">{relay.host}</dd>
              <dt>{t("port")}</dt>
              <dd className="diq-mono">{relay.port}</dd>
              <dt>{t("security")}</dt>
              <dd>{securityName(relay.security)}</dd>
              <dt>{t("from")}</dt>
              <dd className="diq-mono">{relay.from}</dd>
              <dt>{t("signIn")}</dt>
              <dd>
                {relay.username === undefined
                  ? t("signInNone")
                  : relay.passwordSet
                    ? t("signInSet", { user: relay.username })
                    : t("signInNoPassword", { user: relay.username })}
              </dd>
            </dl>
          </Card>
        )}
        {(relay !== undefined || domains.length > 0) && (
          <Card title={t("domainsHeading")}>
            {domains.length === 0 ? (
              <p>{t("noDomains")}</p>
            ) : (
              <ul className="st-domains">
                {domains.map((d) => (
                  <li key={d} className="diq-mono">
                    {d}
                  </li>
                ))}
              </ul>
            )}
          </Card>
        )}
      </>
    );
  }

  return (
    <div className="diq-page st-page">
      <PageHeader
        title={t("title")}
        subtitle={t("sub")}
        breadcrumb={{
          label: t("breadcrumb"),
          items: [
            { label: t("crumbSettings") },
            { label: t("crumbNotifications") },
            { label: t("crumbMail") },
          ],
        }}
        // The empty state carries its own primary action, so there is never a second one here.
        {...(canEdit && relay !== undefined
          ? {
              actions: (
                <Button variant="primary" onClick={open}>
                  {t("edit")}
                </Button>
              ),
            }
          : {})}
      />
      <p role="status" className="st-saved">
        {saved === null ? "" : t("saved", { version: saved })}
      </p>
      <div className="st-cards">{body}</div>
      {editing && state.status === "ready" && (
        <MailDrawer
          client={client}
          settings={state.settings}
          onClose={() => setEditing(false)}
          onSaved={(version, done) => {
            refresh();
            if (done) {
              setSaved(version);
              setEditing(false);
            }
          }}
          onReload={() => {
            setEditing(false);
            retry();
          }}
        />
      )}
    </div>
  );
}
