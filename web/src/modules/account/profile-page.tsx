import { useEffect, useState } from "react";

import "./account.css";
import { api } from "../../api/client";
import { Button, Card, PageHeader, Skeleton, StatePanel } from "../../ds/components";
import { type AccountProfile, type ApiClient, type Failure, failureOf, getProfile } from "./api";
import { t } from "./messages";

type State =
  | { readonly status: "loading" }
  | { readonly status: "failed"; readonly failure: Failure }
  | { readonly status: "ready"; readonly profile: AccountProfile };

/** The language's own name in itself ("Deutsch"), from the platform; the tag when it has none. */
function languageName(tag: string): string {
  try {
    const name = new Intl.DisplayNames([tag], { type: "language" }).of(tag);
    return name === undefined || name === tag ? tag : `${name} (${tag})`;
  } catch {
    return tag;
  }
}

/** My profile: the signed-in account, as /account/profile answers it. Read-only. */
export function ProfilePage({ client = api }: { readonly client?: ApiClient }) {
  const [state, setState] = useState<State>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const c = new AbortController();
    setState({ status: "loading" });
    getProfile(client, c.signal).then(
      (profile) => !c.signal.aborted && setState({ status: "ready", profile }),
      (e: unknown) => !c.signal.aborted && setState({ status: "failed", failure: failureOf(e) }),
    );
    return () => c.abort();
  }, [client, attempt]);

  let body;
  if (state.status === "loading") {
    body = <Skeleton rows={4} label={t("loading")} />;
  } else if (state.status === "failed") {
    const f = state.failure;
    body = (
      <StatePanel
        tone="error"
        title={f.title}
        actions={
          f.retryable ? (
            <Button variant="primary" onClick={() => setAttempt((n) => n + 1)}>
              {t("retry")}
            </Button>
          ) : undefined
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
    const p = state.profile;
    const name = p.displayName.trim();
    body = (
      <Card title={t("identity")}>
        <div className="ac-id">
          <span className="ac-avatar" aria-hidden="true">
            {initials(name)}
          </span>
          <p className="ac-name">{name === "" ? t("noName") : name}</p>
        </div>
        <dl className="ac-list">
          <dt>{t("name")}</dt>
          <dd>{name === "" ? t("noName") : name}</dd>
          <dt>{t("accountId")}</dt>
          <dd className="diq-mono">{p.id}</dd>
          <dt>{t("language")}</dt>
          <dd>{p.language === undefined ? t("languageNone") : languageName(p.language)}</dd>
        </dl>
      </Card>
    );
  }

  return (
    <div className="diq-page ac-page">
      <PageHeader
        title={t("title")}
        subtitle={t("sub")}
        breadcrumb={{
          label: t("breadcrumb"),
          items: [{ label: t("crumbAccount") }, { label: t("title") }],
        }}
      />
      <div className="ac-cards">{body}</div>
    </div>
  );
}

const initials = (name: string) =>
  name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((w) => [...w][0] ?? "")
    .join("")
    .toUpperCase();
