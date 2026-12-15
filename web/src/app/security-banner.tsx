import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, problemOf, unwrap } from "../api/client";
import type { components } from "../api/schema.gen";
import { Banner, Button, TextInput } from "../ds/components";
import { formatDateTime } from "./i18n/format";
import type { SessionClient } from "./session";
import { catalogue, t } from "./security-banner.messages";
import "./security-banner.css";

type Alert = components["schemas"]["SecurityAlert"];
type List = components["schemas"]["SecurityAlertList"];

/** How often the banner asks again: the cadence of the server's alert jobs. */
export const REFRESH_MS = 60_000;
const COLLAPSED = 3;

interface State {
  readonly list: List | null;
  /** When the shown list was read. */
  readonly readAt: string;
  readonly failed: boolean;
  /** The server says the session may not read alerts: the banner is not there. */
  readonly denied: boolean;
}

const reasonText = (reason: string): string =>
  Object.hasOwn(catalogue.en, reason)
    ? t(reason as "platform_action")
    : t("otherReason", { reason });

const why = (e: unknown): string =>
  e instanceof ApiError ? (e.problem.detail ?? e.problem.title) : t("unreachable");

const needsStepUp = (e: unknown) =>
  e instanceof ApiError && e.problem.type.endsWith("/step-up-required");

/**
 * The tenant owners' security alerts, above every screen. It has no dismiss: an alert leaves only when
 * the server has recorded this owner's acknowledgement of it.
 */
export function SecurityBanner({ client }: { readonly client: SessionClient }) {
  const [state, setState] = useState<State>({
    list: null,
    readAt: "",
    failed: false,
    denied: false,
  });
  const [open, setOpen] = useState(false);
  const latest = useRef(0);
  const region = useRef<HTMLElement>(null);
  const refocus = useRef(false);

  const load = useCallback(async () => {
    const mine = ++latest.current;
    try {
      const { data, error, response } = await client.GET("/security/alerts");
      if (mine !== latest.current) return;
      if (response.status === 403) {
        setState({ list: null, readAt: "", failed: false, denied: true });
        return;
      }
      if (!response.ok || !data) throw new ApiError(problemOf(error, response), response.status);
      setState({ list: data, readAt: new Date().toISOString(), failed: false, denied: false });
    } catch {
      if (mine === latest.current) setState((s) => ({ ...s, failed: true }));
    }
  }, [client]);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), REFRESH_MS);
    const onFocus = () => void load();
    window.addEventListener("focus", onFocus);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", onFocus);
    };
  }, [load]);

  // The button that was focused is gone after an acknowledgement. After the last one the banner is
  // gone too, and focus goes to the page's main region.
  useEffect(() => {
    if (!refocus.current) return;
    refocus.current = false;
    (region.current ?? document.querySelector("main"))?.focus();
  }, [state]);

  const { list, failed, denied, readAt } = state;
  if (denied) return null;
  const retry = <Button onClick={() => void load()}>{t("retry")}</Button>;
  if (list === null) {
    return (
      <div className="diq-security">
        {failed ? (
          <Banner tone="warn" actions={retry}>
            <p>{t("loadFailed")}</p>
          </Banner>
        ) : (
          <p className="diq-hint" role="status">
            {t("checking")}
          </p>
        )}
      </div>
    );
  }
  const stale = failed && (
    <Banner tone="warn" actions={retry}>
      <p>{t("stale", { time: formatDateTime(readAt) })}</p>
    </Banner>
  );
  const items = list.items;
  if (items.length === 0) return stale ? <div className="diq-security">{stale}</div> : null;

  const acknowledged = async () => {
    refocus.current = true;
    await load();
  };

  return (
    <section
      className="diq-security"
      aria-label={t("title", { n: items.length })}
      ref={region}
      tabIndex={-1}
    >
      {stale}
      <Banner
        announce="title"
        tone={items.some((a) => a.severity === "critical") ? "crit" : "warn"}
        title={list.hasMore ? t("titleMore", { n: items.length }) : t("title", { n: items.length })}
      >
        <ul className="diq-security__list">
          {(open ? items : items.slice(0, COLLAPSED)).map((a) => (
            <AlertItem key={a.id} alert={a} client={client} onChanged={acknowledged} />
          ))}
        </ul>
        {items.length > COLLAPSED && (
          <Button aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? t("showFewer") : t("showAll", { n: items.length })}
          </Button>
        )}
        <p className="diq-hint">{t("ownOnly")}</p>
      </Banner>
    </section>
  );
}

function AlertItem({
  alert,
  client,
  onChanged,
}: {
  readonly alert: Alert;
  readonly client: SessionClient;
  readonly onChanged: () => Promise<void>;
}) {
  const [asking, setAsking] = useState(false);
  const [code, setCode] = useState("");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const what = reasonText(alert.reason);
  const time = formatDateTime(alert.createdAt);

  const acknowledge = async () => {
    setWorking(true);
    setError(null);
    try {
      if (asking) await unwrap(client.POST("/auth/step-up", { body: { code: code.trim() } }));
      await unwrap(
        client.PUT("/security/alerts/{alertId}/acknowledgement", {
          params: { path: { alertId: alert.id } },
        }),
      );
      await onChanged();
    } catch (e) {
      if (needsStepUp(e)) setAsking(true);
      else setError(t("failed", { why: why(e) }));
    } finally {
      setWorking(false);
    }
  };

  const facts: readonly (readonly [string, string | undefined])[] = [
    [t("operation"), alert.operation],
    [
      t("step"),
      alert.operation === undefined
        ? undefined
        : t("stepValue", {
            item: alert.item ?? 0,
            step: alert.step ?? 0,
            attempt: alert.attempt ?? 0,
          }),
    ],
    [t("initiators"), alert.initiatorIds.join(", ") || undefined],
    [t("subject"), alert.subjectPrincipalId],
    [t("dc"), alert.dc],
    [t("source"), alert.source],
    [
      t("findings"),
      alert.findings.map((f) => `${f.object} (${f.bases.join(", ")})`).join("; ") || undefined,
    ],
  ];

  return (
    <li className="diq-security__item">
      <p>
        <strong>{alert.severity === "critical" ? t("critical") : t("high")}</strong>
        {": "}
        {what} <span className="diq-mono">{time}</span>
      </p>
      {facts.some(([, v]) => v !== undefined) && (
        <details>
          <summary>{t("details")}</summary>
          <dl className="diq-security__facts">
            {facts.map(
              ([label, value]) =>
                value !== undefined && (
                  <div key={label}>
                    <dt>{label}</dt>
                    <dd className="diq-mono">{value}</dd>
                  </div>
                ),
            )}
          </dl>
        </details>
      )}
      {alert.acknowledge === "refused" ? (
        <p>{t("refused")}</p>
      ) : (
        <form
          className="diq-security__ack"
          onSubmit={(e) => {
            e.preventDefault();
            // A step-up alert asks for the code first; nothing is sent until it is given.
            if (!asking && alert.acknowledge === "step_up") setAsking(true);
            else void acknowledge();
          }}
        >
          {asking && (
            <>
              <p>{t("codeNeeded")}</p>
              <TextInput
                label={t("code")}
                value={code}
                onChange={(e) => setCode(e.target.value)}
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                autoFocus
              />
            </>
          )}
          <Button
            type="submit"
            disabled={working}
            {...(asking ? {} : { "aria-label": t("acknowledgeNamed", { what, time }) })}
          >
            {asking ? t("confirm") : t("acknowledge")}
          </Button>
          {asking && (
            <Button
              onClick={() => {
                setAsking(false);
                setCode("");
                setError(null);
              }}
            >
              {t("cancel")}
            </Button>
          )}
        </form>
      )}
      {error !== null && <p role="alert">{error}</p>}
    </li>
  );
}
