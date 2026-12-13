import { type FormEvent, useRef, useState } from "react";

import { reverifyStepUp } from "../../app/access";
import {
  Banner,
  Button,
  Checkbox,
  Select,
  SideSheet,
  TextInput,
  type Token,
  TokenInput,
} from "../../ds/components";
import {
  type ApiClient,
  type Failure,
  failureOf,
  type MailSettings,
  putMailSettings,
  putRelayLogin,
  type RelaySecurity,
} from "./api";
import { t } from "./messages";
import {
  DEFAULT_PORT,
  endpointChanged,
  formOf,
  type MailForm,
  type Problems,
  setsLogin,
  updateOf,
  validate,
  validDomain,
} from "./model";

const tokenOf = (d: string): Token => ({
  id: d.toLowerCase(),
  label: d,
  ...(validDomain(d) ? {} : { invalid: true }),
});

/**
 * The edit drawer. It saves the whole state (domains always go back), then the login when a password
 * was typed. The password lives only in this component: it is gone when the drawer closes and is
 * cleared as soon as the server has it.
 */
export function MailDrawer({
  client,
  settings,
  onClose,
  onSaved,
  onReload,
}: {
  readonly client: ApiClient;
  readonly settings: MailSettings;
  readonly onClose: () => void;
  /** Something was written; `done` says whether everything asked for was. */
  readonly onSaved: (version: number, done: boolean) => void;
  readonly onReload: () => void;
}) {
  // What the drawer was opened on: a refresh after a partial save must not rewrite the fields.
  const [base] = useState(settings);
  const [form, setForm] = useState<MailForm>(() => formOf(settings));
  const [problems, setProblems] = useState<Problems>({});
  const [saving, setSaving] = useState(false);
  const [failure, setFailure] = useState<{ title: string; failure: Failure } | null>(null);
  const [needCode, setNeedCode] = useState(false);
  const [code, setCode] = useState("");
  const busy = useRef(false);

  const set = (patch: Partial<MailForm>) => setForm((f) => ({ ...f, ...patch }));
  const stored = base.relay?.passwordSet === true;
  const plaintext = form.security === "none";

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy.current) return;
    const found = validate(form, base);
    setProblems(found);
    setFailure(null);
    if (Object.keys(found).length > 0) return;
    busy.current = true;
    setSaving(true);
    let written: number | undefined;
    try {
      if (needCode) {
        await reverifyStepUp(client, code.trim());
        setNeedCode(false);
        setCode("");
      }
      written = (await putMailSettings(client, updateOf(form, base))).version;
      if (setsLogin(form)) {
        written = (await putRelayLogin(client, form.username, form.password)).version;
        set({ password: "" });
      }
      onSaved(written, true);
    } catch (err) {
      const f = failureOf(err);
      if (f.kind === "step-up") setNeedCode(true);
      setFailure({
        title:
          written !== undefined
            ? t("settingsSavedLoginNot")
            : f.kind === "error"
              ? t("saveFailed")
              : f.title,
        failure: f,
      });
      if (written !== undefined) onSaved(written, false);
    } finally {
      busy.current = false;
      setSaving(false);
    }
  };

  const securityOptions = [
    { value: "starttls", label: t("securityStarttls") },
    { value: "tls", label: t("securityTls") },
    { value: "none", label: t("securityNone") },
  ];

  return (
    <SideSheet
      open
      onClose={onClose}
      title={t("drawerTitle")}
      description={t("drawerDescription")}
      closeLabel={t("cancel")}
    >
      <form className="st-form" onSubmit={submit} noValidate>
        <fieldset className="st-fields" disabled={saving}>
          <TextInput
            label={t("server")}
            className="diq-mono"
            value={form.host}
            error={problems.host}
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => set({ host: e.target.value })}
          />
          <TextInput
            label={t("port")}
            inputMode="numeric"
            placeholder={String(DEFAULT_PORT[form.security])}
            value={form.port}
            error={problems.port}
            onChange={(e) => set({ port: e.target.value })}
          />
          <p className="diq-hint">{t("portHint", { port: DEFAULT_PORT[form.security] })}</p>
          <Select
            label={t("security")}
            options={securityOptions}
            value={form.security}
            error={problems.security}
            onChange={(v) =>
              set({
                security: v as RelaySecurity,
                ...(v === "none" ? {} : { plaintextOptIn: false }),
              })
            }
          />
          <Checkbox
            label={t("optIn")}
            description={t("optInWarning")}
            checked={form.plaintextOptIn}
            disabled={!plaintext}
            onChange={(v) => set({ plaintextOptIn: v })}
          />
          <TextInput
            label={t("from")}
            type="email"
            value={form.from}
            error={problems.from}
            onChange={(e) => set({ from: e.target.value })}
          />

          <section aria-label={t("signInHeading")}>
            <h3 className="st-h">{t("signInHeading")}</h3>
            {plaintext ? (
              <p className="diq-hint">{t("plaintextNoLogin")}</p>
            ) : (
              <div className="st-form__group">
                <TextInput
                  label={t("username")}
                  value={form.username}
                  error={problems.username}
                  autoComplete="off"
                  disabled={form.removeLogin}
                  onChange={(e) => set({ username: e.target.value })}
                />
                <TextInput
                  label={t("password")}
                  type="password"
                  value={form.password}
                  error={problems.password}
                  autoComplete="new-password"
                  disabled={form.removeLogin}
                  onChange={(e) => set({ password: e.target.value })}
                />
                <p className="diq-hint">{stored ? t("passwordKeep") : t("passwordNew")}</p>
              </div>
            )}
            {stored && (
              <Checkbox
                label={t("removeLogin")}
                checked={form.removeLogin}
                onChange={(v) => set({ removeLogin: v, password: "" })}
              />
            )}
          </section>

          <TokenInput
            label={t("domains")}
            value={form.domains.map(tokenOf)}
            onChange={(tokens) => set({ domains: tokens.map((tk) => tk.label) })}
            parse={(text) => (text.trim() === "" ? null : tokenOf(text.trim()))}
            hint={t("domainsHint")}
            error={problems.domains}
            tokensLabel={t("domainsList")}
            removeLabel={(tk) => t("removeDomain", { domain: tk.label })}
          />
        </fieldset>

        {stored && !form.removeLogin && form.password === "" && endpointChanged(form, base) && (
          <Banner tone="warn">
            <p>{t("loginDropped")}</p>
          </Banner>
        )}
        {needCode && (
          <TextInput
            label={t("code")}
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={8}
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
        )}
        {failure !== null && (
          <Banner
            tone={failure.failure.kind === "step-up" ? "warn" : "crit"}
            title={failure.title}
            actions={
              failure.failure.kind === "conflict" ? (
                <Button onClick={onReload}>{t("reload")}</Button>
              ) : undefined
            }
          >
            <p>{failure.failure.detail}</p>
            {failure.failure.traceId !== undefined && (
              <p>
                {t("traceId")} <span className="diq-mono">{failure.failure.traceId}</span>
              </p>
            )}
          </Banner>
        )}

        <div className="st-form__actions">
          <Button type="submit" variant="primary" loading={saving}>
            {saving ? t("saving") : t("save")}
          </Button>
          <Button onClick={onClose}>{t("cancel")}</Button>
        </div>
      </form>
    </SideSheet>
  );
}
