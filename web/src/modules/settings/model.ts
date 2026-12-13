// The mail form: what it holds, what is wrong with it, and the requests it makes. The rules mirror
// the server's (internal/platform/notify/settings); the server still decides.
import type { MailSettings, MailSettingsUpdate, RelaySecurity } from "./api";
import { t } from "./messages";

export const DEFAULT_PORT: Record<RelaySecurity, number> = { starttls: 587, tls: 465, none: 25 };

export interface MailForm {
  readonly host: string;
  readonly port: string;
  readonly security: RelaySecurity;
  readonly from: string;
  readonly plaintextOptIn: boolean;
  readonly domains: readonly string[];
  readonly username: string;
  readonly password: string;
  readonly removeLogin: boolean;
}

export type Field = "host" | "port" | "security" | "from" | "domains" | "username" | "password";
export type Problems = Partial<Record<Field, string>>;

export function formOf(s: MailSettings): MailForm {
  const r = s.relay;
  const security = (r?.security ?? "starttls") as RelaySecurity;
  return {
    host: r?.host ?? "",
    port: r === undefined || r.port === DEFAULT_PORT[security] ? "" : String(r.port),
    security,
    from: r?.from ?? "",
    plaintextOptIn: r?.plaintextOptIn ?? false,
    domains: s.allowedDomains,
    username: r?.username ?? "",
    password: "",
    removeLogin: false,
  };
}

const portOf = (f: MailForm) => (f.port.trim() === "" ? DEFAULT_PORT[f.security] : Number(f.port));

/** No relay is configured and none is being typed: the save is about the domains only. */
const noRelay = (f: MailForm, s: MailSettings) =>
  s.relay === undefined && f.host.trim() === "" && f.from.trim() === "";

/** The stored login goes when the relay's host, port or security changes. */
export function endpointChanged(f: MailForm, s: MailSettings): boolean {
  const r = s.relay;
  if (r === undefined) return false;
  return (
    f.host.trim().toLowerCase() !== r.host.toLowerCase() ||
    portOf(f) !== r.port ||
    f.security !== r.security
  );
}

/** Whether saving also sets the login (a password was typed). */
export const setsLogin = (f: MailForm) =>
  f.security !== "none" && !f.removeLogin && f.password !== "";

const HOST_LABEL = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const validHost = (h: string) =>
  h.length <= 253 &&
  (h.includes(":") ? /^[0-9A-Fa-f:.]+$/.test(h) : h.split(".").every((l) => HOST_LABEL.test(l)));

export function validDomain(d: string): boolean {
  if (d.length > 253 || /[\s@*[\]:/\\<>"(),;%]/.test(d)) return false;
  const labels = d.split(".");
  return labels.length >= 2 && labels.every((l) => l !== "") && !/^\d+$/.test(labels.at(-1) ?? "");
}

const validAddress = (a: string) => {
  const at = a.lastIndexOf("@");
  return (
    a.length <= 254 &&
    at > 0 &&
    !/[\s<>,;"]/.test(a) &&
    a.indexOf("@") === at &&
    validDomain(a.slice(at + 1))
  );
};

export function validate(f: MailForm, s: MailSettings): Problems {
  const p: Problems = {};
  const badDomain = f.domains.find((d) => !validDomain(d));
  if (badDomain !== undefined) p.domains = t("errDomain", { domain: badDomain });
  else if (f.domains.length > 200) p.domains = t("errDomainCount");
  if (noRelay(f, s)) return p;

  if (!validHost(f.host.trim())) p.host = t("errHost");
  const port = f.port.trim();
  if (port !== "" && !(/^\d+$/.test(port) && Number(port) >= 1 && Number(port) <= 65535)) {
    p.port = t("errPort");
  }
  if (!validAddress(f.from.trim())) p.from = t("errFrom");
  if (f.security === "none" && !f.plaintextOptIn) p.security = t("errOptIn");

  if (f.security !== "none" && !f.removeLogin) {
    const name = f.username;
    const stored = s.relay?.username ?? "";
    const badName =
      new TextEncoder().encode(name).length > 255 ||
      [...name].some((c) => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f);
    if (badName) p.username = t("errUsername");
    else if (f.password !== "" && name === "") p.username = t("errUsernameMissing");
    else if (name === "" && stored !== "") p.username = t("errUsernameCleared");
    else if (f.password === "" && name !== "" && name !== stored) p.password = t("errPassword");
  }
  return p;
}

/** The whole new state. Domains are always sent; the login never travels here. */
export function updateOf(f: MailForm, s: MailSettings): MailSettingsUpdate {
  const body: MailSettingsUpdate = { allowedDomains: [...f.domains] };
  if (f.removeLogin) body.clearCredentials = true;
  if (noRelay(f, s)) return body;
  body.relay = {
    host: f.host.trim(),
    security: f.security,
    from: f.from.trim(),
    plaintextOptIn: f.security === "none" && f.plaintextOptIn,
    ...(f.port.trim() === "" ? {} : { port: Number(f.port) }),
  };
  return body;
}
