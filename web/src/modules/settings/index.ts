import type { WebModule } from "../../app/modules";
import { MailSettingsPage } from "./mail-settings-page";
import { t } from "./messages";
import { IntegrationsPage, INTEGRATIONS_PATH, PERM_SIEM_READ, SiemDetailPage } from "./siem-pages";

const MAIL_PATH = "/settings/mail";

/** The settings web module (M2a-F5): Mail settings. */
export const settingsModule: WebModule = {
  id: "settings",
  register(r) {
    r.route({ path: MAIL_PATH, component: MailSettingsPage });
    r.nav({
      id: "settings.mail",
      label: t("navMail"),
      route: MAIL_PATH,
      requires: "notify.settings.read",
      section: "settings",
      group: "governance",
      icon: "bell",
      order: 40,
    });
    r.palette({
      id: "settings.mail",
      label: t("paletteMail"),
      keywords: ["mail", "smtp", "e-mail", "notifications", "relay"],
      route: MAIL_PATH,
    });
    r.route({ path: INTEGRATIONS_PATH, component: IntegrationsPage });
    r.route({ path: `${INTEGRATIONS_PATH}/siem/*`, component: SiemDetailPage });
    r.nav({
      id: "settings.integrations",
      label: t("navIntegrations"),
      route: INTEGRATIONS_PATH,
      requires: PERM_SIEM_READ,
      section: "settings",
      group: "system",
      icon: "swap",
      order: 50,
    });
    r.palette({
      id: "settings.integrations",
      label: t("paletteIntegrations"),
      keywords: ["siem", "syslog", "integrations", "audit stream", "splunk", "sentinel"],
      route: INTEGRATIONS_PATH,
    });
  },
};
