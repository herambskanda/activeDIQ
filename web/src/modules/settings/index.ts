import type { WebModule } from "../../app/modules";
import { MailSettingsPage } from "./mail-settings-page";
import { t } from "./messages";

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
      icon: "bell",
      order: 40,
    });
    r.palette({
      id: "settings.mail",
      label: t("paletteMail"),
      keywords: ["mail", "smtp", "e-mail", "notifications", "relay"],
      route: MAIL_PATH,
    });
  },
};
