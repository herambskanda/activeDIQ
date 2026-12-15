import type { WebModule } from "../../app/modules";
import { t } from "./messages";
import { ProfilePage } from "./profile-page";

export const PROFILE_PATH = "/me";

/** The signed-in account's own pages. Reached from the account menu, so it has no menu entry. */
export const accountModule: WebModule = {
  id: "account",
  register(r) {
    r.route({ path: PROFILE_PATH, component: ProfilePage });
    r.palette({
      id: "account.profile",
      label: t("palette"),
      keywords: ["profile", "account", "me", "language", "my"],
      route: PROFILE_PATH,
    });
  },
};
