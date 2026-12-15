import type { IconName } from "../ds/components";
import { t } from "./messages";
import type { NavSection, SettingsGroup, WebModule } from "./modules";
import { HomePage } from "./pages/home";
import { UpcomingPage } from "./pages/upcoming";

type Key = Parameters<typeof t>[0];

interface Upcoming {
  readonly id: string;
  readonly path: string;
  readonly title: Key;
  readonly subtitle: Key;
  /** Breadcrumb parent. */
  readonly crumb?: Key;
  readonly section: NavSection;
  readonly icon: IconName;
  readonly order: number;
  readonly tool?: true;
  readonly group?: SettingsGroup;
}

const directory = { section: "directory", crumb: "sectionDirectory" } as const;
const settings = { section: "settings", crumb: "sectionSettings" } as const;

/** The planned M2 pages. Replace a row here with its module's route when the page is built. */
export const UPCOMING: readonly Upcoming[] = [
  {
    id: "requests",
    path: "/requests",
    title: "requests",
    subtitle: "requestsSub",
    section: "work",
    icon: "inbox",
    order: 10,
  },
  {
    ...directory,
    id: "groups",
    path: "/directory/groups",
    title: "groups",
    subtitle: "groupsSub",
    icon: "group",
    order: 20,
  },
  {
    ...directory,
    id: "computers",
    path: "/directory/computers",
    title: "computers",
    subtitle: "computersSub",
    icon: "computer",
    order: 30,
  },
  {
    ...directory,
    id: "contacts",
    path: "/directory/contacts",
    title: "contacts",
    subtitle: "contactsSub",
    icon: "contact",
    order: 40,
  },
  {
    ...directory,
    id: "explorer",
    path: "/directory/explorer",
    title: "explorer",
    subtitle: "explorerSub",
    icon: "tree",
    order: 50,
    tool: true,
  },
  {
    ...directory,
    id: "bulk",
    path: "/bulk",
    title: "bulk",
    subtitle: "bulkSub",
    icon: "bulk",
    order: 60,
    tool: true,
  },
  {
    ...directory,
    id: "import-users",
    path: "/directory/users/import",
    title: "importUsers",
    subtitle: "importUsersSub",
    icon: "upload",
    order: 70,
    tool: true,
  },
  {
    id: "workflows",
    path: "/automation/workflows",
    title: "workflows",
    subtitle: "workflowsSub",
    section: "govern",
    icon: "swap",
    order: 30,
  },
  {
    ...settings,
    id: "delegation",
    group: "identity",
    path: "/settings/delegation",
    title: "delegation",
    subtitle: "delegationSub",
    icon: "users",
    order: 20,
  },
  {
    ...settings,
    id: "security",
    group: "governance",
    path: "/settings/security",
    title: "security",
    subtitle: "securitySub",
    icon: "shield",
    order: 30,
  },
];

/** The screens the console owns itself: Home, and the pages that are not built yet. */
export const consoleModule: WebModule = {
  id: "console",
  register(r) {
    r.route({ path: "/", component: HomePage });
    r.nav({
      id: "console.home",
      label: t("overview"),
      route: "/",
      section: "work",
      icon: "home",
      order: 0,
    });
    for (const page of UPCOMING) {
      const Page = () => (
        <UpcomingPage
          title={t(page.title)}
          subtitle={t(page.subtitle)}
          {...(page.crumb ? { section: t(page.crumb) } : {})}
        />
      );
      r.route({ path: page.path, component: Page });
      r.nav({
        id: `console.${page.id}`,
        label: t(page.title),
        route: page.path,
        section: page.section,
        icon: page.icon,
        order: page.order,
        underDevelopment: true,
        ...(page.tool ? { tool: true } : {}),
        ...(page.group ? { group: page.group } : {}),
      });
    }
  },
};
