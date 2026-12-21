import { defineCatalogue, translator } from "./i18n";

// The shell's own message catalogue (ADM-007): the menu, the account block, Home and the pages that
// are not built yet.
export const catalogue = defineCatalogue("shell", {
  skip: "Skip to main content",
  home: "activeDIQ home",
  openMenu: "Open menu",
  closeMenu: "Close menu",
  collapse: "Collapse sidebar",
  expand: "Expand sidebar",
  groupWork: "Work",
  groupGovern: "Govern",
  sectionDirectory: "Directory",
  sectionSettings: "Settings",
  sectionCleanup: "Clean up",
  sectionReports: "Reports",
  sectionRequests: "Requests",
  sectionAudit: "Audit",
  sectionAutomation: "Automation",
  settingsAreas: "Settings areas",
  groupIdentity: "Identity",
  groupGovernance: "Governance",
  groupSystem: "System",
  subheadTools: "Tools",
  count: "{n, number} waiting",
  account: "Account",
  accountMenu: "{name}, account menu",
  myProfile: "My profile",
  signOut: "Sign out",
  signOutFailedTitle: "You are still signed in",
  signOutFailed: "The server did not confirm the sign-out. Try again, or close the browser.",
  breadcrumb: "Breadcrumb",
  help: "Help",
  helpMenu: "Help menu",
  shortcuts: "Keyboard shortcuts",
  shortcutsAbout: "Shortcuts work anywhere except while typing in a field.",
  shortcutSearch: "Search people, groups, computers and pages",
  shortcutSearchAlt: "Search, when not typing in a field",
  shortcutClose: "Close a dialog, menu or the search",
  close: "Close",

  notFoundTitle: "Page not found",
  notFoundBody: "No page has this address.",
  notFoundLink: "Go to Overview",

  signInAbout: "About activeDIQ",
  signInHeadline: "Active Directory management in one console.",
  signInPointSearch: "Search users, groups, computers and contacts",
  signInPointReports: "Run directory reports, export them and schedule them",

  overview: "Overview",
  overviewSub: "Your starting point in the console.",
  goTo: "Go to",
});

export const t = translator(catalogue);
