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
  subheadTools: "Tools",
  count: "{n, number} waiting",
  account: "Account",
  accountMenu: "{name}, account menu",
  myProfile: "My profile",
  signOut: "Sign out",
  signOutFailedTitle: "You are still signed in",
  signOutFailed: "The server did not confirm the sign-out. Try again, or close the browser.",
  breadcrumb: "Breadcrumb",

  notFoundTitle: "Page not found",
  notFoundBody: "No page has this address.",
  notFoundLink: "Go to Overview",

  signInAbout: "About activeDIQ",
  signInHeadline: "Active Directory management in one console.",
  signInPointSearch: "Search users, groups, computers and contacts",
  signInPointReports: "Run directory reports, export them and schedule them",

  underDevelopment: "Under development",
  notBuilt: "This page is not built yet. Nothing here reads or changes your directory.",

  overview: "Overview",
  overviewSub: "Your starting point in the console.",
  needsYou: "Needs you",
  needsYouBody: "Items waiting for your decision or attention will be listed here.",
  goTo: "Go to",

  groups: "Groups",
  groupsSub: "Browse the groups in your directory.",
  computers: "Computers",
  computersSub: "Browse the computer accounts in your directory.",
  contacts: "Contacts",
  contactsSub: "Browse the contacts in your directory.",
  explorer: "Object explorer",
  explorerSub: "Browse the directory by organizational unit.",
  bulk: "Bulk operations",
  bulkSub: "Change many objects at once.",
  importUsers: "Import users",
  importUsersSub: "Create many accounts from a CSV file.",
  requests: "Approvals & requests",
  requestsSub: "Changes that wait for a second person.",
  workflows: "Workflows",
  workflowsSub: "Who has to approve, and for which kinds of change.",
  delegation: "Delegation",
  delegationSub: "Which technicians can do what, and where.",
  security: "Security",
  securitySub: "Rules for sign-in, sessions and approvals.",
});

export const t = translator(catalogue);
