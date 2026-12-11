import { defineCatalogue, translator } from "../../app/i18n";

export const catalogue = defineCatalogue("connections", {
  title: "Directories",
  palette: "Directory connections",
  retry: "Retry",
  traceId: "Trace ID {id}",
  unreachableTitle: "The server cannot be reached",
  unreachableDetail: "Check your network connection, then try again.",

  loadingList: "Loading directories",
  loadingOne: "Loading the directory",
  backToList: "All directories",
  emptyTitle: "No directory is connected yet",
  emptyBody: "Connect an Active Directory forest to search it and report on it.",
  noneListedTitle: "No active or suspended directory to show",
  noneListedBody:
    "This list shows active and suspended directories that you can read. Drafts are not listed.",
  unlisted:
    "{n, plural, one {# connection is} other {# connections are}} not listed: drafts, and connections your access does not cover.",
  colName: "Name",
  colHealth: "Health",
  colLastSync: "Last sync",
  colDcs: "Domain controllers reachable",
  dcCount: "{reachable, number} of {total, number}",
  neverSynced: "Not synced yet",
  healthSynced: "Synced",
  healthLagging: "Lagging",
  healthUnreachable: "No DC reachable",
  healthSuspended: "Suspended",

  stateDraft: "Draft",
  stateVerifying: "Verifying",
  stateActive: "Active",
  stateSuspended: "Suspended",
  factState: "State",
  factKind: "Type",
  kindAd: "Active Directory forest",
  kindEntra: "Entra ID tenant",
  factTransport: "Transport",
  ldaps: "LDAPS",
  starttls: "StartTLS",
  factIdentity: "Directory identity",
  identityUnread: "Not read yet",
  factCredential: "Credential reference",
  factVerified: "Last verification run",
  neverVerified: "None",
  factCreated: "Created",
});

export const t = translator(catalogue);
