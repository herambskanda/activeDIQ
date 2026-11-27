import { defineCatalogue, translator } from "../../app/i18n";

// The reports module's message catalogue (ADM-007). English is the source; screens name messages by
// key, so a typo is a compile error. Placeholders, plurals and numbers are ICU (src/app/i18n/icu.ts).
export const catalogue = defineCatalogue("reports", {
  // categories (ReportCategory)
  categoryUsers: "Users",
  categoryPasswords: "Passwords",
  categoryGroups: "Groups",
  categoryComputers: "Computers",
  categoryContacts: "Contacts",
  categoryOrganizationalUnits: "Organizational units",
  hitSub: "{category} · {name}",

  // filter operators (ReportFilterCompare and friends)
  opEquals: "is",
  opNotEquals: "is not",
  opContains: "contains",
  opStartsWith: "starts with",
  opLessThan: "is less than",
  opLessOrEqual: "is at most",
  opGreaterThan: "is more than",
  opGreaterOrEqual: "is at least",
  opHasValue: "has a value",
  opEmpty: "is empty",
  opWithinLast: "is within the last (days)",
  opWithinNext: "is within the next (days)",
  opOlderThan: "is older than (days)",
  appliedFilter: "{column} {operator}{hasValue, select, true { {value}} other {}}",

  // filter validation
  enterValue: "Enter a value.",
  enterWholeNumber: "Enter a whole number.",
  enterDays: "Enter a number of days, zero or more.",
  textTooLong: "Use at most {max, number} characters.",
  chooseColumnAndOperator: "Choose a column and how to compare it.",

  // ages
  agoLessThanMinute: "less than a minute ago",
  ago: "{span} ago",
  spanMinutes: "{n, number} min",
  spanHours: "{h, number} h",
  spanHoursMinutes: "{h, number} h {m, number} min",
  spanDays: "{days, plural, one {# day} other {# days}}",

  // stale sources
  staleOlderThanLimit: "its last sync is older than the staleness limit",
  staleOlderThanSpan: "its last sync is older than the {span} staleness limit",
  staleResync: "it is waiting for a full resync",
  stalePaused: "its sync is paused",
  staleChipDetail: "last sync {age} ({name}{more, plural, =0 {} other { and # more}})",

  // typed run failure reasons (ReportFailureReason)
  failQueryTimeout: "the query timed out",
  failRowCap: "the result is over the row limit",
  failPerDcCap: "it would read too many domain controllers",
  failScopeTooLarge: "the scope is too large to evaluate",
  failConnection: "a connection could not be read",
  failRunnerInactive: "the account that started it is disabled or gone",
  failTokenRefused: "the token behind it was revoked or expired",
  failDefinitionRetired: "the report was retired before it started",
  failInterrupted: "the run was interrupted",
  failInternal: "an internal error",

  // cells
  yes: "Yes",
  no: "No",
  never: "Never",
  unknownCell: "Unknown (input missing)",

  // failures (api.ts)
  unreachableTitle: "Can't reach the server",
  unreachableDetail: "Check your connection, then retry.",
  unauthTitle: "Your session has ended",
  unauthDetail: "Sign in again; you will come back to this page.",
  forbiddenTitle: "You don't have access to reports",
  forbiddenDetail:
    "Your role does not include running reports (reports.run). Ask an administrator to add it to your role. Nothing here was changed.",
  notFoundTitle: "That report or run was not found",
  notFoundDetail: "It may have been retired, or it belongs to another account.",
  expiredTitle: "This result has expired",
  expiredDetail: "Results are kept for a limited time. Run it again with the same settings.",
  scopeChangedTitle: "Your access changed since this run",
  scopeChangedDetail:
    "Your role's scope is not the one this result was trimmed with, so it is not shown. Run it again to see what your role covers now.",
  notReadyTitle: "This result is not ready",
  tooManyJobsTitle: "Too many reports are running",
  tooManyJobsDetail:
    "Your organisation has four runs and exports still in progress. Retry when one finishes.",
  rateTitle: "Too many requests",
  rateDetail: "Wait a moment, then retry.",
  invalidTitle: "The server rejected that request",
  errorTitle: "The request failed",
  errorDetail:
    "The server could not answer. Retry; if it keeps failing, quote the trace ID to your administrator.",

  // library page
  libraryTitle: "Reports",
  loadingReports: "Loading reports",
  retry: "Retry",
  traceId: "Trace ID",
  noReportMatches: "No report matches “{query}”",
  noReportInCategory: "No report in this category",
  clearFilter: "Clear filter",
  noMatchHint:
    "Checked report names, descriptions and ManageEngine report names. Try fewer letters, or clear the filter to see all reports.",
  libraryEmptyTitle: "No reports are available",
  libraryEmptyHint:
    "The report library is empty for your role. Ask an administrator whether reports are set up for your organisation.",
  alsoKnownAsList: "Also known as: {names}{more, plural, =0 {} other { +# more}}",
  loadMoreReports: "Load more reports",
  filterReports: "Filter reports",
  filterPlaceholder: "Report name, ManageEngine name or description",
  category: "Category",
  allCategories: "All categories",
  reportsSection: "Reports",

  // search
  searchPrompt: "Type a report name, a ManageEngine report name or a category.",
  noReportsForRole: "No reports are available to your role.",
  searchingReports: "Searching reports",
  nothingMatches: "Nothing matches “{query}”",
  searchChecks:
    "Search checks report names, ManageEngine report names and categories; try fewer letters.",
  searchReports: "Search reports",
  searchReportsPlaceholder: "Report name, ManageEngine name or category",

  // controls
  preset: "Preset",
  period: "Period",
  lastDays: "Last {days, plural, one {# day} other {# days}}",
  columnsButton: "Columns ({shown, number} of {total, number})",
  columns: "Columns",
  columnsShown: "Columns shown",
  addFilter: "Add a filter",
  filterColumn: "Filter a column",
  column: "Column",
  chooseColumn: "Choose a column",
  match: "Match",
  value: "Value",
  chooseValue: "Choose a value",
  applyFilter: "Apply filter (new run)",

  // report page
  copyRequestButton: "Copy a request for your administrator",
  copied: "Copied.",
  copyFailed: "Could not copy. Select the text and copy it yourself.",
  retryNewRun: "Retry (new run)",
  stripData: "Data",
  stripStale: "Stale: {detail}",
  stripScope: "Scope",
  stripRows: "Rows",
  stripRowsChecked: "{rows, number} of {checked, number} checked",
  stripAsOf: "As of",
  stripRun: "Run",
  bannerStaleTitle: "Stale data",
  staleSourceBefore: "The last successful sync of ",
  staleSourceAfter: " was {age} ({at}) because {cause}.",
  staleExportNote:
    "This report ran on what activeDIQ last saw. Exports and scheduled deliveries carry this warning.",
  bannerNotSyncedTitle: "Not synced yet",
  notSyncedBody:
    "{count, plural, one {1 connection has} other {# connections have}} not finished a first sync, so {count, plural, one {it is} other {they are}} skipped. The rows below cover the others.",
  dcCoverageTitle: "Read from {answered, number} of {inScope, number} DCs",
  unreachableDcsLabel: "Unreachable DCs",
  dcCoverageBody:
    "{missing, number} did not answer. Dates are the latest logon found, “at least”: no value from the {answered, number} that answered does not mean the account never logged on.",
  hiddenGroupTitle: "{count, number} {label} hidden",
  show: "Show",
  paletteReports: "Reports",
  hiddenLockedBody: "This report does not show them. They are counted, not deleted.",
  hiddenBody:
    "They are left out of the rows and counted in “checked”. They are not deleted from the data.",
  serviceAccountsIncluded: "Probable service accounts are included",
  hideThem: "Hide them",
  loadingRows: "Loading rows",
  gridCaption: "{name}: {count, number} rows",
  pager: "Showing {shown, number} of {total, number} rows",
  loadMoreRows: "Load more rows",
  startingReport: "Starting the report",
  running:
    "{perDc, select, true {Reading domain controllers…} other {Running…}} The first page appears as soon as it is ready.",
  runProgress: "Run progress: {stage}",
  runsInBackground: "This runs in the background; you can leave the page and it keeps going.",
  waitingFirstPage: "Waiting for the first page",
  cancelRun: "Cancel run",
  runFailedTitle: "This run failed: {why}",
  runFailedBefore: "Nothing was changed and no file or e-mail was sent. Run ",
  runFailedAfter: " is kept with this reason.",
  runCancelledTitle: "Run cancelled",
  runAgain: "Run again",
  runCancelledBody: "Nothing was changed. No partial result is kept as current.",
  runAgainSame: "Run again with the same settings",
  expiredBody:
    "{started, select, true {This run started on {at}. } other {}}It is no longer kept and is not shown as current. Run it again to see today’s data.",
  scopeRequest:
    "Please give my role a scope that reports can use (a domain or an OU). The scope I run reports with now: {scope}.",
  scopeNone: "none",
  noScopeTitle: "Your role covers no directory objects",
  noScopeBody:
    "Ask an administrator to grant a scope. There are zero rows because nothing is in your scope; this is not an error and nothing is broken.",
  unsupportedScopeTitle: "Reports can’t use your role’s scope yet",
  unsupportedScopeBody:
    "Your role is scoped in a way reports don’t support at this stage. Reports return nothing rather than guess, so there are zero rows. Ask an administrator to scope your role by domain or OU.",
  noRowsTitle: "No rows match",
  removeFilter: "Remove the filter",
  removeAllFilters: "Remove all filters",
  noRowsBody:
    "{known, select, true {{count, number} objects were checked} other {The objects in scope were checked}}{hasAsOf, select, true { as of {at}} other {}}. The filters on this report matched none of them.",
  alsoKnownAs: "Also known as: {name}",
  chooseGroupTitle: "Choose the group this report covers",
  chooseUserTitle: "Choose the user this report covers",
  chooseBody: "Search above, pick one or more, then run the report. Nothing has been run.",
  subjectGroups: "Groups",
  subjectUsers: "Users",
  runReport: "Run report",
  runForGroups: "{count, plural, one {Run for # group} other {Run for # groups}}",
  runForUsers: "{count, plural, one {Run for # user} other {Run for # users}}",
  filtersApplied: "Filters applied",
  removeFilterLabel: "Remove filter: ",
  loadingReport: "Loading the report",
});

export const t = translator(catalogue);
