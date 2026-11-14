import { defineCatalogue, translator } from "../../app/i18n";

// The directory module's message catalogue (ADM-007). English is the source; keys are the names
// screens use, so a typo is a compile error.
export const catalogue = defineCatalogue("directory", {
  paletteSearchUsers: "Search users",
  pageTitle: "Users",
  searchLabel: "Search users",
  searchPlaceholder: "Name, account name or user principal name",
  clear: "Clear",
  resultsHeading: "Results",
  idlePrompt: "Type a name, account name or user principal name to find users.",
  searching: "Searching",
  traceId: "Trace ID",
  signIn: "Sign in",
  retry: "Retry",
  noMatchTitle: "No users match “{query}”",
  noMatchHint: "Check the spelling, or try part of the account name or user principal name.",
  clearSearch: "Clear search",
  colDisplayName: "Display name",
  colAccountName: "Account name",
  colUpn: "User principal name",
  colStatus: "Status",
  enabled: "Enabled",
  disabled: "Disabled",
  resultsCapped: "Showing the first {count, number} matches. Type more to narrow the search.",
  resultsFound: "{count, plural, one {# user} other {# users}} found.",
  resultsCaption: "Matching users",
  queryTooLong: "Search text can be at most {max, number} characters.",
  queryRefused: "Search text can't contain ( ) * \\ & | = ! < > ~ or control characters.",
  deniedTitle: "You don't have permission to search users",
  deniedDetail:
    "Searching directory users needs the directory.read permission. Ask an administrator to grant it.",
  unauthTitle: "Your session has ended",
  unauthDetail: "Sign in again; you will come back to this search.",
  invalidTitle: "The server rejected that search",
  rateTitle: "Too many searches",
  rateDetail: "Wait a moment, then retry.",
  errorTitle: "The search failed",
  errorDetail:
    "The server could not answer. Retry; if it keeps failing, quote the trace ID to your administrator.",
  unreachableTitle: "Can't reach the server",
  unreachableDetail: "Check your connection, then retry.",
});

export const t = translator(catalogue);
