import { defineCatalogue, translator } from "../../app/i18n";

export const catalogue = defineCatalogue("account", {
  palette: "My profile",
  breadcrumb: "Breadcrumb",
  crumbAccount: "Account",
  title: "My profile",
  sub: "Who you are signed in as.",
  loading: "Loading your profile",
  identity: "Identity",
  name: "Name",
  accountId: "Account ID",
  language: "Language",
  languageNone: "Not chosen. The console follows your browser.",
  noName: "No display name",
  unauthTitle: "You are not signed in",
  unauthDetail: "Sign in again to see your profile.",
  unavailableTitle: "Your profile is not available",
  unavailableDetail: "This kind of sign-in has no account profile.",
  unreachableTitle: "The server cannot be reached",
  unreachableDetail: "Check your connection and try again.",
  retry: "Try again",
  traceId: "Trace ID",
});

export const t = translator(catalogue);
