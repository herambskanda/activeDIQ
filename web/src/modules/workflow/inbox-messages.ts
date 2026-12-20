import { defineCatalogue, translator } from "../../app/i18n";

export const inboxCatalogue = defineCatalogue("workflow-inbox", {
  title: "Approvals",
  palette: "Approvals inbox",
  sub: "{total, plural, one {# request is} other {# requests are}} waiting for your decision. Nothing changes until an approver decides.",
  subEmpty: "Requests that need your decision.",
  listLabel: "Requests waiting for your decision",
  loading: "Loading requests waiting for you",
  emptyTitle: "Nothing is waiting for you",
  emptyBody: "Requests that need your approval appear here. See all requests to follow your own.",
  emptyAction: "Open Requests",
  errorTitle: "Couldn't load your approvals",
  traceId: "Trace ID {id}",
  retry: "Try again",
  offTitle: "Approval workflows are switched off",
  offBody: "No new requests are created and none can be approved.",
  forbiddenTitle: "You cannot see approvals",
  forbiddenBody: "Ask a workflow administrator for approver access.",
  requestedBy: "Requested by {name}",
  items: "{n, plural, one {# item} other {# items}}",
  age: "Waiting {age}",
  decide: "Approve or reject",
  decideLabel: "Approve or reject {title}",
  nextPage: "Next page",
  pageInfo: "{n, number} of {total, number} shown",
  refreshFailed: "Couldn't refresh the list. Showing the last answer.",
});

export const ti = translator(inboxCatalogue);
