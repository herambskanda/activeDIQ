import { defineCatalogue, translator } from "./i18n";

// The security banner's strings (ADM-007). English is the source.
export const catalogue = defineCatalogue("securityAlerts", {
  checking: "Checking security alerts",
  loadFailed: "Security alerts could not be loaded. There may be alerts you cannot see.",
  stale: "Security alerts could not be refreshed. This list was last checked {time}.",
  retry: "Try again",
  title:
    "{n, plural, one {# security alert needs your attention} other {# security alerts need your attention}}",
  titleMore: "More than {n} security alerts need your attention",
  showAll: "Show all {n} alerts",
  showFewer: "Show fewer",
  details: "Details",

  critical: "Critical",
  high: "High",

  tier0_after_write: "A change reached a Tier 0 object",
  platform_action: "A platform action was run",
  gate_error: "The approval check could not be completed",
  plan_expiry_stuck: "An expired plan could not be closed",
  break_glass_used: "The break-glass account signed in",
  break_glass_failures: "Repeated failed sign-ins to the break-glass account",
  break_glass_name_failures: "Over 100 failed sign-ins to one account in 24 hours",
  otherReason: "Security alert: {reason}",

  operation: "Operation",
  step: "Step",
  stepValue: "Item {item}, step {step}, attempt {attempt}",
  initiators: "Started by (principal IDs)",
  subject: "Subject (principal ID)",
  dc: "Domain controller",
  source: "Reported by",
  findings: "Objects",

  acknowledge: "Acknowledge",
  acknowledgeNamed: "Acknowledge: {what}, {time}",
  ownOnly: "Acknowledging hides an alert from you only. Other tenant owners still see it.",
  refused: "This alert is about you. Another tenant owner has to acknowledge it.",
  codeNeeded: "Confirm your second factor to acknowledge this alert.",
  code: "Authenticator code",
  confirm: "Confirm and acknowledge",
  cancel: "Cancel",
  failed: "The alert was not acknowledged. {why}",
  unreachable: "The server could not be reached.",
});

export const t = translator(catalogue);
