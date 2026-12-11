/** The failure kinds the page shows differently. */
export type FailureKind =
  "denied" | "unauthenticated" | "invalid" | "rate-limited" | "unreachable" | "error";

export interface Failure {
  readonly kind: FailureKind;
  readonly title: string;
  readonly detail: string;
  /** The server trace ID when the problem carries one, so an admin can quote it. */
  readonly traceId?: string;
}
