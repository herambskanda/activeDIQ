// POC #1 timer and phase recorder (M2d-F6, D-F6-5). Pure: no browser, no LDAP, no wall clock of its own.
// The clock is passed in, so the maths is tested without a lab. Erasable TypeScript only, so node can run
// the unit test file (poc1.test.mjs) without a build step.
//
// The clock starts at the click on the CSV upload control and stops when the harness LDAP read-back
// reports every expected object. Phases are marks between those two moments.

/** The marks of a run, in order. Each phase is the time from the previous mark to this one. */
export const PHASES = [
  "upload_to_preview", // click on upload to preview shown
  "submit_to_request_visible", // submit to the Request visible (workflow share, part 1)
  "approver_signin_to_decision", // approver signs in, reviews, decides
  "decision_to_queued", // decision recorded to operation queued (workflow share, part 2)
  "queued_to_last_object", // queued to the read-back reporting the last object
] as const;
export type Phase = (typeof PHASES)[number];

export const RUN_LIMIT_MS = 5 * 60_000; // each run, Samba and dc1
export const MEDIAN_LIMIT_MS = 3 * 60_000; // median of 3 runs, Samba
export const WORKFLOW_SHARE_LIMIT_MS = 60_000; // AC-09
export const MEDIAN_RUNS = 3;

export interface RunRecord {
  phasesMs: Record<Phase, number>;
  /** The four phases of D-F6-5: the last two of the five are merged into decision to last object. */
  reportedMs: {
    upload_to_preview: number;
    submit_to_request_visible: number;
    approver_signin_to_decision: number;
    decision_to_last_object: number;
  };
  totalMs: number;
  workflowShareMs: number;
}

export class PhaseRecorder {
  private readonly now: () => number;
  private t0: number | undefined;
  private last = 0;
  private stopped: number | undefined;
  private readonly spans = new Map<Phase, number>();

  constructor(now: () => number) {
    this.now = now;
  }

  /** Call at the click on the upload control. */
  start(): void {
    if (this.t0 !== undefined) throw new Error("poc1: the run was already started");
    this.t0 = this.last = this.now();
  }

  /** Marks the end of the next phase in order; marks must come in PHASES order, once each. */
  mark(phase: Phase): void {
    if (this.t0 === undefined || this.stopped !== undefined)
      throw new Error("poc1: mark outside a running run");
    const want = PHASES[this.spans.size];
    if (phase !== want) throw new Error(`poc1: expected mark ${want}, got ${phase}`);
    const t = this.now();
    this.spans.set(phase, Math.max(0, t - this.last));
    this.last = t;
  }

  /**
   * Call with the read-back result. It ends the run only when every expected distinct DN is present;
   * a partial read-back returns false and the clock keeps running.
   */
  stop(found: readonly string[], expected: number): boolean {
    if (this.t0 === undefined || this.stopped !== undefined)
      throw new Error("poc1: stop outside a running run");
    if (expected <= 0 || new Set(found.map((d) => d.toLowerCase())).size < expected)
      return false;
    if (this.spans.size !== PHASES.length - 1)
      throw new Error("poc1: stop before the earlier phases were marked");
    this.mark("queued_to_last_object");
    this.stopped = this.last;
    return true;
  }

  record(): RunRecord {
    if (this.t0 === undefined || this.stopped === undefined)
      throw new Error("poc1: the run has not stopped");
    const p = Object.fromEntries(
      PHASES.map((k) => [k, this.spans.get(k) ?? 0]),
    ) as Record<Phase, number>;
    return {
      phasesMs: p,
      reportedMs: {
        upload_to_preview: p.upload_to_preview,
        submit_to_request_visible: p.submit_to_request_visible,
        approver_signin_to_decision: p.approver_signin_to_decision,
        decision_to_last_object: p.decision_to_queued + p.queued_to_last_object,
      },
      totalMs: this.stopped - this.t0,
      workflowShareMs: p.submit_to_request_visible + p.decision_to_queued,
    };
  }
}

export interface Verdict {
  ok: boolean;
  reasons: string[];
}

const verdict = (reasons: string[]): Verdict => ({ ok: reasons.length === 0, reasons });

/** One run: under 5 minutes (Samba and dc1) and the workflow share at most 60 s (AC-09). */
export function runVerdict(r: RunRecord): Verdict {
  const bad: string[] = [];
  if (!(r.totalMs < RUN_LIMIT_MS))
    bad.push(`run took ${r.totalMs} ms, limit is under ${RUN_LIMIT_MS}`);
  if (!(r.workflowShareMs <= WORKFLOW_SHARE_LIMIT_MS))
    bad.push(`workflow share ${r.workflowShareMs} ms, limit is ${WORKFLOW_SHARE_LIMIT_MS}`);
  return verdict(bad);
}

/** Middle value of an odd-length list. */
export function median(xs: readonly number[]): number {
  if (xs.length === 0 || xs.length % 2 === 0)
    throw new Error("poc1: median needs an odd, non-empty list");
  return [...xs].sort((a, b) => a - b)[(xs.length - 1) / 2] as number;
}

/** Samba rule: exactly 3 runs, each passing runVerdict, and the median total under 3 minutes. */
export function medianOf3Verdict(runs: readonly RunRecord[]): Verdict {
  if (runs.length !== MEDIAN_RUNS)
    return verdict([`need exactly ${MEDIAN_RUNS} runs, got ${runs.length}`]);
  const bad: string[] = [];
  runs.forEach((r, i) => runVerdict(r).reasons.forEach((x) => bad.push(`run ${i + 1}: ${x}`)));
  const m = median(runs.map((r) => r.totalMs));
  if (!(m < MEDIAN_LIMIT_MS)) bad.push(`median ${m} ms, limit is under ${MEDIAN_LIMIT_MS}`);
  return verdict(bad);
}
