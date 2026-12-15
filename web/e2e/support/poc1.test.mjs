// Unit tests of poc1.ts. No lab, no browser: `node --test web/e2e/support/poc1.test.mjs`.
import assert from "node:assert/strict";
import { test } from "node:test";
import { MEDIAN_LIMIT_MS, PhaseRecorder, medianOf3Verdict, median, runVerdict } from "./poc1.ts";

const clock = (...ts) => () => ts.shift();
const dns = (n) => Array.from({ length: n }, (_, i) => `CN=u${i},OU=Poc1,DC=t`);

function run(spans) {
  // spans: five phase durations in ms; the clock ticks at start and at each mark.
  const ticks = [0];
  for (const s of spans) ticks.push(ticks.at(-1) + s);
  const r = new PhaseRecorder(clock(...ticks));
  r.start();
  for (const p of ["upload_to_preview", "submit_to_request_visible", "approver_signin_to_decision", "decision_to_queued"]) r.mark(p);
  assert.equal(r.stop(dns(20), 20), true);
  return r.record();
}

test("phase maths", () => {
  const rec = run([15_000, 20_000, 60_000, 10_000, 25_000]);
  assert.equal(rec.totalMs, 130_000);
  assert.equal(rec.reportedMs.decision_to_last_object, 35_000);
  assert.equal(rec.workflowShareMs, 30_000);
  assert.deepEqual(runVerdict(rec), { ok: true, reasons: [] });
});

test("stop waits for all expected distinct DNs", () => {
  const r = new PhaseRecorder(clock(0, 1, 2, 3, 4, 5));
  r.start();
  for (const p of ["upload_to_preview", "submit_to_request_visible", "approver_signin_to_decision", "decision_to_queued"]) r.mark(p);
  assert.equal(r.stop(dns(19), 20), false);
  const dup = [...dns(19), dns(19)[0].toUpperCase()];
  assert.equal(r.stop(dup, 20), false);
  assert.throws(() => r.record());
  assert.equal(r.stop(dns(20), 20), true);
});

test("marks must be in order and the run starts once", () => {
  const r = new PhaseRecorder(clock(0, 1, 2));
  assert.throws(() => r.mark("upload_to_preview"));
  r.start();
  assert.throws(() => r.start());
  assert.throws(() => r.mark("decision_to_queued"));
  assert.throws(() => r.stop(dns(20), 20)); // earlier phases unmarked
});

test("run verdict: 5 minute limit and the 60 s workflow share", () => {
  assert.equal(runVerdict(run([1, 1, 1, 1, 299_995])).ok, true);
  assert.equal(runVerdict(run([1, 1, 1, 1, 299_996])).ok, false); // total 300 000 is not under
  assert.equal(runVerdict(run([0, 30_000, 0, 30_000, 0])).ok, true); // share exactly 60 s
  const v = runVerdict(run([0, 30_000, 0, 30_001, 0]));
  assert.equal(v.ok, false);
  assert.match(v.reasons[0], /workflow share/);
});

test("median of 3", () => {
  assert.equal(median([5, 1, 3]), 3);
  assert.throws(() => median([1, 2]));
  const fast = run([10_000, 10_000, 10_000, 10_000, 10_000]); // 50 s
  const mid = run([30_000, 10_000, 60_000, 10_000, 60_000]); // 170 s
  const slow = run([60_000, 20_000, 90_000, 20_000, 90_000]); // 280 s, still under 5 min
  assert.equal(medianOf3Verdict([fast, mid, slow]).ok, true);
  const bad = medianOf3Verdict([mid, mid, slow].map((r) => ({ ...r, totalMs: MEDIAN_LIMIT_MS })));
  assert.equal(bad.ok, false); // the median equals the limit, which is not under it
  assert.equal(medianOf3Verdict([fast, fast]).ok, false);
  assert.equal(medianOf3Verdict([fast, fast, fast, fast]).ok, false);
  assert.equal(medianOf3Verdict([fast, fast, run([60_000, 20_000, 90_000, 20_000, 150_000])]).ok, false); // one run over 5 min
});
