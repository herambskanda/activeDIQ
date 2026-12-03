// 2026-12-02: a worker's pkill ended `fitness-profiles` inside a gate run. The re-run of the failed jobs was complete,
// but the gate kept the smaller count of the two runs and saved a truncated baseline of main, so every later candidate
// showed findings main already had. A job a signal ended counts as not run.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runPreMergeGate, extractFindings, killedJobs } from '../lib/premerge.mjs';
import { runPostMergeVerify, readKnownFindings, postMergeVerifySettings } from '../lib/postmerge.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { commitAll, git, initRepo, makeFactory } from './helpers.mjs';

const FIXTURES = path.join(import.meta.dirname, 'fixtures', 'killed-job');
const read = (n) => fs.readFileSync(path.join(FIXTURES, n), 'utf8');

function setup({ argv = ['make', '-k', 'ci'], retry = true, files = {} } = {}) {
  const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv, timeout_minutes: 5, retry_failed_jobs: retry }; } });
  initRepo(f.root);
  fs.writeFileSync(path.join(f.root, 'gate.txt'), 'fixture\n');
  for (const [file, text] of Object.entries(files)) fs.writeFileSync(path.join(f.root, file), text);
  commitAll(f.root, 'ci fixture');
  return f;
}
async function branch(f, id = 'T-9001', files = {}) {
  const wt = await ensureWorktree(f.ctx, id);
  for (const [file, text] of Object.entries(files)) fs.writeFileSync(path.join(wt.path, file), text);
  fs.writeFileSync(path.join(wt.path, `work-${id}.txt`), 'work\n');
  commitAll(wt.path, `work ${id}`);
  return { id, title: `work ${id}` };
}
const saved = (f) => {
  const dir = path.join(f.ctx.stateDir, 'premerge');
  return fs.existsSync(dir) ? fs.readdirSync(dir).filter((n) => /^baseline-.*\.json$/.test(n)).map((n) => ({ n, ...JSON.parse(fs.readFileSync(path.join(dir, n), 'utf8')) })) : [];
};
const sorted = (m) => [...m].sort(([a], [b]) => (a < b ? -1 : 1));

async function withPath(bins, body) {
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'fakebin-'));
  for (const [name, text] of Object.entries(bins)) fs.writeFileSync(path.join(bin, name), text, { mode: 0o755 });
  const old = process.env.PATH;
  process.env.PATH = `${bin}:${old}`;
  try { return await body(bin); } finally { process.env.PATH = old; fs.rmSync(bin, { recursive: true, force: true }); }
}

// ---- reading the log --------------------------------------------------------------------------

test('killedJobs names the targets a signal ended, from the real log and from every spelling', () => {
  assert.deepEqual(killedJobs(read('first.txt')), ['fitness-profiles']);
  assert.deepEqual(killedJobs(read('retry.txt')), []);
  for (const how of ['Terminated', 'Killed', 'Interrupt', 'Hangup', 'Error 137', 'Error 143', 'Killed (core dumped)']) {
    assert.deepEqual(killedJobs(`x\nmake: *** [a.mk:3: job] ${how}\n`), ['job'], how);
  }
  for (const line of ['make: *** [a.mk:3: job] Error 1', 'make: *** [a.mk:3: job] Error 2', '    make: *** [a.mk:3: job] Terminated']) {
    assert.deepEqual(killedJobs(`${line}\n`), [], line);
  }
  // A nested make's killed job marks the job of the outer make that ran it.
  assert.deepEqual(killedJobs('make[1]: *** [a.mk:3: inner] Terminated\nmake: *** [Makefile:9: outer] Error 2\nmake: *** [Makefile:11: next] Error 1\n'), ['outer']);
});

// ---- the replay -------------------------------------------------------------------------------

// A `make` that prints the two real logs (trimmed): the full run is the first log; a run of named targets prints
// those targets' blocks of the re-run log. `main`'s own run prints the complete re-run log.
const fakeMake = (rerunKilled = false) => `#!/usr/bin/env node
const fs = require('fs');
const args = process.argv.slice(2);
const read = (n) => fs.readFileSync(${JSON.stringify(FIXTURES)} + '/' + n, 'utf8');
if (args.includes('-pRrq')) {
  console.log('\\n# Files\\n\\nci: fitness-profiles ci-proof test-go\\n\\nfitness-profiles:\\n\\tx\\n\\nci-proof:\\n\\tx\\n\\ntest-go:\\n\\tx\\n\\n# files hash-table stats:');
  process.exit(1);
}
const targets = args.filter((a) => !a.startsWith('-'));
const blocks = new Map();
let block = [];
for (const line of read('retry.txt').split('\\n')) {
  block.push(line);
  const m = /^make: \\*\\*\\* \\[[^\\]]*: ([\\w-]+)\\]/.exec(line);
  if (m) { blocks.set(m[1], block.join('\\n') + '\\n'); block = []; }
}
if (targets.includes('ci')) {
  process.stdout.write(process.cwd().includes('/cand-') ? read('first.txt') : read('retry.txt') + "make: Target 'ci' not remade because of errors.\\n");
} else {
  for (const t of targets) process.stdout.write(${rerunKilled} && t === 'fitness-profiles' ? 'go run ./tools/fitness/profiles\\nmake: *** [tools/ci/ci.mk:142: fitness-profiles] Terminated\\n' : blocks.get(t));
}
process.exitCode = 2;
`;
const FAKE_GO = `#!/bin/sh\ncat ${FIXTURES}/retry-go.txt\n`;

test('replay of the two real logs: the passing run saves the complete 9-finding baseline', async () => {
  await withPath({ make: fakeMake(), go: FAKE_GO }, async () => {
    const f = setup({ argv: ['make', '-k', '-j3', '-O', 'ci'] });
    try {
      const v = await runPreMergeGate(f.ctx, await branch(f));
      assert.equal(v.status, 'pass', `${v.summary} ${v.findings.join('|')}`);
      assert.match(v.summary, /fitness-profiles.*killed by a signal/);
      const head = saved(f).find((e) => e.n.startsWith('baseline-tree-'));
      assert.deepEqual(sorted(new Map(head.findings)), sorted(extractFindings(read('retry.txt'))));
      assert.equal(head.findings.reduce((n, [, c]) => n + c, 0), 9);
    } finally { f.cleanup(); }
  });
});

test('replay: when the re-run of the killed job is killed too there is no verdict and no baseline of the candidate', async () => {
  await withPath({ make: fakeMake(true), go: FAKE_GO }, async () => {
    const f = setup({ argv: ['make', '-k', '-j3', '-O', 'ci'] });
    try {
      await assert.rejects(runPreMergeGate(f.ctx, await branch(f)), /killed by a signal.*no verdict/s);
      assert.deepEqual(saved(f).filter((e) => e.n.startsWith('baseline-tree-')), []);
    } finally { f.cleanup(); }
  });
});

// ---- with the real make -------------------------------------------------------------------------

const OLD = 'internal/a/x.go:10: P1 (ADR-0002 fitness function): old thing';
const NEW = 'internal/c/z.go:5: P1 (ADR-0002 fitness function): new thing';
// `other` fails the same way everywhere. `prof.sh` is killed on its first run where `$KILL_IN` matches the tree's
// name (every run with ALWAYS), and after that prints what is in violations.txt.
const MAKEFILE = 'ci: other prof\nother:\n\t@cat old.txt; exit 1\nprof:\n\t@sh prof.sh\n';
const prof = (where, { always = false } = {}) => `case "$PWD" in *${where}*) if ${always ? 'true' : '[ ! -e killed.marker ]'}; then touch killed.marker; kill -TERM $$; fi;; esac
if [ -s violations.txt ]; then cat violations.txt; exit 1; fi
`;
const real = (opts) => setup({ ...opts, files: { Makefile: MAKEFILE, 'old.txt': `${OLD}\n`, 'violations.txt': '', ...opts.files } });

// `prof` already fails on main for SECOND, so the first run of the candidate, with the job killed, shows nothing new.
const SECOND = OLD.replace('old', 'second');
for (const retry of [true, false]) {
  test(`a violation only the complete re-run of a killed job shows refuses the ticket (retry_failed_jobs ${retry})`, async () => {
    const f = real({ retry, files: { 'prof.sh': prof('/cand-'), 'violations.txt': `${SECOND}\n` } });
    try {
      const v = await runPreMergeGate(f.ctx, await branch(f, 'T-9001', { 'violations.txt': `${SECOND}\n${NEW}\n` }));
      assert.equal(v.status, 'blocked', v.summary);
      assert.ok(v.findings.some((l) => l.includes('new thing')), v.findings.join('|'));
      assert.ok(!v.findings.some((l) => l.includes('second thing')), v.findings.join('|'));
    } finally { f.cleanup(); }
  });
}

test('a killed job that is clean on the re-run passes, and its FAILED line is not saved', async () => {
  const f = real({ files: { 'prof.sh': prof('/cand-') } });
  try {
    const v = await runPreMergeGate(f.ctx, await branch(f));
    assert.equal(v.status, 'pass', v.summary);
    const head = saved(f).find((e) => e.n.startsWith('baseline-tree-'));
    assert.ok(!head.findings.some(([k]) => k === 'FAILED prof'), JSON.stringify(head.findings));
  } finally { f.cleanup(); }
});

test('a job killed on every candidate run gives no verdict: no refusal, no candidate baseline', async () => {
  const f = real({ files: { 'prof.sh': prof('/cand-', { always: true }) } });
  try {
    await assert.rejects(runPreMergeGate(f.ctx, await branch(f)), /killed by a signal.*no verdict/s);
    assert.deepEqual(saved(f).filter((e) => e.n.startsWith('baseline-tree-')), []);
  } finally { f.cleanup(); }
});

test('a job killed in the run on main is run again, and the saved baseline of main is complete', async () => {
  const f = real({ files: { 'prof.sh': prof('/base-'), 'violations.txt': `${OLD.replace('old', 'second')}\n` } });
  try {
    const v = await runPreMergeGate(f.ctx, await branch(f));
    assert.equal(v.status, 'pass', v.summary);
    const base = saved(f).find((e) => /^baseline-[0-9a-f]{12}-/.test(e.n));
    assert.ok(base.findings.some(([k]) => k.includes('second thing')), JSON.stringify(base.findings));
  } finally { f.cleanup(); }
});

test('a job killed on every run on main gives no verdict and saves no baseline', async () => {
  const f = real({ files: { 'prof.sh': prof('/base-', { always: true }) } });
  try {
    await assert.rejects(runPreMergeGate(f.ctx, await branch(f, 'T-9001', { 'violations.txt': `${NEW}\n` })), /killed by a signal.*no verdict/s);
    assert.deepEqual(saved(f), []);
  } finally { f.cleanup(); }
});

test('a job that was held back and is killed when run on its own is run again, and what it then shows refuses', async () => {
  // `after` waits for `other`, which fails the first time in a candidate tree and passes when the held-back job is run.
  const makefile = 'ci: other after\nother:\n\t@case "$$PWD" in */cand-*) if [ -e other.marker ]; then exit 0; fi; touch other.marker;; esac; cat old.txt; exit 1\nafter: other\n\t@sh prof.sh\n';
  const f = real({ files: { Makefile: makefile, 'prof.sh': prof('/cand-') } });
  try {
    const v = await runPreMergeGate(f.ctx, await branch(f, 'T-9001', { 'violations.txt': `${NEW}\n` }));
    assert.equal(v.status, 'blocked', v.summary);
    assert.ok(v.findings.some((l) => l.includes('new thing')), v.findings.join('|'));
  } finally { f.cleanup(); }
});

test('a make that is itself killed gives no verdict', async () => {
  const f = real({ files: { Makefile: 'ci:\n\t@case "$$PWD" in */cand-*) cat old.txt; kill -TERM $$PPID; sleep 1;; esac\n' } });
  try {
    await assert.rejects(runPreMergeGate(f.ctx, await branch(f)), /killed by a signal.*no verdict/s);
    assert.deepEqual(saved(f), []);
  } finally { f.cleanup(); }
});

test('post-merge verify does not record findings from a run with a killed job', async () => {
  const f = real({ files: { 'prof.sh': prof('/verify-') } });
  try {
    const settings = postMergeVerifySettings({ dispatcher: { post_merge_verify: { enabled: true, argv: ['make', '-k', 'ci'] } } });
    await assert.rejects(runPostMergeVerify(f.ctx, settings, git(f.root, 'rev-parse', 'HEAD').trim()), /killed by a signal/);
    assert.equal(readKnownFindings(f.ctx), null);
  } finally { f.cleanup(); }
});
