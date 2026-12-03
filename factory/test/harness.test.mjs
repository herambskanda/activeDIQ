// T-1286: orphaned harness containers are removed when their labelled pid is dead, and only then.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { listHarnessContainers, reapHarnessContainers } from '../lib/harness.mjs';
import { runDoctor } from '../lib/doctor.mjs';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { makeLiveFactory, useFakeClaude } from './helpers.mjs';

const FAKE_DOCKER = path.join(import.meta.dirname, 'fixtures', 'fake-docker');

/** A pid that existed and is certainly gone. */
function deadPid() {
  return spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' }).stdout * 1;
}

function withDocker(containers, body) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fake-docker-'));
  const state = path.join(dir, 'state.json');
  fs.writeFileSync(state, JSON.stringify(containers));
  const env = { ...process.env, FACTORY_DOCKER_BIN: FAKE_DOCKER, FAKE_DOCKER_STATE: state };
  const left = () => JSON.parse(fs.readFileSync(state, 'utf8')).map((c) => c.id);
  return Promise.resolve(body({ env, left, state })).finally(() => fs.rmSync(dir, { recursive: true, force: true }));
}

const fleet = () => [
  { id: 'dead1', pid: deadPid() },
  { id: 'live1', pid: process.pid },
  { id: 'dead2', pid: deadPid() },
  { id: 'nopid', pid: null },
];

test('only containers whose labelled pid is dead are removed', () => withDocker(fleet(), async ({ env, left }) => {
  const listed = await listHarnessContainers(env);
  assert.deepEqual(listed.containers.map((c) => [c.id, c.alive]), [['dead1', false], ['live1', true], ['dead2', false], ['nopid', true]]);

  const dry = await reapHarnessContainers({ env, dryRun: true });
  assert.deepEqual(dry.orphans, ['dead1', 'dead2']);
  assert.deepEqual(left(), ['dead1', 'live1', 'dead2', 'nopid'], 'a dry run removes nothing');

  const done = await reapHarnessContainers({ env });
  assert.deepEqual(done.removed, ['dead1', 'dead2']);
  assert.deepEqual(left(), ['live1', 'nopid'], 'the live owner and the unlabelled container are untouched');
}));

test('no docker on the machine: nothing to do, no error', async () => {
  const r = await reapHarnessContainers({ env: { ...process.env, FACTORY_DOCKER_BIN: '/nonexistent/docker' } });
  assert.deepEqual(r, { available: false, orphans: [], removed: [] });
});

test('doctor reports orphans as a warning, and --fix removes them', () => withDocker(fleet(), async ({ env, left }) => {
  const f = makeLiveFactory();
  const saved = { b: process.env.FACTORY_DOCKER_BIN, s: process.env.FAKE_DOCKER_STATE };
  Object.assign(process.env, { FACTORY_DOCKER_BIN: env.FACTORY_DOCKER_BIN, FAKE_DOCKER_STATE: env.FAKE_DOCKER_STATE });
  try {
    const find = (r) => r.checks.find((c) => c.name === 'harness containers');
    const report = find(await runDoctor(f.home));
    assert.equal(report.level, 'WARN');
    assert.match(report.detail, /2 orphan\(s\).*dead1 dead2.*--fix/);
    assert.equal(left().length, 4, 'plain doctor only reports');

    const fixed = find(await runDoctor(f.home, { fix: true }));
    assert.equal(fixed.level, 'PASS');
    assert.match(fixed.detail, /removed 2 of 2 orphan/);
    assert.deepEqual(left(), ['live1', 'nopid']);
    assert.equal(find(await runDoctor(f.home)).detail, 'no orphans');
  } finally {
    for (const [k, v] of [['FACTORY_DOCKER_BIN', saved.b], ['FAKE_DOCKER_STATE', saved.s]]) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
    f.cleanup();
  }
}));

test('the dispatcher removes a dead run\'s containers when it reaps the run', () => withDocker(fleet(), async ({ env, left }) => {
  const f = makeLiveFactory();
  const restore = useFakeClaude({ FACTORY_DOCKER_BIN: env.FACTORY_DOCKER_BIN, FAKE_DOCKER_STATE: env.FAKE_DOCKER_STATE });
  try {
    await new Dispatcher(f.ctx).sweepHarness();
    assert.deepEqual(left(), ['live1', 'nopid']);
  } finally { restore(); f.cleanup(); }
}));
