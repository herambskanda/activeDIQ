// A check killed outright cannot take down the Samba lab it booted (lab/bin/lab-for-run.sh): the factory does it when it
// drops the scratch worktree of that run. Docker is a recorded fake.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { addDetached, dropWorktree, scratchRoot } from '../lib/premerge.mjs';
import { readRecentEvents } from '../lib/store.mjs';
import { git, initRepo, makeFactory } from './helpers.mjs';

async function scratch(f, name) {
  const dir = path.join(scratchRoot(f.ctx), name);
  await addDetached(f.ctx, dir, git(f.root, 'rev-parse', 'HEAD'));
  return dir;
}
const bootedLab = (dir) => {
  fs.mkdirSync(path.join(dir, 'lab'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'lab', '.lab.env'), 'COMPOSE_PROJECT_NAME=activediq-lab-ffffffff\n');
};
function fakeDocker(f, listed = {}) {
  const calls = [];
  f.ctx.labDocker = async (args) => {
    calls.push(args.join(' '));
    const kind = args[0] === 'ps' ? 'containers' : args[1] === 'ls' ? `${args[0]}s` : null;
    return { code: 0, out: kind ? listed[kind] ?? '' : '' };
  };
  return calls;
}

test('dropping a scratch worktree whose lab was left behind removes that lab, found by its own path', async () => {
  const f = makeFactory();
  try {
    initRepo(f.root);
    const dir = await scratch(f, 'cand-T-0001-1-abc');
    bootedLab(dir);
    // The project is the one lab/lab.mk derives from this directory, whatever the credentials file says.
    const project = `activediq-lab-${crypto.createHash('sha256').update(fs.realpathSync(dir)).digest('hex').slice(0, 8)}`;
    const calls = fakeDocker(f, { containers: 'c1\nc2\n', networks: 'n1\n', volumes: 'v1\nv2\n' });
    await dropWorktree(f.ctx, dir);
    assert.deepEqual(calls, [
      `ps -aq --filter label=com.docker.compose.project=${project}`, 'rm -f -v c1 c2',
      `network ls -q --filter label=com.docker.compose.project=${project}`, 'network rm n1',
      `volume ls -q --filter label=com.docker.compose.project=${project}`, 'volume rm -f v1 v2',
      `rmi ${project}-dc`,
    ]);
    assert.equal(fs.existsSync(dir), false);
    assert.ok(readRecentEvents(f.ctx, 20).some((e) => e.text.includes(`removed the lab ${project}`)));
  } finally { f.cleanup(); }
});

test('no lab was booted in it: Docker is not asked', async () => {
  const f = makeFactory();
  try {
    initRepo(f.root);
    const dir = await scratch(f, 'base-1');
    const calls = fakeDocker(f);
    await dropWorktree(f.ctx, dir);
    assert.deepEqual(calls, []);
    assert.equal(fs.existsSync(dir), false);
  } finally { f.cleanup(); }
});

test('Docker failing neither keeps the worktree nor fails the run', async () => {
  const f = makeFactory();
  try {
    initRepo(f.root);
    const dir = await scratch(f, 'verify-1');
    bootedLab(dir);
    f.ctx.labDocker = async () => { throw new Error('no daemon'); };
    await dropWorktree(f.ctx, dir);
    assert.equal(fs.existsSync(dir), false);
  } finally { f.cleanup(); }
});
