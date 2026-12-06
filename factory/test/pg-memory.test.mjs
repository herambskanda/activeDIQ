// `pre_merge.test_pg_in_memory`: the checks the factory runs keep their throw-away PostgreSQL in memory.
import test from 'node:test';
import assert from 'node:assert/strict';
import { gateEnv, preMergeSettings } from '../lib/premerge.mjs';

const ctx = (pm) => ({ stateDir: '/tmp/x', config: { dispatcher: { pre_merge: pm } } });

test('on: every run of a check is told to keep PostgreSQL in memory', () => {
  assert.equal(gateEnv(ctx({ test_pg_in_memory: true })).ACTIVEDIQ_TEST_PG_TMPFS, '1');
});

test('off by default, and nothing but true or false is accepted', () => {
  assert.equal(gateEnv(ctx({})).ACTIVEDIQ_TEST_PG_TMPFS, process.env.ACTIVEDIQ_TEST_PG_TMPFS);
  assert.equal(preMergeSettings({ dispatcher: {} }).test_pg_in_memory, false);
  assert.throws(() => preMergeSettings({ dispatcher: { pre_merge: { test_pg_in_memory: 'yes' } } }), /test_pg_in_memory/);
});
