// Trains of the affected-only gate: tickets that affect the same things share a run, others get their own.
import test from 'node:test';
import assert from 'node:assert/strict';
import { formTrain, trainCap } from '../lib/affectedtrain.mjs';

// Cost: one minute of overhead and ten per distinct "area" a set of changes touches; the area `all` is the full gate.
const planFor = (changes) => {
  const areas = new Set(changes.map((c) => c.path));
  const full = areas.has('all');
  return { full, minutes: { total: full ? 100 : 1 + 10 * areas.size } };
};
const c = (id, ...areas) => ({ id, changes: areas.map((path) => ({ status: 'M', path })) });
const limits = { maxTickets: 5, maxMinutes: 25 };

test('tickets of the same area share the front ticket\'s train, others wait for their own', () => {
  const t = formTrain([c('T-1', 'a'), c('T-2', 'b'), c('T-3', 'a'), c('T-4', 'a')], planFor, limits);
  assert.deepEqual(t.ids, ['T-1', 'T-3', 'T-4']);
  assert.deepEqual(t.left.map((l) => l.id), ['T-2']);
});

test('the front ticket always goes; the train stops at its size', () => {
  assert.deepEqual(formTrain([c('T-1', 'a', 'b', 'c', 'd'), c('T-2', 'z')], planFor, limits).ids, ['T-1']);
  assert.deepEqual(formTrain([c('T-1', 'a'), c('T-2', 'a'), c('T-3', 'a')], planFor, { ...limits, maxTickets: 2 }).ids, ['T-1', 'T-2']);
});

test('no train grows past the estimated time, unless it is past it already', () => {
  assert.deepEqual(formTrain([c('T-1', 'a', 'b'), c('T-2', 'a', 'c')], planFor, { ...limits, maxMinutes: 22 }).ids, ['T-1']);
  const full = formTrain([c('T-1', 'all'), c('T-2', 'b'), c('T-3', 'c')], planFor, limits);
  assert.deepEqual(full.ids, ['T-1', 'T-2', 'T-3']);
  assert.equal(full.full, true);
});

test('a ticket that would turn a small train into the full gate waits', () => {
  assert.deepEqual(formTrain([c('T-1', 'a'), c('T-2', 'all'), c('T-3', 'a')], planFor, limits).ids, ['T-1', 'T-3']);
});

test('the largest train follows the pass rate, in smaller steps than the full gate uses', () => {
  const rate = (passed, of = 20) => Array.from({ length: of }, (_, i) => i < passed);
  assert.equal(trainCap(8, rate(18)), 8);
  assert.equal(trainCap(8, rate(13)), 4);
  assert.equal(trainCap(8, rate(5)), 2);
  assert.equal(trainCap(8, rate(3, 3)), 4);
  assert.equal(trainCap(1, rate(20)), 1);
});
