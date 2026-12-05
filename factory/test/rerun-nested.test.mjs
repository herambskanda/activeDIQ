// A job that another job runs through a nested make is not named beside it in the re-run (2026-12-04: two lab boots at once).
import test from 'node:test';
import assert from 'node:assert/strict';
import { withoutNestedJobs } from '../lib/premerge.mjs';

const LOG = `go run ./tools/fitness/search
make: *** [tools/ci/ci.mk:114: fitness-search] Error 1
go run ./tools/fitness/profiles
make[1]: Entering directory '/x'
make[1]: *** [lab/lab.mk:115: fitness-p3] Error 1
make[1]: Leaving directory '/x'
make: *** [tools/ci/ci.mk:153: fitness-profiles] Error 1
`;

test('a target only a nested make reported is left to the job that runs it', () => {
  assert.deepEqual(withoutNestedJobs(LOG, ['fitness-search', 'fitness-p3', 'fitness-profiles']), ['fitness-search', 'fitness-profiles']);
});

test('a target the outer make reported too is kept, and a log with no make failure changes nothing', () => {
  const both = `${LOG}make: *** [lab/lab.mk:115: fitness-p3] Error 1\n`;
  assert.deepEqual(withoutNestedJobs(both, ['fitness-p3', 'fitness-profiles']), ['fitness-p3', 'fitness-profiles']);
  assert.deepEqual(withoutNestedJobs('ok\n', ['fitness-p3']), ['fitness-p3']);
});

test('under `make -C`, where every failure is nested alike, nothing is dropped', () => {
  const deep = 'make[1]: *** [a.mk:1: one] Error 1\nmake[1]: *** [a.mk:2: two] Error 1\n';
  assert.deepEqual(withoutNestedJobs(deep, ['one', 'two']), ['one', 'two']);
});
