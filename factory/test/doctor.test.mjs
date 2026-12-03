import test from 'node:test';
import assert from 'node:assert/strict';
import { duplicateTopLevelKeys } from '../lib/doctor.mjs';

test('duplicate top-level keys are found, whatever their value type', () => {
  assert.deepEqual(duplicateTopLevelKeys('{"ceo": "heramb", "a": 1, "ceo": {"x": 1}}'), ['ceo']);
  assert.deepEqual(duplicateTopLevelKeys('{\n  "a": 1,\n  "b": [1, 2],\n  "a": 2,\n  "b": 3\n}'), ['a', 'b']);
  assert.deepEqual(duplicateTopLevelKeys('{"a":1,"a":2,"a":3}'), ['a'], 'reported once');
});

test('the same key at different depths, or inside strings, is not a duplicate', () => {
  assert.deepEqual(duplicateTopLevelKeys('{"a": {"a": 1}, "b": [{"a": 2}]}'), []);
  assert.deepEqual(duplicateTopLevelKeys('{"a": "\\"a\\": 1, \\"a\\": 2", "b": "{ \\"b\\": }"}'), []);
  assert.deepEqual(duplicateTopLevelKeys('{"a": "text with } and { braces", "a": 2}'), ['a'], 'braces in strings do not confuse the depth');
  assert.deepEqual(duplicateTopLevelKeys('{"a": 1, "b": {"c": 1}, "d": 2}'), []);
  assert.deepEqual(duplicateTopLevelKeys('{}'), []);
});

// ---- T-1496: a merge with no pre-merge gate log -------------------------------------------------
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ungatedMerges } from '../lib/doctor.mjs';

function gateFixture(events, logs) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'doctor-gate-'));
  const now = Date.parse('2026-11-06T12:00:00Z');
  fs.mkdirSync(path.join(root, 'events'), { recursive: true });
  fs.mkdirSync(path.join(root, 'premerge'), { recursive: true });
  fs.writeFileSync(path.join(root, 'events', '2026-11-06.jsonl'), events.map((e) => JSON.stringify({ actor: 'dispatcher', kind: 'ticket', ...e })).join('\n') + '\n');
  for (const [name, iso] of Object.entries(logs)) {
    const f = path.join(root, 'premerge', name);
    fs.writeFileSync(f, 'ok');
    fs.utimesSync(f, new Date(iso), new Date(iso));
  }
  const ctx = { stateDir: root, dir: (k) => path.join(root, k) };
  return { ctx, now };
}

test('a dispatcher merge with no gate log is reported with its commit', () => {
  const { ctx, now } = gateFixture([
    { ts: '2026-11-06T10:00:00Z', ticket: 'T-1', text: 'T-1 merged into main (abcdef12)' },
    { ts: '2026-11-06T10:05:00Z', ticket: 'T-2', text: 'T-2 merged into main (12345678)' },
  ], { 'T-2-0123456789ab-1-aa.log': '2026-11-06T10:01:00Z' });
  assert.deepEqual(ungatedMerges(ctx, now).map((m) => [m.ticket, m.commit]), [['T-1', 'abcdef12']]);
});

test('a train log, or a hand-landed marker, covers the merge; old merges and later logs do not', () => {
  const { ctx, now } = gateFixture([
    { ts: '2026-11-06T10:00:00Z', ticket: 'T-3', text: 'T-3 merged into main (aaaaaaaa)' },
    { ts: '2026-11-06T10:00:00Z', ticket: 'T-4', text: 'T-4 merged into main (bbbbbbbb)' },
    { ts: '2026-11-06T10:00:00Z', ticket: 'T-5', text: 'T-5 hand-landed on main' },
    { ts: '2026-11-06T10:00:00Z', ticket: 'T-5', text: 'T-5 merged into main (cccccccc)' },
    { ts: '2026-11-06T10:00:00Z', ticket: 'T-30', text: 'T-30 merged into main (dddddddd)' },
    { ts: '2026-11-04T10:00:00Z', ticket: 'T-9', text: 'T-9 merged into main (eeeeeeee)' },
  ], {
    'train-T-3+T-4-0123456789ab-1-aa.log': '2026-11-06T09:00:00Z',
    'T-30-0123456789ab-1-aa.log': '2026-11-06T11:00:00Z', // written after the merge: not its gate
  });
  assert.deepEqual(ungatedMerges(ctx, now).map((m) => m.ticket), ['T-30']);
});
