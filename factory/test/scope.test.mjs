import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startBoard } from '../board/server.mjs';
import { createMilestone } from '../lib/items.mjs';
import { createTicket } from '../lib/tickets.mjs';
import { getEntity, putEntity } from '../lib/store.mjs';
import { MATRIX_PATH, ROADMAP_PATH, buildScope, expandEpics, expandIds, moduleOfFile, parseCsv, parseRoadmap, scopeFor } from '../lib/scope.mjs';
import { git, initRepo, makeFactory, ticketInput } from './helpers.mjs';

const ROADMAP = `---
status: draft
updated: 2026-01-02
---

## M2 — Core parity — *pilot*

| Epic | Content | Main parity IDs |
|---|---|---|
| E2.1 Console | **Search** and home | ADM-001–002 |
| E2.6 Reports | Library and builder | ADM-083, 097 |
| E2.12 Platform | Installer | ADM-206; RMP-046 |

| Checkpoint | Demo the CEO judges | Epics |
|---|---|---|
| **2a Find and report** | Search and run reports | E2.1, E2.6 (library, export) |
| **2c Hybrid** | Report builder | E2.6 (builder) |
| **Exit: pilot-ready** | Everything below | E2.12, (E2.14) |

**Exit demo criteria**
1. A bulk change is undone and
   the values are restored.
2. No dead buttons.

**Pending decisions**
- none
`;

const MATRIX = 'id,module,feature,description,enhancement,importance\nADM-001,Console,Web console,"Tabs, with ""quotes""",Faster,must\nADM-083,Reports,Report library,Many,,must\n';

test('feature id and epic cells expand ranges, shared prefixes and qualifiers', () => {
  assert.deepEqual(expandIds('ADM-001–003, 007; RMP-046'), ['ADM-001', 'ADM-002', 'ADM-003', 'ADM-007', 'RMP-046']);
  assert.deepEqual(expandIds('—'), []);
  assert.deepEqual(expandEpics('E2.2–E2.4, E2.6 (library, export), MIG-14, (E2.14)'), [
    { id: 'E2.2', note: '' }, { id: 'E2.3', note: '' }, { id: 'E2.4', note: '' },
    { id: 'E2.6', note: 'library, export' }, { id: 'E2.14', note: 'conditional' },
  ]);
});

test('the matrix reader keeps commas and quotes inside a quoted cell', () => {
  assert.equal(parseCsv(MATRIX)[0].description, 'Tabs, with "quotes"');
});

test('a checkpoint milestone gets its own feature groups and a whole milestone gets the criteria', () => {
  const roadmap = parseRoadmap(ROADMAP);
  const a = scopeFor(roadmap, 'M2a');
  assert.equal(a.title, 'Find and report');
  assert.deepEqual(a.groups.map((g) => [g.id, g.note, g.alsoIn]), [['E2.1', '', []], ['E2.6', 'library, export', ['2c']]]);
  assert.deepEqual(a.criteria, []);
  const whole = scopeFor(roadmap, 'M2');
  assert.deepEqual(whole.groups.map((g) => g.id), ['E2.12']);
  assert.deepEqual(whole.criteria, ['A bulk change is undone and the values are restored.', 'No dead buttons.']);
  assert.equal(scopeFor(roadmap, 'M2z'), null);
  assert.equal(scopeFor(roadmap, 'M9'), null);
});

test('only module folders name a module; documents are ignored', () => {
  assert.deepEqual(moduleOfFile('internal/modules/reports/run.go'), { module: 'reports', side: 'backend' });
  assert.deepEqual(moduleOfFile('web/src/modules/reports/page.tsx'), { module: 'reports', side: 'web' });
  assert.deepEqual(moduleOfFile('internal/platform/db.go'), { module: null, side: 'backend' });
  assert.equal(moduleOfFile('web/src/modules/README.md'), null);
  assert.equal(moduleOfFile('factory/lib/store.mjs'), null);
});

function writeDocs(root) {
  for (const [rel, text] of [[ROADMAP_PATH, ROADMAP], [MATRIX_PATH, MATRIX]]) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  }
}

test('without the roadmap the scope says why instead of showing anything', async () => {
  const f = makeFactory();
  try {
    assert.deepEqual(await buildScope(f.ctx), { available: false, reason: `${ROADMAP_PATH} is missing` });
  } finally { f.cleanup(); }
});

test('GET /api/milestone-scope links tickets to features and never calls a done ticket merged without git', async () => {
  const f = makeFactory();
  const { server, port } = await startBoard(f.ctx, { port: 0 });
  try {
    writeDocs(f.root);
    const m = createMilestone(f.ctx, { name: 'M2a' });
    const linked = createTicket(f.ctx, ticketInput({ milestone: m.id, parity_refs: ['ADM-001'] }), 'pm');
    const loose = createTicket(f.ctx, ticketInput({ milestone: m.id }), 'pm');
    putEntity(f.ctx, 'tickets', { ...getEntity(f.ctx, 'tickets', linked.id), status: 'done' });
    const res = await fetch(`http://127.0.0.1:${port}/api/milestone-scope`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.sources.status, 'draft');
    const mine = body.milestones[m.id];
    const [first, second] = mine.groups[0].features;
    assert.deepEqual([first.id, first.name, first.aim, first.counts.total], ['ADM-001', 'Web console', 'Faster', 1]);
    assert.deepEqual([second.id, second.name, second.counts.total], ['ADM-002', null, 0]);
    assert.deepEqual(mine.unlinked.map((t) => t.id), [loose.id]);
    // The throw-away factory has no git repository yet, so nothing may count as merged.
    assert.equal(first.counts.merged, 0);

    // A done ticket stays "unmerged" while its branch is ahead of main, and counts once merged.
    initRepo(f.root);
    git(f.root, 'checkout', '-q', '-b', `factory/${linked.id}`);
    fs.mkdirSync(path.join(f.root, 'internal/modules/reports'), { recursive: true });
    fs.writeFileSync(path.join(f.root, 'internal/modules/reports/run.go'), 'package reports\n');
    git(f.root, 'add', 'internal');
    git(f.root, 'commit', '-q', '-m', 'work');
    git(f.root, 'checkout', '-q', 'main');
    const feature = async () => (await buildScope(f.ctx)).milestones[m.id].groups[0].features[0];
    assert.deepEqual([(await feature()).counts.merged, (await feature()).counts.unmerged], [0, 1]);
    git(f.root, 'merge', '-q', '--no-ff', '-m', `Merge ${linked.id}: work`, `factory/${linked.id}`);
    const merged = await feature();
    assert.equal(merged.counts.merged, 1);
    assert.deepEqual(merged.modules, [{ name: 'reports', backend: 1, web: 0, tickets: 1 }]);
  } finally {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
    f.cleanup();
  }
});
