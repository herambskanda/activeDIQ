// What each milestone covers: features and modules, for the board's Milestones tab.
// Nothing here is authored by the factory code. Feature groups, checkpoints and demo criteria are
// read from the roadmap, feature names from the parity matrix, ticket links from `parity_refs`,
// and modules from the files that merged tickets changed on main. Read-only.
import fs from 'node:fs';
import path from 'node:path';
import { git } from './git.mjs';
import { listEntities } from './store.mjs';

export const ROADMAP_PATH = 'knowledge/business/scoping/roadmap-skeleton.md';
export const MATRIX_PATH = 'knowledge/business/competitive-analysis/feature-parity-matrix.csv';

/* ---------- parity matrix ---------- */
export function parseCsv(text) {
  const rows = [];
  let row = [], cell = '', quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c !== '"') cell += c;
      else if (text[i + 1] === '"') { cell += '"'; i++; } else quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(cell); cell = ''; } else if (c === '\n') { row.push(cell.replace(/\r$/, '')); rows.push(row); row = []; cell = ''; } else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  const [head = [], ...body] = rows;
  return body.filter((r) => r.length === head.length).map((r) => Object.fromEntries(head.map((h, i) => [h, r[i]])));
}

/* ---------- roadmap ---------- */
const ID_RE = /^([A-Z][A-Z0-9]*)-(\d{3})$/;

/** "ADM-001–004, 007; RMP-046" → every id; a bare number keeps the prefix before it. */
export function expandIds(cell) {
  const out = [];
  let prefix = null;
  for (const raw of cell.split(/[,;]/)) {
    const m = /^\s*(?:([A-Z][A-Z0-9]*)-)?(\d{3})(?:\s*[–-]\s*(\d{3}))?\s*$/.exec(raw);
    if (!m) continue;
    prefix = m[1] ?? prefix;
    if (!prefix) continue;
    const from = Number(m[2]), to = Number(m[3] ?? m[2]);
    for (let n = from; n <= to; n++) out.push(`${prefix}-${String(n).padStart(3, '0')}`);
  }
  return out;
}

/** Split on commas that are not inside parentheses. */
function splitList(cell) {
  const out = [];
  let depth = 0, cur = '';
  for (const c of cell) {
    if (c === '(') depth++;
    if (c === ')') depth--;
    if (c === ',' && depth === 0) { out.push(cur); cur = ''; } else cur += c;
  }
  out.push(cur);
  return out.map((s) => s.trim()).filter(Boolean);
}

/** "E2.2–E2.5, E2.13 (console security)" → [{id, note}]. "(E2.14)" is a conditional epic. */
export function expandEpics(cell) {
  const out = [];
  for (const part of splitList(cell)) {
    if (/^\(E\d+\.\d+\)$/.test(part)) { out.push({ id: part.slice(1, -1), note: 'conditional' }); continue; }
    const m = /^E(\d+)\.(\d+)(?:\s*[–-]\s*E\d+\.(\d+))?\s*(?:\((.*)\))?$/.exec(part);
    if (!m) continue;
    for (let n = Number(m[2]); n <= Number(m[3] ?? m[2]); n++) out.push({ id: `E${m[1]}.${n}`, note: m[4] ?? '' });
  }
  return out;
}

const cells = (line) => line.trim().replace(/^\||\|$/g, '').split(/(?<!\\)\|/).map((c) => c.trim());
const plain = (s) => s.replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/\*\*|`/g, '').replace(/\*/g, '');

/** Tables as {header, rows} in document order. */
function tables(lines) {
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].startsWith('|') || !/^\|[\s:|-]+\|\s*$/.test(lines[i + 1] ?? '')) continue;
    const table = { header: cells(lines[i]).map((h) => plain(h).toLowerCase()), rows: [] };
    for (i += 2; i < lines.length && lines[i].startsWith('|'); i++) table.rows.push(cells(lines[i]));
    out.push(table);
  }
  return out;
}

/** The numbered list that follows a "**… criteria**" line. */
function criteria(lines) {
  const start = lines.findIndex((l) => /^\*\*[^*]*criteria[^*]*\*\*\s*$/i.test(l));
  if (start < 0) return [];
  const out = [];
  for (const line of lines.slice(start + 1)) {
    const item = /^\d+\.\s+(.*)$/.exec(line);
    if (item) out.push(item[1]);
    else if (/^\s{2,}\S/.test(line) && out.length) out[out.length - 1] += ` ${line.trim()}`;
    else if (out.length) break;
  }
  return out.map(plain);
}

/** "## M2 — Title" sections keyed by milestone name. */
export function parseRoadmap(text) {
  const out = {};
  const parts = text.split(/^## (?=M\d+ —)/m).slice(1);
  for (const part of parts) {
    const body = part.split(/^## /m)[0];
    const lines = body.split('\n');
    const [, id, title] = /^(M\d+) — (.*)$/.exec(lines[0]) ?? [];
    if (!id) continue;
    const all = tables(lines);
    const epicTable = all.find((t) => t.header[0] === 'epic');
    const checkTable = all.find((t) => t.header[0] === 'checkpoint');
    const parityCol = epicTable?.header.findIndex((h) => h.includes('parity')) ?? -1;
    const epics = (epicTable?.rows ?? []).map((r) => {
      const [, eid, name] = /^(E\d+\.\d+)\s+(.*)$/.exec(plain(r[0])) ?? [null, plain(r[0]), ''];
      return { id: eid, name, content: plain(r[1] ?? ''), parity: parityCol >= 0 ? expandIds(r[parityCol]) : [] };
    });
    const checkpoints = (checkTable?.rows ?? []).map((r) => {
      const label = plain(r[0]);
      const m = /^(\d+[a-z])\s+(.*)$/.exec(label);
      return { key: m ? m[1] : 'exit', name: m ? m[2] : label, demo: plain(r[1] ?? ''), epics: expandEpics(plain(r[2] ?? '')) };
    });
    out[id] = { id, title: plain(title).replace(/\s*\(.*\)\s*$/, '').trim(), epics, checkpoints, criteria: criteria(lines) };
  }
  return out;
}

/**
 * Which part of the roadmap a board milestone is. "M2a" is checkpoint 2a of M2; "M2" is M2 as a
 * whole (its feature groups are the ones listed for the exit checkpoint); "M1" is the M1 section.
 */
export function scopeFor(roadmap, name) {
  const m = /^(M\d+)([a-z])?$/.exec(name);
  const section = m && roadmap[m[1]];
  if (!section) return null;
  const byId = new Map(section.epics.map((e) => [e.id, e]));
  const key = m[2] ? `${m[1].slice(1)}${m[2]}` : 'exit';
  const check = section.checkpoints.find((c) => c.key === key);
  if (m[2] && !check) return null;
  const refs = check ? check.epics : section.epics.map((e) => ({ id: e.id, note: '' }));
  const groups = refs.filter((r) => byId.has(r.id)).map((r) => ({
    ...byId.get(r.id),
    note: r.note,
    alsoIn: section.checkpoints.filter((c) => c.key !== key && c.epics.some((e) => e.id === r.id)).map((c) => (c.key === 'exit' ? 'exit' : c.key)),
  }));
  return {
    section: m[1],
    title: m[2] ? check.name : section.title,
    demo: check?.demo ?? '',
    // Demo criteria belong to the whole milestone, not to one checkpoint.
    criteria: m[2] ? [] : section.criteria,
    checkpoints: m[2] ? [] : section.checkpoints.map(({ key: k, name: n, demo }) => ({ key: k, name: n, demo })),
    groups,
  };
}

/* ---------- code on main ---------- */
let mergedCache = { key: '', files: new Map(), webModules: new Set() };

async function mainCode(ctx) {
  const main = ctx.config.dispatcher.main_branch;
  const head = await git(ctx.root, ['rev-parse', '-q', '--verify', main]);
  if (head.code !== 0) return { files: new Map(), webModules: new Set() };
  const key = `${ctx.root}@${head.stdout.trim()}`;
  if (mergedCache.key === key) return mergedCache;
  const log = await git(ctx.root, ['log', main, '--first-parent', '--diff-merges=first-parent', '--name-only', '--format=@@%s']);
  const tree = await git(ctx.root, ['ls-tree', '-d', '--name-only', main, 'web/src/modules/']);
  const files = new Map();
  let current = null;
  for (const line of (log.code === 0 ? log.stdout : '').split('\n')) {
    if (line.startsWith('@@')) current = /^@@Merge (T-\d+)/.exec(line)?.[1] ?? null;
    else if (current && line) {
      if (!files.has(current)) files.set(current, new Set());
      files.get(current).add(line);
    }
  }
  const webModules = new Set((tree.code === 0 ? tree.stdout : '').split('\n').filter(Boolean).map((d) => path.posix.basename(d)));
  mergedCache = { key, files, webModules };
  return mergedCache;
}

/** The product module a changed file belongs to, and which side it is on; null for anything else. */
export function moduleOfFile(file) {
  let m;
  if (file.endsWith('.md')) return null;
  if ((m = /^internal\/modules\/([^/]+)\//.exec(file))) return { module: m[1], side: 'backend' };
  if ((m = /^web\/src\/modules\/([^/]+)\//.exec(file))) return { module: m[1], side: 'web' };
  if (/^web\/src\//.test(file)) return { module: null, side: 'web' };
  if (/^(internal|cmd|migrations|api)\//.test(file)) return { module: null, side: 'backend' };
  return null;
}

/** Modules and sides touched by a set of merged tickets: {modules: {name: {backend, web}}, sides}. */
function touched(ids, files) {
  const modules = new Map();
  const sides = { backend: new Set(), web: new Set() };
  for (const id of ids) {
    for (const file of files.get(id) ?? []) {
      const hit = moduleOfFile(file);
      if (!hit) continue;
      sides[hit.side].add(id);
      if (!hit.module) continue;
      if (!modules.has(hit.module)) modules.set(hit.module, { backend: new Set(), web: new Set() });
      modules.get(hit.module)[hit.side].add(id);
    }
  }
  return {
    modules: [...modules].map(([name, s]) => ({ name, backend: s.backend.size, web: s.web.size, tickets: new Set([...s.backend, ...s.web]).size }))
      .sort((a, b) => b.tickets - a.tickets || a.name.localeCompare(b.name)),
    sides: { backend: sides.backend.size, web: sides.web.size },
  };
}

/* ---------- the model ---------- */
function readDoc(ctx, rel) {
  try {
    return fs.readFileSync(path.join(ctx.root, rel), 'utf8');
  } catch {
    return null;
  }
}

/**
 * @param {object} ctx
 * @returns {Promise<{available: boolean, reason?: string, sources?: object, milestones?: object}>}
 */
export async function buildScope(ctx) {
  const roadmapText = readDoc(ctx, ROADMAP_PATH);
  const matrixText = readDoc(ctx, MATRIX_PATH);
  if (!roadmapText || !matrixText) return { available: false, reason: `${roadmapText ? MATRIX_PATH : ROADMAP_PATH} is missing` };
  const roadmap = parseRoadmap(roadmapText);
  const matrix = new Map(parseCsv(matrixText).map((r) => [r.id, r]));
  const tickets = listEntities(ctx, 'tickets').filter((t) => t.status !== 'cancelled' && t.type !== 'meta');
  const code = await mainCode(ctx);
  const main = ctx.config.dispatcher.main_branch;
  const refs = await git(ctx.root, ['for-each-ref', '--no-merged', main, '--format=%(refname:short)', 'refs/heads/factory/']);
  // If git cannot say which branches are unmerged, no done ticket may be shown as merged.
  const unmerged = refs.code === 0 ? new Set(refs.stdout.split('\n').map((r) => r.trim().replace(/^factory\//, '')).filter(Boolean)) : null;
  const stateOf = (t) => {
    if (t.status !== 'done') return t.status === 'blocked' ? 'blocked' : 'open';
    return unmerged && !unmerged.has(t.id) ? 'merged' : 'unmerged';
  };
  const states = new Map(tickets.map((t) => [t.id, stateOf(t)]));
  const citing = new Map();
  for (const t of tickets) {
    for (const ref of t.parity_refs ?? []) {
      if (!citing.has(ref)) citing.set(ref, []);
      citing.get(ref).push(t);
    }
  }
  const count = (list) => {
    const c = { total: list.length, merged: 0, unmerged: 0, open: 0, blocked: 0 };
    for (const t of list) c[states.get(t.id)]++;
    return c;
  };

  const milestones = {};
  for (const m of listEntities(ctx, 'milestones')) {
    const scope = scopeFor(roadmap, m.name);
    const own = tickets.filter((t) => t.milestone === m.id);
    const inScope = new Set();
    const groups = (scope?.groups ?? []).map((g) => ({
      id: g.id, name: g.name, content: g.content, note: g.note, alsoIn: g.alsoIn,
      features: g.parity.filter((id) => ID_RE.test(id)).map((id) => {
        inScope.add(id);
        const row = matrix.get(id);
        const list = citing.get(id) ?? [];
        const code_ = touched(list.filter((t) => states.get(t.id) === 'merged').map((t) => t.id), code.files);
        return {
          id, name: row?.feature ?? null, area: row?.module ?? null, description: row?.description ?? '', aim: row?.enhancement ?? '', importance: row?.importance ?? '',
          counts: count(list),
          tickets: list.map((t) => ({ id: t.id, title: t.title, state: states.get(t.id), milestone: t.milestone ?? null })),
          modules: code_.modules, sides: code_.sides,
        };
      }),
    }));
    const unlinked = own.filter((t) => !(t.parity_refs ?? []).some((r) => inScope.has(r)));
    const ownCode = touched(own.filter((t) => states.get(t.id) === 'merged').map((t) => t.id), code.files);
    milestones[m.id] = {
      id: m.id,
      scope: scope && { section: scope.section, title: scope.title, demo: scope.demo, criteria: scope.criteria, checkpoints: scope.checkpoints },
      counts: count(own),
      groups,
      modules: ownCode.modules.map((x) => ({ ...x, hasScreens: code.webModules.has(x.name) })),
      sides: ownCode.sides,
      unlinked: unlinked.map((t) => ({ id: t.id, title: t.title, state: states.get(t.id) })),
    };
  }
  const status = /^status:\s*(.+)$/m.exec(roadmapText)?.[1]?.trim() ?? null;
  const updated = /^updated:\s*(.+)$/m.exec(roadmapText)?.[1]?.trim() ?? null;
  return { available: true, sources: { roadmap: ROADMAP_PATH, matrix: MATRIX_PATH, status, updated }, milestones };
}
