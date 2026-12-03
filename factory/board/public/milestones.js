/* Milestones tab: what each milestone covers, by feature and by module.
   Every name and sentence comes from /api/milestone-scope, which reads the roadmap, the parity
   matrix, ticket parity_refs and the files merged tickets changed. This file adds labels only. */

const REFRESH_MS = 30_000;
const STATE_CHIP = { merged: ['ok', 'merged'], unmerged: ['warn', 'done, not merged'], blocked: ['crit', 'blocked'], open: ['', 'open'] };
const FILTERS = [['all', 'All features'], ['active', 'Tickets still open'], ['merged', 'All linked tickets merged'], ['none', 'No ticket linked']];
const UNLINKED_LIMIT = 100;

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const bucket = (f) => (!f.counts.total ? 'none' : f.counts.merged === f.counts.total ? 'merged' : 'active');

export function createMilestonesView(env) {
  const { esc, mdi, reconcile } = env;
  const $ = (s) => document.querySelector(s);
  let scope = null, error = '', fetchedAt = 0, loading = false, selected = '', filter = 'all';
  const open = new Set();

  async function load() {
    if (loading) return;
    loading = true;
    try {
      scope = await env.http('/api/milestone-scope', { timeout: 60_000 });
      error = '';
    } catch (e) {
      error = e.message;
    } finally {
      fetchedAt = Date.now();
      loading = false;
    }
    if (env.visible()) draw();
  }

  /* ---------- pieces ---------- */
  function bar(c) {
    const parts = [['done', c.merged, 'merged'], ['review', c.unmerged, 'done, not merged'], ['blocked', c.blocked, 'blocked'], ['ready', c.open, 'open']].filter(([, n]) => n);
    const label = parts.map(([, n, word]) => `${n} ${word}`).join(', ') || 'no tickets';
    return `<div class="seg" role="img" aria-label="${esc(label)}">${parts.map(([cls, n, word]) => `<span class="s-${cls}" data-flex="${n}" title="${n} ${word}"></span>`).join('')}</div>`;
  }
  const legend = (c) => `<div class="seg-legend"><span><i class="s-done"></i>${c.merged} merged</span><span><i class="s-review"></i>${c.unmerged} done, not merged</span><span><i class="s-blocked"></i>${c.blocked} blocked</span><span><i class="s-ready"></i>${c.open} open</span></div>`;
  const pct = (c) => (c.total ? Math.round((c.merged / c.total) * 100) : 0);

  function progressChip(f) {
    const c = f.counts;
    if (!c.total) return '<span class="chip">no ticket linked</span>';
    if (c.merged === c.total) return `<span class="chip ok">${plural(c.total, 'ticket')} merged</span>`;
    return `<span class="chip ${c.blocked ? 'crit' : 'warn'}">${c.merged} of ${c.total} merged${c.blocked ? ` · ${c.blocked} blocked` : ''}</span>`;
  }
  function codeCell(f) {
    const chips = f.modules.slice(0, 3).map((m) => `<span class="chip" title="${plural(m.tickets, 'merged ticket')} changed this module">${esc(m.name)}</span>`);
    if (f.modules.length > 3) chips.push(`<span class="chip">+${f.modules.length - 3}</span>`);
    if (f.sides.backend) chips.push('<span class="chip owner">backend</span>');
    if (f.sides.web) chips.push('<span class="chip owner">web</span>');
    return chips.join('') || '<span class="muted">—</span>';
  }
  const ticketLine = (t, milestone) => {
    const [cls, word] = STATE_CHIP[t.state] ?? STATE_CHIP.open;
    const elsewhere = milestone && t.milestone !== milestone ? `<span class="chip owner">${esc(t.milestone ?? 'no milestone')}</span>` : '';
    return `<li><a class="chip tlink" href="${env.tkHref(t.id)}">${esc(t.id)}</a><span>${esc(t.title)}</span>${elsewhere}<span class="chip ${cls}">${word}</span></li>`;
  };
  function featureRow(f, milestone) {
    const key = `${milestone}:${f.id}`;
    return `<details data-mv="${esc(key)}"${open.has(key) ? ' open' : ''}><summary class="mv-line">
      <span class="mv-id mono">${esc(f.id)}</span>
      <span class="mv-name">${esc(f.name ?? 'Not in the parity matrix')}<small>${esc([f.area, f.importance].filter(Boolean).join(' · '))}</small></span>
      <span>${progressChip(f)}</span><span class="mv-code">${codeCell(f)}</span></summary>
      <div class="mv-more">
        ${f.aim ? `<dl><dt>activeDIQ aim</dt><dd>${esc(f.aim)}</dd></dl>` : ''}
        ${f.description ? `<dl><dt>What ADManager Plus does today</dt><dd>${esc(f.description)}</dd></dl>` : ''}
        ${f.tickets.length ? `<ul class="mv-tickets">${f.tickets.map((t) => ticketLine(t, milestone)).join('')}</ul>` : '<p class="muted">No ticket cites this feature ID. That does not prove it is unbuilt: many tickets carry no feature ID.</p>'}
      </div></details>`;
  }
  function groupCard(g, milestone) {
    const shown = g.features.filter((f) => filter === 'all' || bucket(f) === filter);
    if (filter !== 'all' && !shown.length) return '';
    const shared = g.note || g.alsoIn.length;
    const tags = [g.note ? `<span class="chip live">here: ${esc(g.note)}</span>` : '', g.alsoIn.length ? `<span class="chip">also in ${esc(g.alsoIn.join(', '))}</span>` : ''].join('');
    return `<article class="mv-group">
      <header class="mv-group-h"><div class="mv-row"><h3 class="ms-name"><span class="mono muted">${esc(g.id)}</span> ${esc(g.name)}</h3>${tags}</div>
        <p>${esc(g.content)}</p>
        ${shared && g.features.length ? '<p class="mv-note">This group is shared between checkpoints. The roadmap does not say which feature ID belongs to which, so all of its IDs are listed.</p>' : ''}
      </header>
      ${shown.length ? `<div class="mv-line mv-cols" aria-hidden="true"><span>ID</span><span>Feature · area</span><span>Linked tickets</span><span>Code on main</span></div>${shown.map((f) => featureRow(f, milestone)).join('')}` : '<div class="mv-line"><span></span><span class="muted">The roadmap lists no feature IDs for this group.</span></div>'}
    </article>`;
  }

  /* ---------- sections ---------- */
  const featureList = (m) => [...new Map(m.groups.flatMap((g) => g.features).map((f) => [f.id, f])).values()];
  const tile = (k, v, sub, cls = '') => `<div class="tile ${cls}"><span class="tile-k">${k}</span><span class="tile-v mono">${v}</span><span class="tile-s">${sub}</span></div>`;
  function headSection(record, m) {
    const s = m.scope;
    return `<section class="ms">
      <div class="ms-top"><h2 class="mv-title">${esc(record.id)} · ${esc(s?.title ?? record.name)}</h2><span class="ms-pct mono">${pct(m.counts)}<small>%</small></span></div>
      <p class="ms-goal">${mdi(s?.demo || record.goal || '')}</p>
      ${bar(m.counts)}${legend(m.counts)}
      <div class="ms-meta"><span class="chip">${esc(record.status)}</span>${record.target ? `<span class="mono">target ${esc(record.target)}</span>` : ''}<span>Merged tickets that changed backend code: ${m.sides.backend} · web code: ${m.sides.web}</span></div>
      ${s?.checkpoints?.length ? `<div class="ms-meta">${s.checkpoints.filter((c) => c.key !== 'exit').map((c) => `<a class="chip tlink" href="${env.pickHref(`M${c.key}`)}">${esc(c.key)} ${esc(c.name)}</a>`).join('')}</div>` : ''}
    </section>`;
  }
  function tileSection(m) {
    const features = featureList(m);
    const by = (k) => features.filter((f) => bucket(f) === k).length;
    return `<div class="glance mv-glance">${tile('Tickets merged', `${m.counts.merged} / ${m.counts.total}`, 'into main')}${tile('Features merged', by('merged'), 'every linked ticket merged')}${tile('Features open', by('active'), 'linked tickets not merged', by('active') ? 'hot' : '')}${tile('No ticket', by('none'), 'features with none linked')}</div>`;
  }
  function featureSection(record, m) {
    const buttons = FILTERS.map(([k, label]) => `<button class="btn sm${filter === k ? ' primary' : ''}" type="button" data-mv-filter="${k}" aria-pressed="${filter === k}">${label}</button>`).join('');
    const cards = m.groups.map((g) => groupCard(g, record.id)).join('');
    const none = m.scope ? 'No feature matches this filter.' : 'The roadmap has no section for this milestone.';
    return `<section class="sec"><header class="sec-h"><h2>Features</h2><span class="count mono">${plural(featureList(m).length, 'feature')} · ${plural(m.groups.length, 'group')}</span></header>
      ${m.groups.some((g) => g.features.length) ? `<div class="mv-filter">${buttons}</div>` : ''}
      <div class="stack">${cards || `<div class="empty quiet"><span>${none}</span></div>`}</div>
      <p class="mv-note">“Merged” describes tickets, not whether a feature is complete. A ticket counts under a feature when it cites that feature ID.</p></section>`;
  }
  function moduleSection(record, m) {
    const rows = m.modules.map((x) => `<tr><td class="mono">${esc(x.name)}</td><td class="num">${x.tickets}</td><td class="num">${x.backend}</td><td class="num">${x.web}</td><td>${x.hasScreens ? '<span class="chip ok">yes</span>' : '<span class="chip">none on main</span>'}</td></tr>`).join('');
    return `<section class="sec"><header class="sec-h"><h2>Modules changed by ${esc(record.id)}</h2><span class="count mono">${m.modules.length}</span></header>
      ${rows ? `<div class="mv-scroll"><table class="mv-table"><thead><tr><th scope="col">Module</th><th scope="col" class="num">Merged tickets</th><th scope="col" class="num">Backend</th><th scope="col" class="num">Web</th><th scope="col">Own web screens folder</th></tr></thead><tbody>${rows}</tbody></table></div>` : '<div class="empty quiet"><span>No merged ticket of this milestone has changed a product module.</span></div>'}
      <p class="mv-note">A module is a folder under internal/modules or web/src/modules. Work on shared code outside those folders is not listed here.</p></section>`;
  }
  function criteriaSection(m) {
    if (!m.scope?.criteria?.length) return '';
    return `<section class="sec"><header class="sec-h"><h2>Demo criteria for ${esc(m.scope.section)}</h2><span class="count mono">${m.scope.criteria.length}</span></header>
      <div class="card"><ol class="mv-criteria">${m.scope.criteria.map((c) => `<li>${esc(c)}</li>`).join('')}</ol></div>
      <p class="mv-note">Listed as written in the roadmap. The factory does not record which criteria have been met.</p></section>`;
  }
  function unlinkedSection(record, m) {
    if (!m.unlinked.length) return '';
    const key = `${record.id}:unlinked`;
    const order = { blocked: 0, unmerged: 1, open: 2, merged: 3 };
    const list = [...m.unlinked].sort((a, b) => order[a.state] - order[b.state] || a.id.localeCompare(b.id));
    return `<section class="sec"><details class="card mv-unlinked" data-mv="${esc(key)}"${open.has(key) ? ' open' : ''}><summary><b>${plural(list.length, 'ticket')}</b> in ${esc(record.id)} ${list.length === 1 ? 'is' : 'are'} not linked to a feature listed above</summary>
      <ul class="mv-tickets">${list.slice(0, UNLINKED_LIMIT).map((t) => ticketLine(t)).join('')}</ul>
      ${list.length > UNLINKED_LIMIT ? `<p class="mv-note">Showing ${UNLINKED_LIMIT} of ${list.length}. Blocked and unmerged tickets come first; the Board tab has them all.</p>` : ''}</details></section>`;
  }
  function sourceSection() {
    const s = scope.sources;
    return `<p class="mv-note">Sources: <a class="linkbtn" href="${env.libHref(s.roadmap)}">roadmap</a> (status ${esc(s.status ?? 'unknown')}, updated ${esc(s.updated ?? 'unknown')}) · parity matrix ${esc(s.matrix)}</p>`;
  }

  /* ---------- draw ---------- */
  const message = (text) => {
    reconcile($('#mv-pick'), []);
    reconcile($('#mv-body'), [{ key: 'msg', html: `<div class="empty quiet"><span>${esc(text)}</span></div>` }]);
  };
  function draw() {
    if (env.fixture) return message('Fixture mode has no milestone scope. Open the board without ?fixture.');
    if (!scope) return message(error ? `Can’t load the milestone scope: ${error}` : 'Reading the roadmap and merged code…');
    if (!scope.available) return message(`Milestone scope is not available: ${scope.reason}.`);
    const records = env.milestones().filter((r) => scope.milestones[r.id]);
    const record = records.find((r) => r.id === selected) ?? records.find((r) => r.id === env.activeId()) ?? records[0];
    if (!record) return message('No milestones defined yet.');
    const m = scope.milestones[record.id];
    reconcile($('#mv-pick'), records.map((r) => {
      const c = scope.milestones[r.id].counts;
      return { key: r.id, html: `<a class="mv-tab" href="${env.pickHref(r.id)}" aria-current="${r.id === record.id}"><span class="ms-top"><span class="ms-name">${esc(r.id)}</span><span class="ms-pct mono">${c.total ? `${pct(c)}<small>%</small>` : '—'}</span></span>${bar(c)}</a>` };
    }));
    reconcile($('#mv-body'), [
      ['head', headSection(record, m)], ...(featureList(m).length ? [['tiles', tileSection(m)]] : []), ['features', featureSection(record, m)], ['modules', moduleSection(record, m)],
      ['criteria', criteriaSection(m)], ['unlinked', unlinkedSection(record, m)], ['source', sourceSection()],
    ].filter(([, html]) => html).map(([key, html]) => ({ key: `${record.id}:${key}`, hash: html.replace(/ open(?=>)/g, ''), html })));
    return undefined;
  }

  $('#panel-milestones').addEventListener('click', (e) => {
    const b = e.target.closest('[data-mv-filter]');
    if (b) { filter = b.dataset.mvFilter; draw(); }
  });
  $('#panel-milestones').addEventListener('toggle', (e) => {
    const key = e.target.dataset?.mv;
    if (key) { if (e.target.open) open.add(key); else open.delete(key); }
  }, true);

  return {
    render(id) {
      if (id !== selected) { selected = id; filter = 'all'; }
      if (!env.fixture && Date.now() - fetchedAt > REFRESH_MS) load();
      draw();
    },
  };
}
