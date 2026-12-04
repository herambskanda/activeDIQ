// Which open `main-red` tickets stand for a red run of `main`. A ticket stands for a finding only when it lists that
// finding and can be worked: somebody is on it, it can be claimed (or waits only for work somebody is on), or it is
// finished and its fix is not yet in the commit that was tested. A blocked or backlog ticket, one waiting on work
// nobody has, and one whose fix is in the tested commit stand for nothing (2026-12-03: T-2510, parked behind a host
// fault of the week before, swallowed a new failure and nobody was assigned to it).
import { listEntities } from './store.mjs';
import { claimBlockers, indexById } from './tickets.mjs';
import { branchName } from './worktree.mjs';
import { git } from './git.mjs';

export const MAIN_RED_TAG = 'main-red';
const BEING_WORKED = ['in_progress', 'review', 'qa'];
const SUFFIX = /\s{2}\((?:\d+ times|\d+ more than the \d+ on [^)]*)\)$/;
const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const SUBTEST = /^(FAIL \S+ Test[^\s/]*)\/\S*$/;

/** A finding as tickets are compared: a Go test is one finding whichever subtest failed, and random ids do not count. */
export const findingKey = (line) => line.replace(SUFFIX, '').trim().replace(SUBTEST, '$1').replace(UUID, '<uuid>');

/** What a ticket lists: what it was raised with, or (tickets raised before that was saved) its "New findings" list. */
export function ticketFindings(ticket) {
  if (Array.isArray(ticket.meta?.findings)) return new Set(ticket.meta.findings.map(findingKey));
  const list = /^New findings:\n((?:- .*(?:\n|$))*)/m.exec(ticket.body ?? '')?.[1] ?? '';
  return new Set(list.split('\n').filter((l) => l.startsWith('- ') && l !== '- …').map((l) => findingKey(l.slice(2))));
}

async function fixPending(ctx, id, sha) {
  const head = await git(ctx.root, ['rev-parse', '--verify', '-q', `refs/heads/${branchName(id)}`]);
  if (head.code !== 0) return false;
  return (await git(ctx.root, ['merge-base', '--is-ancestor', head.stdout.trim(), sha])).code === 1;
}

/** Null when the ticket can be worked, else why not. */
async function stuck(ctx, ticket, tickets, decisions, sha) {
  if (BEING_WORKED.includes(ticket.status)) return null;
  if (ticket.status === 'done') return await fixPending(ctx, ticket.id, sha) ? null : 'its work is already in the tested commit';
  if (ticket.status !== 'ready') return `it is ${ticket.status}`;
  const blockers = claimBlockers(ticket, tickets, decisions);
  if (blockers.decisions.length) return `it waits for decision ${blockers.decisions.join(', ')}`;
  const idle = blockers.deps.filter((id) => !BEING_WORKED.includes(tickets.get(id)?.status));
  return idle.length ? `it waits for ${idle.join(', ')}, which nobody is working on` : null;
}

/**
 * @param {string[]} findings the new findings of a red run of `main` at `sha`
 * @returns {Promise<{uncovered: string[], by: string[], listedBy: Map<string, number>, stuck: {id: string, why: string}[],
 *   hopeless: boolean}>} `uncovered`: findings no workable ticket lists; `by`: the workable tickets that list the others;
 *   `stuck`: tickets that list an uncovered finding but cannot be worked; `hopeless`: every uncovered finding is
 *   already listed by two such tickets, so a third would help nobody
 */
export async function mainRedCoverage(ctx, findings, sha) {
  const all = listEntities(ctx, 'tickets');
  const tickets = indexById(all);
  const decisions = indexById(listEntities(ctx, 'decisions'));
  const covered = new Map(); // finding key -> the workable ticket that lists it
  const dead = [];
  for (const ticket of all.filter((t) => (t.tags ?? []).includes(MAIN_RED_TAG) && t.status !== 'cancelled')) {
    const listed = ticketFindings(ticket);
    if (!findings.some((f) => listed.has(findingKey(f)))) continue;
    const why = await stuck(ctx, ticket, tickets, decisions, sha);
    if (why === null) for (const key of listed) covered.set(key, ticket.id);
    else if (ticket.status !== 'done') dead.push({ id: ticket.id, why, listed });
  }
  const uncovered = findings.filter((f) => !covered.has(findingKey(f)));
  const by = [...new Set(findings.map((f) => covered.get(findingKey(f))).filter(Boolean))];
  const stuckOnes = dead.filter((d) => uncovered.some((f) => d.listed.has(findingKey(f))));
  return {
    uncovered, by,
    stuck: stuckOnes.map(({ id, why }) => ({ id, why })),
    hopeless: uncovered.length > 0 && uncovered.every((f) => stuckOnes.filter((d) => d.listed.has(findingKey(f))).length >= 2),
  };
}
