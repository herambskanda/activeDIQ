---
title: Factory Runtime — Reference
date: 2026-10-02
updated: 2026-10-02
status: review
owner: heramb
---

# Factory Runtime — Reference

The runtime that makes `OPERATING-MODEL.md` real: a CLI, a dispatcher that launches headless
Claude Code workers, a file-based state store, and the Factory Board. **Zero dependencies** —
Node.js ≥ 20 standard library only (the machine has Node 26). Generic by design: nothing here is
specific to Active Directory, so the factory can be reused for other skenzeriq products.

## Quick start

```bash
factory/bin/factory up          # start board + dispatcher (detached)  → http://127.0.0.1:4747
factory/bin/factory status      # terminal summary
factory/bin/factory pause       # stop launching new work (running workers finish)
factory/bin/factory down        # stop dispatcher + board; running workers asked to hand off
factory/bin/factory restart     # reload dispatcher + board on the code on disk; workers keep running and are adopted. Waits for a gate in flight under a self-ending drain (--wait-minutes N, default 120); --force aborts it
factory/bin/factory drain       # hold all merging for a hand merge to main (--minutes N, default 30, max 120; --reason R)
factory/bin/factory undrain     # end the drain early
factory/bin/factory doctor      # validate config, state, agents, model policy; warns on orphaned harness containers
factory/bin/factory doctor --fix  # …and removes them (only those whose labelled pid is dead)
```

## Layout

```
factory/
  OPERATING-MODEL.md     the organisational model (humans read this)
  README.md              this file (runtime reference)
  config.json            runtime configuration (tracked)
  bin/factory            executable entrypoint (#!/usr/bin/env node)
  lib/                   runtime modules (store, ids, locks, flows, dispatcher, launcher, notify…)
  board/                 Factory Board: server.mjs + public/ (index.html, app.js, agents.js, milestones.js, styles.css)
  templates/             handoff.md, worker-prompt.md, digest.md, demo-script.md, decision.md
  reports/               daily digests and weekly reviews (tracked)
  demos/                 milestone demo packages (tracked; large media gitignored)
  test/                  node:test suites  →  node --test factory/test/
  state/                 RUNTIME DATABASE — gitignored
  handoffs/              RUNTIME — gitignored
```

## Locating FACTORY_HOME

Every command resolves the factory home in this order:

1. `$FACTORY_HOME` if set (the dispatcher sets it for every worker);
2. otherwise the main checkout of the git repository, found with
   `git rev-parse --path-format=absolute --git-common-dir` → its parent directory → `factory/`;
3. otherwise the `factory/` directory that contains the running `bin/factory`.

This is what lets a worker running inside a git worktree write to the one shared state store
in the main checkout.

## State store (`factory/state/`)

One JSON file per entity, written atomically (write `*.tmp` then `rename`). IDs come from
`state/counters.json`, guarded by a `mkdir`-based lock (`state/.lock/`, stale after 10 s).
Timestamps are ISO-8601 UTC strings.

```
state/
  counters.json                      {"T":12,"D":3,"A":1,"F":0,"E":4,"R":57}
  control.json                       {"paused":false,"reason":null,"by":null,"ts":"…"}
  dispatcher.json                    {"pid":123,"started":"…","heartbeat":"…","code_sha":"<main commit loaded>","active":["R-…"],"last_action":"…","backoff_until":null,"runs_today":{"date":"2026-10-02","count":7}}
  board.json                         {"pid":124,"port":4747,"started":"…"}
  tickets/T-0001.json
  epics/E-001.json
  milestones/M1.json
  decisions/D-0001.json
  actions/A-0001.json                CEO action items
  feedback/F-0001.json
  runs/R-20261002-153012-ab12.json   one per worker session
  runs/R-…​.log                      raw stream-json from the worker
  sessions/<session_id>.json         live context usage of any Claude session (written by hooks)
  events/2026-10-02.jsonl            activity feed, one JSON object per line
```

### Ticket — `tickets/T-0001.json`

```json
{
  "id": "T-0001",
  "title": "Safe LDAP filter builder",
  "type": "build",
  "status": "backlog",
  "priority": "P1",
  "owner": "directory-engineer",
  "epic": "E-002",
  "milestone": "M1",
  "depends_on": ["T-0000"],
  "decisions": ["D-0002"],
  "tags": ["security-sensitive"],
  "parity_refs": ["ADM-014"],
  "summary": "One paragraph: the outcome, in plain words.",
  "body": "Markdown: context, scope, approach notes, links.",
  "acceptance": ["Given … when … then …"],
  "links": {"spec": "knowledge/product/specs/…", "branch": null, "worktree": null},
  "effort_override": null,
  "attempts": 0,
  "stage_role": null,
  "handoff": {"pending": false, "latest": null},
  "result": null,
  "notes": [{"ts": "…", "by": "directory-engineer", "text": "…"}],
  "history": [{"ts": "…", "by": "project-manager", "from": null, "to": "backlog", "note": "created"}],
  "created": "…",
  "updated": "…"
}
```

- `type` ∈ `build bug test chore ops spec design docs video research proposal decision-prep spike meta`
- `status` ∈ `backlog ready in_progress review qa done blocked cancelled`
- `priority` ∈ `P0 P1 P2 P3`
- `stage_role` — the agent working the current stage (owner, reviewer or QA); set by the dispatcher.
- `notes` and `history` are append-only.

### Flows (`config.json → flows`)

Each ticket type maps to an ordered list of stages. `advance` moves to the next stage; `reject`
returns to `in_progress` (with the reason as a note and `attempts` unchanged).

```json
"flows": {
  "build":  [["in_progress","$owner"],["review","code-reviewer","+security-architect:security-sensitive"],["qa","qa-verifier"],["done",null]],
  "bug":    "build",
  "test":   [["in_progress","$owner"],["review","code-reviewer"],["done",null]],
  "chore":  "test", "ops": "test",
  "spec":   [["in_progress","$owner"],["review","solution-architect"],["done",null]],
  "design": [["in_progress","$owner"],["review","product-manager"],["done",null]],
  "docs":   "design", "video": "design",
  "research": [["in_progress","$owner"],["review","factory-director"],["done",null]],
  "proposal": "research", "decision-prep": "research", "spike": "research",
  "meta":   [["in_progress","$owner"],["done",null]]
}
```

A string value aliases another flow. A third element `"+<role>:<tag>"` adds a second sequential
reviewer for that stage when the ticket carries `<tag>`.

`ready → in_progress` happens when the dispatcher claims the ticket. A ticket whose `owner` equals the stage reviewer gets `factory-director` as reviewer instead.

### Decision — `decisions/D-0001.json`

```json
{
  "id": "D-0001",
  "kind": "directional",
  "title": "Deployment model for v1",
  "question": "Where should activeDIQ v1 run?",
  "context": "Markdown, ≤150 words.",
  "options": [{"id": "a", "label": "Self-hosted first", "summary": "…", "pros": ["…"], "cons": ["…"], "preview": null}],
  "multi": false,
  "recommendation": "a",
  "rationale": "…",
  "default_option": null,
  "default_at": null,
  "blocks": ["T-0004"],
  "status": "pending",
  "answer": null,
  "applied": false,
  "created_by": "factory-director",
  "created": "…",
  "updated": "…"
}
```

- `kind` ∈ `directional advisory notice`
- `status` ∈ `pending answered defaulted withdrawn vetoed acknowledged`
- `answer` = `{"options": ["a"], "note": "…", "ts": "…", "via": "board|cli"}`
- `preview` = repo-relative path (served by the board) or URL.
- advisory → `default_option` + `default_at` required; the dispatcher applies the default when due.
- notice → the factory already decided; the CEO can `acknowledge` or `veto` (veto creates feedback).

### Action item — `actions/A-0001.json`
`{"id","title","detail","why","status":"open|done|dismissed","created_by","created","updated","done_note"}`

### Feedback — `feedback/F-0001.json`
`{"id","target":"demo:M1|ticket:T-0001|doc:<path>|decision:D-0001|general","text","sentiment":"love|ok|change|null","status":"new|triaged|done","triage_note","tickets":[],"created","updated"}`

### Epic / Milestone
- `epics/E-001.json`: `{"id","title","goal","milestone","status":"planned|active|done","parity_refs":[],"created","updated"}`
- `milestones/M1.json`: `{"id","name","goal","status":"planned|active|demo-ready|accepted|rejected","target":null,"demo":{"script":null,"video":null,"url":null},"created","updated"}`

### Run — `runs/R-….json`
```json
{"id","ticket","stage","role","model","effort","pid","session_id","worktree",
 "status":"running|done|failed|handoff|killed","started","ended","exit_code",
 "context_tokens":0,"peak_context_tokens":0,"cost_usd":0,"num_turns":0,
 "result_line":null,"last_activity":null,"log":"state/runs/R-….log"}
```

### Event — `events/YYYY-MM-DD.jsonl`
`{"ts","actor","kind","ticket":null,"run":null,"text"}` — `kind` ∈ `ticket decision action feedback run dispatcher session tool memory ceo system`.

## CLI (`factory/bin/factory`)

Every mutating command appends an event. `--json` prints machine-readable output. Errors exit 1
with a one-line message; usage errors exit 2.

```
up | down | status [--json] | pause [--reason …] | resume | doctor [--fix]
board [--port N]                     run the board in the foreground
run [--once] [--dry-run]             run the dispatcher in the foreground
predone ID                           run the pre-done check on a ticket's branch without advancing it
premerge ID [-- CMD ARGS…]           dry-run the pre-merge gate on a ticket's branch (changes nothing; CMD overrides pre_merge.argv)

ticket new --title T --type TYPE --owner ROLE [--priority P2] [--epic E] [--milestone M]
           [--depends T-1,T-2] [--decisions D-1] [--tags a,b] [--parity ADM-1,ADM-2]
           [--summary S] [--body-file F] [--ac "…"]... [--status backlog|ready]
ticket list [--status S] [--owner R] [--epic E] [--json]
ticket show ID [--json]
ticket ready ID                      backlog → ready (checks Definition of Ready fields)
ticket note ID --by ROLE "text"
ticket claim ID --by ROLE [--note N]   ready → in_progress for a hand-run ticket; same blockers as the dispatcher's claim; makes no worktree or branch, launches nothing
ticket advance ID --by ROLE --note "what was done"
ticket reject ID --by ROLE --note "what must change"
ticket block ID --by ROLE --note "why"     |  ticket unblock ID --by ROLE --note "…" [--to-ready]
ticket cancel ID --by ROLE --note "why"
ticket set ID field=value …          priority, owner, epic, milestone, effort_override, tags, depends_on

decision new --kind K --title T --question Q [--context-file F] --option "a|Label|summary" …
             [--recommend a] [--rationale R] [--default a --default-in 72h] [--blocks T-1,T-2] [--multi] [--by ROLE]
decision list [--status pending] [--json]   |   decision show ID
decision answer ID --option a[,b] [--note "…"] [--via cli|board]
decision applied ID --by ROLE        mark the answer as propagated (memory, tickets)
decision withdraw ID --by ROLE --note "…"

action new --title T --detail D --why W [--by ROLE]  |  action list  |  action done ID [--note]
feedback new --target X --text T [--sentiment s]      |  feedback list  |  feedback triage ID --note N [--tickets T-1]
epic new|list|show  ·  milestone new|list|show|set ID status=…
epic set ID field=value … [--by ROLE]  title, goal, milestone, parity_refs=A,B (replace),
                                     parity_refs+=C (add), parity_refs-=A (remove)
handoff new ID --by ROLE             create factory/handoffs/<ID>/<ts>.md from the template; print path; set handoff.pending
handoff latest ID                    print the latest handoff path for a ticket (or session id)
event --actor A --kind K [--ticket T] "text"
deferrals watch                      run the ADR-0002 deferral expiry watch now (see "Deferral expiry watch")
security poll [--repo O/N]           open an embargoed security-architect ticket per new private advisory
                                     (needs the security-manager role; fails loudly otherwise; config `security_intake`;
                                     runbook security-advisory-poll.md)
digest                               print today's machine summary (for project-manager to narrate)
```

Rules the CLI enforces:
- Only legal transitions per the flow; `advance` on the last stage sets `done`.
- `ticket unblock --to-ready` (T-1400) puts a blocked ticket in `ready` with no stage role and a fresh retry budget, for a block whose only cause is a dependency that is `done` but not on main; the claim check (T-1266) holds it until the merge. Plain `unblock` restores `blocked_from`.
- `ticket ready` refuses unless title, owner, acceptance (≥1) and summary are present.
- A ticket listing an unanswered decision cannot be claimed.
- `epic set` validates every assignment (parity refs look like `ADM-045`; milestones exist; `-=` only
  removes refs the epic has) before writing anything, and its event names the actor and the change
  (`+ADM-045`, old → new).
- `decision new` refuses a 4th open `directional`/`advisory` decision (`ceo.max_open_decisions`)
  unless `--force`; it fires a macOS notification when `ceo.notify.macos` is true.
- Answering a decision unblocks nothing directly: the next dispatcher tick sees
  `answered && !applied` and launches `factory-director` triage.

## Dispatcher (`factory run`)

Deterministic loop; never calls a model itself. Every `dispatcher.tick_seconds` (20 s):

1. Write the heartbeat to `state/dispatcher.json`.
2. **Reap** finished child processes: parse the last `result` line of the run log (cost, turns,
   session id, `is_error`, the `RESULT:` line in `result`); finalise the run record; then:
   - ticket moved forward / blocked / done → fine;
   - ticket `handoff.pending` → leave it for a continuation;
   - nothing changed → `attempts += 1`; at `max_retries` (2) apply the escalation ladder
     (`effort_override` one step up the configured ladder, if there is one → reassign to
     `principal-engineer`) → then `blocked`. With the current policy every ladder tops out at `high`,
     so a stuck Sonnet stage goes straight to `principal-engineer`.
   - a usage-limit or rate-limit error → set `backoff_until` (15 min), do not count an attempt.
   - an API connectivity error (DNS, reset, timeout) → short back-off, no attempt, no escalation; 3 in a row → longer pause + one `api unreachable` event.
3. **Defaults**: advisory decisions past `default_at` → `status: defaulted`, answer = default.
4. If `control.paused`, `backoff_until` in the future, or `runs_today ≥ daily_run_cap` → stop here.
5. **Fill free slots** (`max_parallel` − running), one candidate per slot, in this order:
   1. tickets in `review` / `qa` without a running session;
   2. `in_progress` tickets with `handoff.pending` (continuation);
   3. `ready` tickets — highest priority, then oldest — whose `depends_on` are all `done` and whose
      `decisions` are all answered/defaulted;
   4. a `meta` triage ticket for `factory-director` when there are decisions `answered && !applied`,
      feedback with `status: new`, or `blocked` tickets not triaged in the last 6 h (auto-created,
      never more than one open triage ticket);
   5. a `meta` grooming ticket for `project-manager` when fewer than `grooming_min_ready` tickets
      are `ready` and the backlog is not empty (cooldown `grooming_cooldown_minutes`);
   6. a `meta` digest ticket for `project-manager` once per day after `digest_hour_local`.
6. **Launch** a worker for each candidate (below), record the run, append an event.

### Worker launch

```bash
claude -p "<rendered templates/worker-prompt.md>" \
  --agent <stage_role> \
  [--effort <effort_override>]            # only when escalated
  --output-format stream-json --verbose \
  --permission-mode <dispatcher.permission_mode>  --permission-prompts none \
  --autocompact <context.budget_tokens> \
  --strict-mcp-config [--mcp-config <role-specific json>] \
  --name "<ticket id> · <stage_role>"
```

- `cwd` = the ticket worktree for code-bearing types (`build bug test chore ops`) when
  `dispatcher.isolation` is `worktree`; otherwise the main checkout.
- `env` adds `FACTORY_HOME`, `FACTORY_TICKET`, `FACTORY_RUN_ID`, `FACTORY_ROLE`,
  `FACTORY_CONTEXT_BUDGET`.
- stdout → `state/runs/<id>.log`; the dispatcher tails it for `assistant` messages and records
  `context_tokens = input + cache_creation + cache_read` of the latest one, `peak_context_tokens`,
  and `last_activity` (the latest tool name + short input summary). The board shows these live.
- Hard wall-clock limit per run: `dispatcher.run_timeout_minutes` (90). On timeout: SIGTERM,
  then SIGKILL after 30 s; status `killed`.
- Workers are launched `detached`, each leading its own process group, and every signal (timeout,
  no-progress, shutdown) goes to the **whole group** (`lib/procgroup.mjs`, shared with the pre-merge
  gate), so a `go test`/`make` the worker started dies with it (T-1286). When a run is reaped the
  group is SIGKILLed once more (a worker that exited alone cannot leave a descendant), and harness
  containers whose `activediq.harness.pid` label names a dead pid are removed (`lib/harness.mjs`;
  also at dispatcher start and every 5 minutes). Runs recorded before T-1286 are not group leaders
  and are signalled by pid only.
- Model and effort come from the agent definition; the dispatcher validates them against
  `models.allowed` before launching and refuses violations.

### Worktrees and merging

- Branch `factory/<ticket-id>`, worktree at `<dispatcher.worktree_root>/<ticket-id>`, created from
  `main` on first claim and reused for every later stage of the same ticket.
- A ticket tagged `embargoed` is never merged (security-disclosure runbook §6, public repo): the dispatcher records `links.held` + one event and the board shows "merge held"; removing the tag merges it on the next pass.
- **Pre-merge gate** (`dispatcher.pre_merge`, T-0941): before it merges, the dispatcher builds
  `main` + the branch in a scratch worktree and runs `pre_merge.argv` (`make -k -j2 -O ci` since 2026-11-18: the quick and slow halves run side by side, output kept together per target, same 60 commands as `make -k ci`; set `["make","-k","ci"]` to go back). Green merges.
  Red while `main` is green is refused. Red while `main` is also red is refused only if the result
  has a finding `main` does not (multiset of check-and-message keys, line numbers removed; a newly
  red make target counts). **The baseline (T-1378)** is not run per `main` commit: the gate reuses a
  cached run on the same tree, or on a tree that differs only in files under `pre_merge.baseline_reuse_roots`
  (default `knowledge`, `.claude`, `factory`, `garage`) that no gate file mentions as a path (computed from the
  tree by `readSurface`, never listed by hand; the gate summary says `baseline: reused the cached run …`);
  a gate that passes caches its merge-result run as the baseline of the next `main` (details under "Re-run before
  refusing" and "A red run passes only when every job ran" below); a fresh baseline that
  times out falls back to the nearest cached run, which may clear a merge result but never refuse one
  (otherwise the gate cannot judge and retries). A refused ticket is reopened for its
  owner with the findings and log paths (`state/premerge/`), **up to `pre_merge.max_gate_failures`
  times in a row (default 2, T-xxxx)**: the dispatcher counts consecutive refusals on `ticket.gate_failures`
  (untouched by the normal per-stage `attempts`/`max_retries` reset, so it survives a reopen); on the
  `max_gate_failures`th refusal it does not reopen the ticket again — it holds it `blocked` and opens a
  `directional` CEO decision (`retry` / `escalate` / `cancel`) naming the ticket and the findings, so a
  ticket can never bounce through the gate forever unseen. `ticket unblock [--to-ready]` on the decision's
  resolution gives it a fresh `gate_failures` budget. P7 branch-name findings come from the repo's refs, not the candidate, so they never count as new unless the branch is the candidate's own (T-1422). Every run gets its own scratch tree and
  log, named with a per-run tag, so a dry run never touches the dispatcher's run. A run whose tree
  was removed or replaced while it ran is not a verdict and is not cached (T-0696). A gate that cannot judge (timeout,
  worktree error, vanished tree) merges nothing and retries after 10 minutes, longer when it keeps happening (see "No verdict, again and again" below; every member of the train). Finished tickets go through the
  gate in the background, taken in **queue order** (T-1296, `lib/mergequeue.mjs`): first the done
  tickets that a `blocked` or `ready` ticket lists in `depends_on`, then by priority (P0 first), then
  the earliest time the ticket reached `done`, then ticket ID. **Merge train (T-1297):** one gate run
  judges up to `pre_merge.train_size` (default 4; 1 = one ticket per run) tickets from the front of that
  queue together: they are merged one after another onto `main` in the scratch worktree and the numbering
  check and `make -k ci` run once on the combined result. Green merges each in queue order into `main`
  with its own `git merge --no-ff` commit, with the same events and cleanup as a single merge. Refused
  (a finding `main` lacks, a numbering clash, a green `main` gone red): the train is split in halves, the
  first half is gated and merged, then the second is gated on the new `main`, down to a single ticket,
  so only the ticket that adds the finding is reopened with it and the others merge (about 2·log2(N)
  extra runs in the worst case). A member that conflicts in text with an earlier member of the train is
  left out, stays `done` and waits for the next train (it is not reopened; if it then conflicts with
  `main` itself it is reopened as before). Embargo hold and the could-not-judge retry apply per ticket.
  The gate judges exactly what it judged before; only how many tickets share a run changed. The dispatcher records the gate in flight in `state/dispatcher.json`
  (`merge_gate: {ticket, tickets, started_at}`, cleared on finish and on dispatcher start). Before the full run a cheap `pre_merge.numbering` check (the migration-number
  test, T-1067) runs on the same merge result and refuses with the free number to renumber to. When it fails
  but the branch adds no clashing file, the gate runs the same check on `main` alone (once per main commit):
  `main` red too → `main` is broken (a duplicate or gap that landed without the gate), so the ticket is
  **held** — left `done`, not reopened, no `gate_failures` strike — and not gated again until `main` moves,
  with one pending `notice` decision while `main` stays broken; `main` green → the branch broke the
  numbering itself (a deleted or renamed migration), so it is reopened and counts as a strike. `factory premerge ID [-- CMD…]` is the dry run. Details:
  `knowledge/development/standards/ci-gates.md`. When the gate had to renumber, the dispatcher merges first and commits the
  renumber second, so in between `main` holds one number twice. It holds one merge lock over a group's merges and that commit,
  and the post-merge check, the gate, the pre-screen and the creation of a ticket worktree wait for the lock before they
  read `main` (merge plan 5.10). A dispatcher stopped between the two commits would still leave the duplicate on `main`.
- When a code-bearing ticket reaches `done` (and passes the gate), the dispatcher merges with
  `git merge --no-ff factory/<id>` in the main checkout. On conflict: `git merge --abort`, the
  ticket returns to `in_progress` with a note, owner unchanged. On success: remove the worktree,
  delete the branch, append an event.
- **Nothing is stranded at `done` (T-0986).** The merge is not limited to code-bearing types: on
  every pass the dispatcher also merges any `done` ticket of another type (spec, docs, research…)
  whose `factory/<id>` branch has commits ahead of `main`, with the same `--no-ff` merge, embargo
  hold and cleanup. A conflict reopens the ticket for its owner with a note naming the branch (and,
  for a type that works in the main checkout, how to resolve it in a temporary worktree). A `done`
  ticket with no branch, or a branch with nothing ahead of `main`, is left as it is.
- **A dependency is met only when its work is on `main` (T-1266).** `done` comes before the merge
  (the gate takes one ticket at a time, and an embargoed ticket is held), so a ready ticket whose
  dependency is `done` but whose `factory/<id>` branch has commits not on `main` is not claimed:
  a dependent started now would merge a `main` without the fix and hit the same wall. The
  dispatcher asks git (`rev-list main..factory/<dep>`, only for the done dependencies of ready
  tickets) on every fill and again in `claimTicket`; the board shows the ticket as "waiting on merge
  of T-…" (`waiting_on_merge` in the ticket summary, a card tag and a drawer section). A `done`
  dependency with no branch, or a branch with nothing ahead of `main`, is met as before. The
  pre-merge gate itself is untouched. Test: `factory/test/dep-merge.test.mjs`.
- If the repository has no commits, or `isolation` is `none`, workers run in the main checkout and
  `max_parallel` is forced to 1 for code-bearing types.
  **Leftovers of a run.** A check takes down the lab it booted (`lab/bin/lab-for-run.sh`); when a scratch worktree is
  dropped and a lab of it is still there (a run killed outright), `lib/scratchlab.mjs` removes its containers, network,
  volumes and image tag by the compose project derived from that directory. `host p6` removes its own networks when told
  to stop, and the next run removes those of runs that were killed outright. A scratch worktree abandoned by a dead
  dispatcher is not dropped, so its lab stays until removed by hand.
  **Gate headroom (T-1617):** while a gate run is in flight (`merge_gates` in dispatcher state, one per gate lane) the dispatcher
  holds `pre_merge.reserved_slots` (default 2) of the `max_parallel` worker slots back (`workerSlots` in
  `lib/candidates.mjs`; always at least one remains), so raising `max_parallel` never starves the gate's
  `make ci`. Running workers are not stopped; only new launches wait. `0` turns the reservation off.

### Pre-done check (`lib/predone.mjs`, `dispatcher.pre_done`)

A refusal at the merge gate arrives hours or days after the worker has gone. So `ticket advance` into
`done` (and, with `on_leaving_implement`, out of `in_progress`) first makes the factory itself merge
`factory/<id>` with the current main branch in a scratch worktree (`<worktree_root>/.predone/`),
renumbering colliding migrations as the gate does, and run every entry of `checks` whose `paths` the
merge result changes (`dir/`, `*.ext` or a file name; a Makefile, `*.mk` or `tools/ci/` change
selects all), `parallel` at a time (checks naming the same `lock` never together; checks with a `fix`
first and alone). The caller waits and sees one of three outcomes:

- **pass** (exit 0): the ticket advances.
- **fail** (exit 1): a conflict with main (named files, no check is run), or a finding main does not
  show. The ticket stays where it is; the output is also a `factory` note on the ticket.
- **incomplete** (exit 3): a check passed its `minutes`, the call passed `budget_minutes`, no slot
  was free (`max_concurrent` calls run at once, across all workers), a signal ended a job, or the log
  matches one of `infra_patterns`. Never a pass and never a strike: a run that ends because of it
  costs no attempt, `free_incomplete_runs` times per branch commit, then the ticket is blocked.
  Checks that passed are not repeated, and for `resume_minutes` the same main commit is used.

A red check is compared with the same check on main (cached by tree for 6 h), so a red main is not
sent back to a worker. `confirm: true` runs a failing check once more and keeps only what shows
twice. With `auto_fix`, a check with a `fix` command (a generator) has it run on the merge result;
if it changed only the `fix.paths` and the check then passes, the factory commits that to the ticket
branch (a merge of main when main had moved, then the regeneration) by fast-forwarding the ticket
worktree, which git refuses over uncommitted work. The gate judges that commit like any other, so
its exact-tree rule is unchanged.

The check does not replace the gate: it runs no package tests, and main moves while
a ticket waits. It runs beside the affected-only gate unchanged; its jobs use the workers' PostgreSQL
test slots, never the gate's. `ticket advance` started in a worktree is handed to `$FACTORY_HOME/bin/factory`, so
the main checkout's code runs (a branch cut before this existed has no hand-over until it merges
main). `ticket unblock` back to `done` is not checked. Logs and state: `state/predone/`.
Without advancing: `factory predone <id>` (it records the outcome and, with `auto_fix`, still
commits a regeneration). Off: `dispatcher.pre_done.enabled: false`. Test: `factory/test/predone.test.mjs`.

### Admission check (`pre_merge.admission`)

A finished code ticket joins a merge train only after a few pre-done checks passed on its branch merged with
current `main`. It covers tickets finished before the pre-done check existed or long before `main` reached its
present state: on 2026-12-03 one that no longer compiled cost a train of eight its run. Code:
`lib/admission.mjs` (the pre-done machinery with state, slots and scratch worktrees of its own under
`state/admission/` and `<worktree_root>/.admission/`); test: `test/admission.test.mjs`.

| Matter | Rule (live values) |
| --- | --- |
| what runs | the `checks` named from `pre_done.checks` (`gen-check`, `gen-modules-check`, `lint-go`, `lab-test-windows-unit`, `fitness-safeprim`, `fitness-modules`, `fitness-operation`, `fitness-small`) that the merge result's changed paths select, one after another, at `nice` 15; a red check is compared with `main`; nothing is committed |
| how much | `parallel` 2 tickets at once, down the line until `lookahead` 16 are admitted or being checked, `budget_minutes` 25 each; also during a gate run, a full run of `main` and a drain |
| verdict | holds for that branch commit for `max_age_hours` 12, while `main` changes none of the ticket's files, their directories or a build file; a pre-done pass of the same commit counts; a pass made before a check was added to the list is made again |
| refused | sent back to the owner with the findings, no strike, at most `reopen.per_hour` 4 and `max_open` 6 at once; others stay `done`, in no train |
| no verdict | retried `retries` 2 times, `retry_minutes` 30 apart, then the ticket may go to the gate alone |
| the gate | `gate-first` tickets go without a check; an idle gate with fewer than `fill` 8 admitted waits up to `fill_wait_minutes` 10 while checks run |

Limit: a verdict is not voided by a change elsewhere in `main` (a new caller of something the ticket changed,
landed after its check); the merge gate still judges every train. Off: `admission: null`.

### Affected-only gate (`pre_merge.affected_only`, ADR-0012 amendment A1)

Owner decision 2026-12-02: before merging, test what the change affects; run the full suite on `main` in the background. **This replaces, wherever this file says a merge passes the whole gate command, that it passes the part of it the change can affect.** Live: `affected_only {train_minutes: 55, max_tickets: 8}`.

**What runs.** `lib/affected.mjs` reads the exact merge tree (`go list`, `make -p`, the sources) and the diff against the `main` under it. `factory/bin/affected-plan [--repo DIR] [--base REV]` prints the choice and why; `factory/bin/affected-gate.sh` runs it by hand.

| Part | Chosen |
| --- | --- |
| Go tests | packages whose built code changed and everything importing them; for a `_test.go` or testdata change only that package; plus tests elsewhere that read a changed file (`lib/goinputs.mjs`: path literals, root finding, repository walks, `go`/`git` subprocesses), one test at a time where the source allows; plus reads recorded by the full run of `main` (`state/affected-reads.json`) |
| Rule checks, lint, proofs, web steps | the rules in `JOBS` (what each reads, plus the paths its own source names). A job of `make ci` without a rule always runs; `secrets-scan` and `fitness-merge-order` always run |
| Bound tests inside `fitness-search`, `-reports`, `-keys`, `-fleet-ca-scope` | `-static-only` when none of the packages they live in can have changed |
| Everything | `go.mod`, `go.sum`, a Makefile or `*.mk`, `tools/ci/`, `.gitattributes`, a path of no known class, a file under `cmd/` or `internal/` nothing accounts for, a planning error |

The result is an ordinary `make` command with the package lists as variables, so findings, the re-run of failed jobs, killed and hung jobs, and held-back jobs work as before. When it is red, `main` is judged by a saved full run of its tree if there is one, otherwise by a run of **only the failed jobs and failed tests** on `main`. What a partial run saves is keyed by its own command and marked `partial`; `completeBaselineFor` never returns it. Each gate leaves `<log>.plan.json`. The pre-screen and the train check pass their own command and are not cut down.

**Trains.** `lib/affectedtrain.mjs`: the front ticket always goes; another joins only when it adds at most 3 minutes or half of what a gate of its own would take, up to `max_tickets` (half of it while under 85 % of the last 20 verdicts passed, 2 under 60 %) and an estimate of `train_minutes`. Times come from `factory/affected-timings.json` (`bin/affected-timings <log dir>` rewrites the package times).

**PostgreSQL test slots.** The gate, affected-only or full, uses the pool `gate` (12, `ACTIVEDIQ_GATE_PG_MAX`). With `beside_gate: true` a full run of `main` beside it uses the pool `main` (6, `ACTIVEDIQ_MAIN_PG_MAX`), so the gate never queues behind it; taking turns (live), it is alone and uses the pool `gate`. Pre-screens and the pre-done check share the workers' unnamed pool. With `pre_merge.test_pg_in_memory: true` (live) every check the factory runs keeps those databases in memory, a tmpfs of at most 2 GB each (`ACTIVEDIQ_TEST_PG_TMPFS=1`, `internal/testlab/harnessdocker`); `false` puts them back on the disk.

**The safety net** (`lib/safetynet.mjs`, `post_merge_verify`; live: all of `make -k -j3 -O ci`, timeout 240, cooldown 15, `beside_gate: true`, `max_wait_minutes: 240`, `nice: 10`, `max_no_verdict: 2`, `max_unverified_hours: 24`, `raise_ticket: true`).

**With `beside_gate: false` the full run and the gate take turns** (off since 2026-12-04: a full run alone took over 90 minutes and nothing merged meanwhile; live is `beside_gate: true`). The two then never run at the same time.

| When | Who has the machine |
| --- | --- |
| `main` has been ahead of the last full run for less than `max_wait_minutes` | the gate, run after run. The full run starts only if the gate is idle with nothing on the way (no admission check running, no batch filling), or merging is drained |
| it has been that long | the full run claims the next turn: the gate run in flight finishes and lands (a refused train goes on being cut up), no new one starts, then the full run. So it starts at most `max_wait_minutes` plus one gate lane after `main` first moved |
| it has been twice that long | no further part of a refused train is gated; the tickets stay done, with no strike |
| the full run is going | the full run; no gate run and no automatic merge starts. `timeout_minutes` bounds it, re-runs included, and the hung-run detector (`pre_merge.stall_minutes`) stops it earlier if nothing moves |
| it ended | the gate, at least until `cooldown_minutes` is over (keep that above `pre_merge.admission.fill_wait_minutes`) |
| a commit was red and `main` still sits on it | after the cooldown the second run claims the next turn |
| `max_no_verdict` runs in a row ended without a result | the full gate is on; the full run claims a turn only `max_wait_minutes` after the last attempt ended |

A full gate run that lands exactly the tree it judged is itself a full run of the new `main`: while the fallback is on this usually restarts the clock, and no separate run is needed. A dispatcher that just started, or a cooldown that just ran out, may let one more gate run start before the claim is noted. Admission and pre-done checks go on beside either run. With `affected_only: null` nothing holds a gate run back for the full run: they can then overlap again. With `beside_gate: true` the full run starts beside a gate run (pre-screens pause for it), with PostgreSQL slots of its own. `paused_until` (an ISO date-time) starts no full run before that time and ends by itself; `max_unverified_hours` still counts.

| Outcome of a full run | Effect |
| --- | --- |
| no finding beyond the last green run's | it is the new green run; its result is a full result of that tree; a fallback ends |
| a new finding that shows again on a re-run of its job | fallback: **every merge runs the whole gate**; a P0 ticket (tag `main-red`, see below) names the merges since the last green run; while `main` stays on that commit it is run `red_reruns` (live: 1) more times |
| a new finding that does not show twice | logged, counts as green |
| timeout, killed job, hung, jobs that never ran, broken tree | no verdict: nothing accepted, nothing blamed, tried again after the cooldown; the second in a row: fallback and a CEO action |
| stopped by a stop or restart | counts as nothing |
| no verdict at all for 24 h while `main` is ahead | fallback and a CEO action |

**When it comes back:** with the first full run of `main` that shows nothing beyond the last green one: of a later commit (a full gate run of exactly that tree counts), or the second run of the red commit itself, made after the cooldown so that one flaky run does not keep the fallback until something else merges. A second run replaces the saved red result of the tree. A commit red `red_reruns` + 1 times is not run again.

The fallback lives in `state/affected-gate.json` (`fallback`, `green`, `noVerdict`, `unverifiedSince`); an unreadable file is a fallback. A finding accepted as `main`'s must be fixed, or the file removed by hand, for the fallback to end.

**Measured before switching on (2026-12-02, 24 cores, other agents' runs beside most of these).** Gate runs on past tickets: a web-only change 1.9 min; a 31-job change with 11 Go packages 39.5 min (33 candidate, 6 for `fitness-profiles` again on the red `main`); an 85-package change with `ci-proof` 62.6 min (46 candidate, 16 for `fitness-profiles` and `ci-proof` on the red `main`). A full run of `make -k -j3 -O ci`: 41.8 min, every Go test included. That run recorded one package reading files the source analysis had not connected to it (`tools/fitness/agenthost`).

**Rollback:** `affected_only: null`; to also restore the earlier flow set `prescreen_ahead: true`, `prescreen_idle: true`, `screened_only: {"unscreened_after_minutes": 360, "retries": 2, "retry_minutes": 30}`, `train_prescreened_max: 8`, `train_fill: {"min": 4, "wait_minutes": 45}`, `train_check_argv: ["bash", "factory/bin/light-filter.sh", "group"]`, and `post_merge_verify` to `make -k ci-full`, 150, 60, `beside_gate: false`. To run the two side by side again: `post_merge_verify.beside_gate: true` (and `nice: 10`); read on the next tick, no restart.

### Deferral expiry watch (`lib/deferralwatch.mjs`, `dispatcher.deferral_watch`)

ADR-0002 erratum E-3 lets a row of the `fitness-profiles` activation table carry a time-boxed deferral
(`deferral` in `tools/fitness/profiles/manifest.json`, approved by the ADR's "Activation deferrals" table). The
day after the expiry the job fails on `main`. On 2026-11-30 three deferrals expired while their tickets were
blocked and nothing warned anyone (T-2593). The watch has two halves:

- **At `fitness-profiles` time.** A valid deferral that expires within `deferralWarnDays` days prints
  `fitness-profiles: WARNING: deferral of <check> (ticket <T>) expires in <n> day(s) …` (or "expires today")
  after the activation table, and the job still exits 0. An expired deferral fails the job exactly as before.
  Test: `tools/fitness/profiles/check_test.go` `TestDeferralWarning*`.
- **Daily, in the dispatcher.** Once per UTC day (`state/dispatcher.json` `deferral_watch_day`) the dispatcher
  logs the same warning as an event for each deferral inside the window. When the deferral's ticket is not
  `in_progress`, `review`, `qa` or `done`, it raises **one** P0 `build` ticket, tagged `deferral-expiry` (exempt
  from `hold_ready`), for the first role the ADR table's Producer column names (the factory director if none
  is readable), plus one notice for the CEO. The ticket carries `meta.deferral_watch.key` = `check|ticket|expiry`;
  any ticket with that key, whatever its status, means "already filed", so the watch never files twice for the
  same deferral. A dated amendment that moves the expiry makes a new key, so the new date is watched afresh.
  `factory deferrals watch` runs one pass now. Test: `factory/test/deferralwatch.test.mjs`.

**The 14-day setting** is `deferralWarnDays` in `tools/fitness/profiles/manifest.json` (14; absent also means 14),
read by both halves. **To switch it off**: set `dispatcher.deferral_watch.enabled` to `false` in `config.json`
to stop the daily pass (no tickets, no notices), or set `deferralWarnDays` to `0` to silence both halves.
Neither changes a check. The watch never edits the manifest or the ADR, never extends a deferral and never skips a
check: only a dated amendment line in ADR-0002 extends a deferral.

### Shadow gate (`lib/shadowgate.mjs`, `dispatcher.shadow_gate`)

A faster, tiered merge check that runs **beside** the real pre-merge gate and decides nothing. Off by
default (`enabled: false`). When on, each time the real gate judges a single ticket the dispatcher
replays that same merge (same `main` commit, same branch head) in its own scratch worktree and runs:

- **Tier 1, every ticket:** `lint-go`, generated-code checks, `lint-api`, `fitness`, `secrets-scan`.
- **Tier 2, only what the change touches:** Go tests for the changed packages and every package that
  imports them (traced with `go list`; a change no package owns, or to `go.mod`, `Makefile`, `*.mk`,
  `tools/ci/`, tests the whole module); `lint-web`, `test-web` and Playwright only when `web/`
  changed; `vuln-scan` only when dependencies changed; `workflows-check` only when CI files changed.
- **Tier 3** is the existing `post_merge_verify` (`make ci-full` on `main`).

Steps are configurable (`dispatcher.shadow_gate.steps`: `name`, `tier`, `when` = `always|go|web|deps|workflows`,
`argv`; `{go_packages}` in an argv expands to the affected packages). Every step is timed. One record
per ticket goes to `state/shadow/results.jsonl` (logs under `state/shadow/logs/`); nothing reads a
record to merge, refuse or reopen. One shadow run at a time: a ticket that arrives while one runs is
recorded as `skipped`. A shadow that errors is recorded and never escapes.

`factory/bin/shadow-report` summarises the records: agreement with the real gate, every **MISS** (the
real gate refused and the shadow did not catch all of its findings), false alarms, time per ticket and
per step. A pass on a red `main` that the shadow fails is `inconclusive` (findings already on `main`
are not new). Exit code 1 when there is any miss. Switch the real gate only after a week with no miss.
Test: `factory/test/shadowgate.test.mjs`.

`dispatcher.post_merge_verify.raise_ticket` (default `false`, on in the live config): when the scheduled
`make -k ci-full` on `main` finds something it did not have at the previous check, the dispatcher also
opens a `ready` P0 bug tagged `main-red` (findings, what landed since, the log). It opens none when
every finding is listed by an open `main-red` ticket that can be worked: one in progress, review or QA; a
`ready` one with no open decision whose unfinished dependencies are all being worked on; or a `done` one
whose branch is not yet in the tested commit. A blocked or backlog ticket, one waiting on work nobody
has, and one whose fix the tested commit holds stand for nothing, so the findings get a new ticket (only
those no workable ticket lists). A Go test counts as one finding whichever subtest failed; random ids in
a line do not count. When two stuck tickets already list every such finding no third is raised and the
CEO gets an action (`lib/mainred.mjs`). Without `raise_ticket` the check only posts a board event, which
nobody owns.

**When the post-merge check runs (T-2618).** `maybeVerifyMain` checks each `main` sha once, in this order:
(1) a sha already checked is skipped; (2) if a complete merge-gate run (`pre_merge.argv`, `make ci`) saved a result
(marked `complete`: every job ran on that tree; not a run of `main` whose failed jobs held others back, nor a result
carried from another tree and corrected by the check of `main`) for exactly that tree, nothing is run: that run's findings become the known findings, the same diff and the same
event/`main-red` ticket apply, and an event says so; (3) inside `cooldown_minutes` (default and live config **60**)
of the last verify it waits; (4) while any merge gate run is in flight (a train, a per-ticket gate, a baseline or
a pre-screen) it does not start, says `post-merge: the check of <sha> waits for the merge gate to be idle` once per
sha, and starts on the first tick where the lane is idle. No check is removed or weakened and `ci-full` is
unchanged. Test: `factory/test/postmerge.test.mjs`.

## Board (`factory/board/`)

`server.mjs` — Node `http`, bound to `127.0.0.1` only. Reads state on each request (cheap).
Writes are atomic and go through the same `lib/store.mjs` as the CLI. Mutating requests require
header `X-Factory-Board: 1` (blocks cross-site form posts).

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` `/app.js` `/styles.css` `/tokens.css` | the app |
| GET | `/api/state` | everything the UI needs in one payload (below) |
| GET | `/api/ticket/:id` | full ticket incl. notes, history, runs, handoffs list |
| GET | `/api/milestone-scope` | per milestone: roadmap feature groups, parity features with their linked tickets, modules changed on main, demo criteria (`lib/scope.mjs`) |
| GET | `/api/graph?window=live\|1h\|6h\|today` | the Agents graph: `{generated, window, nodes[], edges[], totals}` (default `1h`; any other window → 400) |
| GET | `/api/run/:id/tail?lines=80` | readable tail of a run log (assistant text + tool calls) |
| GET | `/api/doc?path=…` | raw markdown of a file under `knowledge/`, `factory/reports/`, `factory/demos/`, `docs/` (no traversal) |
| GET | `/api/file?path=…` | serve preview assets (images, html, video) under the same roots |
| POST | `/api/decisions/:id/answer` | `{"options":["a"],"note":"…"}` |
| POST | `/api/decisions/:id/ack` · `/veto` | for notices |
| POST | `/api/actions/:id/done` | `{"note":"…"}` |
| POST | `/api/feedback` | `{"target":"…","text":"…","sentiment":"…"}` |
| POST | `/api/control` | `{"paused":true,"reason":"…"}` |

`/api/state` payload: `{generated, product, control, dispatcher:{alive, heartbeat, active, backoff_until, runs_today}, merge_queue:{waiting:[ids in gate order], in_gate:{id, started_at}|null, last_merged_at}, milestones, epics, tickets:[summaries], decisions, actions, feedback, runs:{active, recent(20)}, sessions:[live], events:[last 150], library:[{path,title,group,updated}], digest:{date, path}}`.

The UI is a single page, vanilla JS, no build step, using `tokens.css` (the skenzeriq design
system). Tabs: **Overview** (needs you · running now · milestone progress · today's digest ·
activity), **Milestones** (below), **Board** (kanban by status, filter by epic/owner), **Decisions** (pending, answered,
factory notices), **Library** (knowledge base reader), **Demos**, and **Agents** (below). The header
shows the merge queue: "Merge queue: N waiting · in gate T-… · last merge Xh ago". It polls `/api/state` every
`board.poll_ms` and never clobbers a form the CEO is typing in.

A done ticket whose branch is already an ancestor of main (merged by hand) never takes a gate slot: at the start of each merge
pass the dispatcher records it as merged (`links.merged`, `links.merge_commit` = the merge commit that brought it in, or the tip if
fast-forwarded), removes its worktree and branch, logs `… already on main … without a gate run`, and drops it from the queue
(T-1353). Test: `factory/test/mergetrain.test.mjs`.

### Milestones tab (`/api/milestone-scope`, `lib/scope.mjs`, `public/milestones.js`)

What each milestone covers, by feature and by module (`#milestones/<id>`). The factory authors none
of the text: feature groups, checkpoints and demo criteria come from
`knowledge/business/scoping/roadmap-skeleton.md` (`M2a` is the "2a" checkpoint row of M2), feature
names from the parity matrix CSV, ticket links from `parity_refs`, and modules from the files each
merged ticket changed (`internal/modules/<name>/`, `web/src/modules/<name>/`). "Merged" is a fact
about tickets, not proof that a feature is complete. Renaming the roadmap's `Epic` / `Checkpoint`
table headers or the `## M<n> — …` headings breaks the tab. Read-only; fetched only while the tab is
open, at most every 30 s. Test: `factory/test/scope.test.mjs`.

### Agents tab (`/api/graph`, `lib/graph.mjs`, `public/agents.js`)

A live graph of who is working and who talks to whom, laid out left → right: CEO → directors →
dispatcher → workers (columns by stage: in progress / review / QA) → subagents. Window selector
Live / 1h / 6h / Today (`#agents/<window>`); polls every 4 s while the tab is visible.

- **Nodes.** Worker: role, exact model id (from the log's `init` line), effort — the *effective* one
  from the session file, with `≠` when it differs from the run's configured effort, `⚠` for a
  policy-violating model/effort — context `tokens / budget` with a bar coloured by the 60 / 72 / 80 %
  thresholds, peak, ticket + stage, current tool, elapsed, turns, cost (a running run's cost is
  shown as "—" until it ends; nothing is estimated), worktree vs main checkout, continuation and
  hand-off-pending flags. Subagent (an `Agent` tool call): type, description, model and effort from its
  agent file (or "built-in"), its own context, running / finished. Directors are live interactive
  sessions. Faded cards finished inside the window; finished workers' subagents sit behind
  "+ show N subagents".
- **Edges.** launch (dispatcher → worker), spawn (worker → subagent), hand-off / reject / note
  between roles (aggregated per pair from ticket events, with counts and the latest ticket), and
  ask / answer between the agents and the CEO. Active edges animate; click a node for the side
  panel (details, recent activity, ticket events, run-log tail via `/api/run/:id/tail`).
- **Data sources.** `state/runs/*.json` and `*.log` (stream-json, read incrementally — the server
  keeps a byte offset and parsed state per log and reads only new bytes; a 48 MB scan budget per
  request spreads a cold start, `log_scanned:false` marks nodes not yet fully read), `state/sessions/`,
  `state/events/`, tickets, agent definitions, and `config.json` `context`. Read-only.

## Hooks (`.claude/hooks/`, registered in `.claude/settings.json`)

| Hook | Script | Does |
| --- | --- | --- |
| `SessionStart` | `session-start.mjs` | Registers the session; injects a compact factory brief (worker: ticket + latest handoff; CEO session: what needs the CEO). On `compact`: re-injects the latest handoff. |
| `PostToolUse` | `post-tool.mjs` | Context guard (reads usage from the transcript — or the subagent transcript when `agent_id` is present — and injects 70/85/95 % warnings once per threshold); updates `state/sessions/`; logs notable tool activity to the event feed; warns when a memory file exceeds its budget. |
| `PreToolUse` | `guard.mjs` | Blocks destructive shell commands, secret-shaped writes, direct edits of `factory/state/`, and edits outside the repository. For workers it also blocks `pkill`, `killall` and `kill` of a process their run did not start (`kill-guard.mjs`): it reads the command text, so a signal sent from inside a script, test or program is not caught. |
| `PreCompact` | `pre-compact.mjs` | Writes a mechanical snapshot (ticket, git status, recent notes, files touched) next to the handoffs. |
| `Stop` | `stop-guard.mjs` | Workers: refuses to stop until the ticket was advanced, rejected, blocked, noted, or a handoff was written in this session. |
| `SubagentStop`, `SessionEnd`, `Notification`, `StopFailure` | `events.mjs` | Activity feed; macOS notification when a CEO session needs input; rate-limit signal for the dispatcher. |

All hooks are fast (< 200 ms typical), never throw (on internal error they exit 0 silently), and
read `FACTORY_*` environment variables when present.

## Development

Node ≥ 20, standard library only, ESM (`.mjs`), no build step.

### Tests

```sh
node --test factory/test/*.test.mjs
```

Use the glob: on Node 26 `node --test factory/test/` treats the directory as a module path and fails.
Every test builds a throw-away factory in a temp directory (`test/helpers.mjs`: the real
`config.json` and templates, fixture agents, an injectable clock) and never touches `factory/state/`.
Workers are `test/fixtures/fake-claude`, selected with `FACTORY_CLAUDE_BIN`; it speaks the
`stream-json` format and drives the real CLI (`FAKE_CLAUDE_MODE=advance|reject|noop|ratelimit|hang`).
Git behaviour (worktrees, merge, conflict) is tested against real repositories in the temp directory.

### Module map (`lib/`)

| Module | Responsibility |
| --- | --- |
| `store` | home resolution, atomic JSON, the `mkdir` lock (re-entrant, stale after 10 s), ids, events, control, dispatcher state |
| `flows` · `policy` · `agents` · `settings` | flow resolution and transitions (pure) · model/effort policy (pure) · agent files · optional dispatcher knobs |
| `tickets` · `decisions` · `items` · `handoffs` | ticket lifecycle · CEO decisions · actions, feedback, epics, milestones · handoff files |
| `candidates` · `escalation` | what to launch next, meta-ticket proposals · the no-progress ladder (both pure, plus one writer in `escalation`) |
| `dispatcher` · `launcher` · `prompt` · `runlog` | the loop · spawning `claude` · worker prompt · incremental `stream-json` parsing |
| `procgroup` · `harness` | process-group signalling (workers, pre-merge) · removal of orphaned `activediq.harness` docker containers |
| `singleton` | the dispatcher's exclusive lock file (`state/dispatcher.lock`) |
| `deferrals` | the deferral expiry watch (pure `parseDeferrals`/`dueAlerts`, one impure `runDeferralWatch`) |
| `git` · `worktree` | git as argument arrays · worktrees, merge, cleanup |
| `predone` · `homebin` | the pre-done check · handing a worktree's `ticket advance` to the factory it records in |
| `deferralwatch` | the daily ADR-0002 deferral expiry watch: warning events, one P0 ticket and notice per stalled deferral |
| `status` · `doctor` · `format` · `library` · `lifecycle` · `cli` | `status`/`digest` data · `doctor` · terminal output · library listing and path checks · `up`/`down` · the command table |

`board/server.mjs` is the HTTP server. `bin/factory` only calls `lib/cli.mjs`.

### Optional `dispatcher` settings

`config.json` is authoritative; these keys are optional and default as shown.

| Key | Default | Meaning |
| --- | --- | --- |
| `poll_seconds` | 2 | log tailing, exit detection and time-limit checks between ticks |
| `persist_seconds` | 5 | at most this often, live context usage and activity are written to the run record |
| `shutdown_grace_seconds` | 120 | on SIGTERM, running workers may finish for this long, then get SIGTERM |
| `kill_grace_seconds` | 30 | after SIGTERM (timeout or shutdown), SIGKILL follows |
| `launch_failure_backoff_minutes` | 5 | back-off after `claude` could not be started |
| `connectivity_backoff_minutes` | 1 | back-off after a run failed to reach the API (no attempt counted) |
| `api_unreachable_backoff_minutes` | 5 | dispatch pause once `api_unreachable_threshold` consecutive runs hit connectivity errors |
| `api_unreachable_threshold` | 3 | consecutive connectivity failures (any tickets) that count as an outage |
| `blocked_retriage_hours` | 6 | a blocked ticket is offered to triage again after this long |
| `hold_ready` | false | `true` starts no new work: ready tickets that were never started and grooming are held (a ready ticket that already reached review, qa or done still runs), while review, qa, rework, continuations, triage and the digest still run (needs `factory restart`) |
| `hold_ready_exempt_tags` | `["main-red","gate-first"]` (live: also `m1-go`, `deferral-expiry`) | with `hold_ready`, tickets carrying one of these tags, and tickets that depend on one (not yet done), are not held, so a red `main` can still be fixed |
| `park_new_work` | false | with `hold_ready`, never-started ready tickets may still start; each is tagged `parked` when it starts and, once finished, waits outside the merge queue (the board shows "merge held"). Switching this off releases every parked ticket into the queue at once. Tickets that depend on a parked one wait for its merge, as for any unmerged dependency; grooming stays held |
| `park_max_parallel` | 2 | with `park_new_work`, the most workers on parked tickets at once (starts, review, qa and rework together) |
| `disk_cleanup` | `{"enabled": false}` | a daily disk cleanup (merge plan 5.9). With `enabled: true` the dispatcher removes Go build cache files not used for `go_cache_days` (2) days from the gate's `state/gocache` and the default Go cache (or the absolute paths in `go_cache_dirs`), and, when `docker` is true, Docker build cache older than `docker_cache_hours` (24). It runs every `every_hours` (24) and again, at most hourly, when free space is below `trigger_free_gb` (30); `timeout_minutes` (20) bounds each command. Only these caches are touched: never a volume, image, container or worktree. Each run leaves one event with the change in free space |
| `deferral_watch` | `{"enabled": false}` | the daily deferral expiry watch (T-2593, "Deferral expiry watch" above); the live config sets `enabled: true`. `manifest` (`tools/fitness/profiles/manifest.json`) is where the deferrals and `deferralWarnDays` are read |
| `auto_reload` | true | `false` switches off the automatic reload when factory code lands on `main` (`factory restart` still works) |

### Fields and files beyond the reference above

- **Ticket:** `escalations` (0–2), `reassigned_from` (the role displaced by an escalation, so `advance` continues the original reviewer sequence), `blocked_from` (where `unblock` returns to; `unblock --to-ready` ignores it), `triaged_at`, `meta` (the auto-created triage/grooming/digest payload), `links.merged` and `links.merge_commit`.
- **Run:** `continuation`, `snapshot` (status, stage role and latest handoff at launch: how "no progress" is judged), `kill_reason` (`timeout` or `shutdown`), `error`; stderr is kept in `state/runs/<id>.err` next to `<id>.log`.
- **State:** `state/board.json` and `state/dispatcher.json` hold pids; `state/board.log` and `state/dispatcher.log` capture the detached processes; `state/signals/rate-limit.json` is written by the `StopFailure` hook and read by the dispatcher.
- **Environment:** `FACTORY_HOME`, `FACTORY_CLAUDE_BIN` (the executable to launch, default `claude`), `FACTORY_DEBUG=1` (stack traces).
- **API:** `/api/state` also carries `company` and `dispatcher.pid`; ticket summaries include `waiting_on_merge` (ids of done dependencies not yet on main, ready tickets only), `summary`, `created`, `parity_refs`, `effort_override`, `held`, `stage_role`, `last_note` and `gate_failures` (how many times in a row the pre-merge gate has refused this ticket; see `pre_merge.max_gate_failures` below).

### Where the runtime deliberately differs from, or extends, the reference

- **Meta tickets compete in the ready pool** by priority (triage P0, grooming P1, digest P1) instead of strictly after all ready work; with a permanently full queue, CEO answers would otherwise never be triaged. Ties go to real tickets.
- **Idle `in_progress` tickets are always re-dispatched** (continuations first), not only those with `handoff.pending`, so a ticket sent back by a reviewer, or whose worker died, is never orphaned.
- **Triage also covers `defaulted` advisory decisions** that have not been applied, not only answered ones.
- **Refused launches:** a missing agent file or a policy violation skips that candidate with one deduplicated event and leaves the ticket `ready`; a worktree failure blocks the ticket. A model other than Opus or Sonnet is always a violation.
- **Effort overrides** (escalation) are exempt from `models.escalation_only` but must be in `models.allowed`.
- **Rate limits** are detected from an error result or stderr (`rate limit`, `usage limit`, `overloaded`, `429`), or from a `StopFailure` signal for the run's session; the signal also backs the dispatcher off when it comes from the CEO's own session (the limit is account-wide). No attempt is counted.
- **Connectivity errors** (`EAI_AGAIN`, `ENOTFOUND`, `ECONNRESET`, `ETIMEDOUT`, "Can't reach the API server") in an error result or stderr are an outage on our side: no attempt, no escalation, no stage reassignment; the dispatcher backs off `connectivity_backoff_minutes` and the ticket is retried. The third consecutive one (across tickets) pauses dispatching for `api_unreachable_backoff_minutes` and logs one `api unreachable` event. Any run that ends otherwise resets the streak. A usage limit takes precedence.
- **Spawn failure** (`claude` missing) backs off `launch_failure_backoff_minutes` and counts no attempt.
- **Gate-first tag.** A done ticket tagged `gate-first` sorts to the very front of the merge line, ahead of waiting dependents and priority (`orderDoneQueue`; two tagged tickets keep the usual order between themselves). For a fix to the gate itself (a test that makes every run slow, a conflict hot spot) that would otherwise sit behind every ticket other work waits on. `ticket set ID tags=a,b,gate-first` **replaces** the tag list, so repeat the ticket's existing tags. Remove the tag when the ticket has merged.
- **A move of `main` under a gate run (`pre_merge.keep_unread_moves`, default off).** A verdict judged on one `main` is not merged after `main` moved (a lane that landed first, a worker's commit): the run is discarded and the ticket re-gated, up to an hour of the lane. When the move touched only files no gate job reads, the verdict still holds. With the setting on, the ticket then merges and the event says `…but only N file(s) that no gate job reads; the verdict still holds, merging`. "Unread" is the test baseline reuse uses (`classifyChanges` over `baseline_reuse_roots`, minus any path a gate file mentions), made stricter for `factory/`: only `factory/reports/`, `factory/handoffs/` and `factory/demos/` count, because the gate's own factory tests read `factory/lib`, `bin`, `test` and `config.json`. A commit that cannot be diffed, or an empty move, is never unread. Off, the discard happens as before and the event names the setting. Why: the daily digest commits to `main` at 18:00 and lands inside one gate run a day; one such run (T-2232) was lost after 150 minutes.
- **The light filter stops early on a new quick-check failure.** When `make prescreen` fails on the merge result, `bin/light-filter.sh` runs it on `main` too and compares the two as the gate does (`bin/light-new-findings.mjs`). Only a failure `main` does not have stops the run there, without the other checks and the Go tests, which can take hours. It then prints a `light-filter/early-stop:` line, a finding `main` never has, so a stopped run cannot pass. Because it was not complete, a re-run that gets further is judged on all of its own findings, not only those seen twice; a red re-run with nothing readable leaves the first refusal. If the comparison cannot be made, the filter runs in full. The full merge gate is unchanged.
- **Lint and type-check findings.** Besides `FAILED lint-web`, the gate reads each ESLint error (the file's path alone on a line, then `line:col  error  message  rule`) and each `tsc` error as a finding of its own that names the file, without line numbers; warnings are not findings. That lets the culprit finder refuse the one ticket that changed the file, and keeps a new lint error visible while `main` already fails the same target. A saved result of `main` that failed `lint-web` and was read before this (no `parser` mark) is not reused: `main` is run again.
- **Culprit finder for a refused train (`pre_merge.culprit_split`, default off; only matters while `train_size` is above 1).** A refused train is normally halved until the ticket that adds the findings is alone: slow when several fail. With the setting on, `lib/culprit.mjs` maps each new finding to the one train member whose changed files it names. A finding at a file or directory only one member changed (a lint, architecture or static rule) is *certain*: that ticket is refused at once (reopened, one strike, with its own findings in the note) and the others are gated again once. A failing Go package or test is only *likely* (the other member may have broken an API it uses): that ticket is gated alone afterwards, so it gets its own verdict and an innocent ticket never takes a strike from a guess. Any finding that names no file, a file two members changed, a package nobody changed, or a test with no package line vetoes the whole plan and the train is halved as before. `FAILED <target>` roll-ups are ignored. The events say which path was taken. Replayed on the real Nov 13-14 train logs that still exist (3): one blame matched what halving later found (T-1947), two were correctly left to halving (a package both members touched; go-module-cache noise).
- **A trial merge never lands a ticket.** The gate first merges each ticket in a scratch tree. Only a merge git itself reports as `CONFLICT` counts as a conflict, and a ticket is then reopened only after a second, read-only check under the merge lock; that path never merges. A trial merge that times out (limit 5 minutes) or fails for any other reason gives no verdict: nothing is merged or reopened, and that ticket is tried again after 10 minutes. Why: on 2026-11-26 a stalled disk made two trial merges fail, they were taken for conflicts, and the "report the conflict" step merged both tickets without a gate run.
- **Culprit finder, step 2a: drop the bad ticket and gate the rest once, also when the findings are messy.** Four additions to `lib/culprit.mjs`, each only able to cost an extra run when wrong (the kept tickets are always gated again in full; the plan merges nothing). (1) *Located findings*: `fitness-X: warning: <pkg>: <root>/path:l:c: msg`, compiler lines (`path: msg`, line numbers are already stripped) and a test's detail line that names another file (`callers_test.go: ../../../internal/x/y.go:188:28: msg`) name the file they point at. (2) *Package output*: the dispatcher reads the gate log (and the retry logs) and `packageDetails` keeps what each failing Go package printed before its `FAIL<TAB>pkg` line. A package whose own output names a file that exactly one member changed is that member's (certain), provided no *other* member changed the package itself (then the package owner is only a suspect, as before). A failing package nobody changed (or that several changed) is *explained*, not a reason to give up, when it is the package of an already blamed file or its output names such a file; a bare `x_test.go: ...` line is explained when all failing packages are placed. An unexplained package stays unmapped and, without a certain culprit, still halves the train; nothing is guessed. (3) *Interaction*: a compile clash (`already declared at`, `redeclared in this block`) in a file two or more members changed, where the dispatcher confirms from each member's `git diff -U0` that BOTH add the declaration, means nobody broke it alone. The LAST of those members in queue order is held, with **no gate strike**: it stays `done` with `merge_after` naming the other ticket(s) and is kept out of the merge queue and the pre-screen until they are merged (or cancelled or blocked); then, once, it is reopened to its owner with a note to rebase on main (`interaction_requeues` counts the holds, `interaction_note` names the clash). Without the hold it could pass alone on main, merge first, and make the other ticket fail and take a strike. The third clash of one ticket is an ordinary strike and creates an action for the CEO. If only one member adds the declaration it is that member's own fault (certain). A ticket that has certain findings of its own is refused with a strike instead. Findings naming `go.mod`, `go.sum`, Makefile, `*.mk`, `tools/ci/`, generated files or `knowledge/` never give certain ownership (a `go build fails` header is caused by whatever broke the build). Package output names a file only by exact repo-relative path or the gate's own scratch path (`.premerge/cand-.../<path>`), never by a path suffix, and lines over 2000 characters are not scanned. A compile error another member's change can cause (`undefined:`, `cannot use`, `has no field or method`, `not enough arguments`) is only *likely* (gated alone, no strike) when another member changed non-test Go code. (4) *Unplaced findings no longer veto a certain culprit*: when at least one ticket is dropped (certain finding, or interaction), findings nobody can be blamed for are logged (`N finding(s) name nobody; ...`) and the rest is gated again once; if those findings are real they come back in that run and the train is halved then. Reason: the drop is justified by its own findings alone, halving first would spend two full runs before anything is learned, and re-gating first costs at most one extra run (and none when the unplaced findings were only the build fan-out of the culprit, as in the labadmin clash). With only likely suspects (failing packages) an unplaced finding still vetoes, as before. Known-red findings of `main` are removed by the gate (`newFindings`) before the plan sees the list and stay out. Replays of the real incidents (fixtures in `test/fixtures/culprit/`, `test/culprit-replay.test.mjs`): the 12-01 T-1421 train now drops T-0847 and gates four tickets once (was: halved); the 11-30 T-1113/T-1555 clash sends T-1555 back without a strike and gates four once (was: halved, 3 more runs); the 11-30 T-0851 train drops T-0851 (was: halved because the stack package FAIL was unmapped); the 11-29 T-0447 train (A4 import closure, no finding names a member file) is still halved on purpose. Off with `culprit_split: false`.
- **Self-tuning train size (`pre_merge.train_size_max`, default 0 = off).** With 0 the fixed `train_size` is used. With 2 or more, `lib/trainsize.mjs` picks the size of each train from the last 20 per-ticket gate verdicts, read from the events (`pre-merge gate passed` = pass, `merge refused by the pre-merge gate` = fail; a migration-numbering refusal is main's collision and is not counted): pass rate 0.85 or better gives `train_size_max`, 0.6 or better gives 2, below that 1; fewer than 10 verdicts on record gives 2. A ticket that changes `go.mod`, `go.sum`, the `Makefile`, an `*.mk` file or `tools/ci/` (or whose files cannot be read) is always gated alone: it goes first when it is at the front and is skipped by a train that is already forming. A `merge train size is now N` event is logged when the size changes. Rollback: `train_size_max: 0`. Turn on in steps (plan 4.3): 2 for a day, then 4, then 6 if the rate holds; combine with `culprit_split` so a failure costs one extra run, not a halving. **Conflicts are handled before the train forms:** while the train size is above 1, a done ticket that does not merge cleanly with `main` (`git merge-tree`, read-only; a conflict is only what git reports as `CONFLICT` lines, a missing branch is not one) is reopened for its owner at once, with the usual note and no gate strike, and the next clean ticket takes its place, so a train of 2 stays 2. Before, the conflicting ticket took a slot, the gate tested the rest, and it was reopened only after the whole run. At most 5 are reopened per merge pass. The reopen re-checks the conflict under the merge lock and never merges anything. **Pairs are checked too:** a ticket that merges cleanly with `main` can still clash with a ticket already chosen for the same train (the same generated API files, say), and the gate run would leave it out, so a train of 2 would be 1. While the train forms, the dispatcher keeps the commit of `main` plus the tickets chosen so far (built with `git merge-tree` and `commit-tree`: nothing is checked out, no ref moves, the commit is unreferenced) and skips a ticket that conflicts with it; it stays done, with no strike, and the next clean ticket takes the slot. If the stack cannot be built the check is skipped and the gate run handles the clash as before.
- **Hung-run detector (`pre_merge.stall_minutes`, default 60, 0 = off; Step 1d).** A gate run can hang (2026-11-27: two full runs sat until the 180-minute timeout, 360 lane minutes) and `make -O` shows a target's output only when it ends, so silence says nothing (`test-go` is quiet for 50-95 minutes). **What it covers: the run is silent, its process tree is idle, and the containers its test processes own are idle, all for the whole window.** `lib/stallwatch.mjs` samples every 30 s (`/proc`: the process group and every descendant of the spawned `make`) and declares a hang only when NOTHING moved: no CPU time in any process, no process started or ended, no read/write bytes (`/proc/<pid>/io`), no growth of the run log, and no Docker work. The harness label `activediq.harness.pid` is read with one `docker ps` per sample (8 s limit): a container owned by a process of this run that burns CPU (2% of a core or more), starts or ends keeps the run alive; while a `docker` client is in the tree, dockerd/containerd CPU counts too. **What it does NOT cover:** a wedged Docker. When `docker ps` hangs or fails, every container on the host counts as progress, and a dockerd that spins CPU does too, so such a run stays alive until `timeout_minutes`. The 2026-11-27 hangs look like a wedged or saturated Docker host (see the Step 1d report), so this detector is NOT shown to catch them; it catches runs where the tree and the run's own containers are idle. If Docker is present but container CPU cannot be read, the run is treated as alive. The default is 60 because a wrong kill costs about 90 minutes of lane and the real hangs lasted 70+ minutes. Half way through the window an idle run logs one event with the last progress reason and the idle minutes (`… is half way to being stopped as hung`), so the value can be tuned from data. On a hang the process group is killed as the timeout does (SIGTERM, SIGKILL after 15 s) and the run throws the same no-verdict error as a timeout: nothing merges, nothing is refused, no ticket is blamed, the train is retried. The message starts with a fixed text (`the gate run was stopped as hung (no progress for N minutes). Logs: …`) and the detail follows, so repeated hangs are one error class in the no-verdict streak (`gate-no-verdict.json`: retries back off 10 min doubling to 2 h, the third in a row opens a CEO action). It applies to the train run, the baseline run, the held-back-jobs run and the failed-job re-run; a stop request or the timeout decides first, and a run that ends on its own is never flagged. `timeout_minutes` is unchanged. Fractions are allowed (`0.5`). Rollback: `stall_minutes: 0`.
- **Conflicting tickets are held first, sent back slowly (`pre_merge.conflict_reopen`, default `null` = off; live `{"per_hour": 3, "max_open": 4}`).** Every finished ticket in line is merged with `main` in memory (`git merge-tree`, once per pair of commits) before the pre-screen or a train looks at it. One that conflicts is left out of both, takes no slot and never counts as pre-screened; only that ticket is affected. Because sending one back starts workers, at most `per_hour` are sent back in an hour and at most `max_open` of them are in work at once (a reopen stops counting after 24 h, or when the ticket is finished or blocked), front of the line first; the rest stay `done` with no strike, and one event an hour at most says how many are held. A conflict found only by the gate run itself goes through the same limit. A ticket that fits `main` but not a ticket ahead of it in the forming train is held for a later train, said once. This replaces the 5-per-pass reopening above. Code: `lib/conflicthold.mjs`; test: `test/conflict-hold.test.mjs`.
- **Only screened tickets in a train (`pre_merge.screened_only`, `prescreen_idle`, `prescreen_recheck`; all off by default).** Off since 2026-12-02 (see Affected-only gate); the earlier live values were `screened_only {unscreened_after_minutes: 360, retries: 2, retry_minutes: 30}`, `prescreen_idle: true`, `prescreen_recheck: "affected"`. A train is built only from tickets that hold a pre-screen pass. A ticket that may not go now (parked, embargoed, held until `main` moves, waiting to be retried, still in the pre-screen, conflicting) never counts as screened. When nothing in line holds a pass, no full run starts, one event says so and screening goes on (`prescreen_idle` runs it on an idle gate; it pauses while a post-merge check waits, and during a drain). The line cannot stall: a `gate-first` ticket goes alone without a pass; when the pre-screen can judge none of the tickets in line (`retries` + 1 attempts without a verdict, or 3 failures), the front one goes alone; and after `unscreened_after_minutes` without any pass the front one goes alone, one at a time until a pass appears. A ticket the pre-screen has given up on goes alone after the same wait even while others keep passing, so it is not starved. With `prescreen_recheck` a pass is checked again once `main` changes something the ticket depends on (`lib/passcheck.mjs`; the light filter prints `light-depends` lines): `"affected"` = everything the tested packages import, `"changed"` = only what the ticket's own packages import (fewer re-screens); build files (`go.mod`, `Makefile`, `*.mk`, `tools/ci/`) always void it, knowledge and markdown never do. A saved pass with no record of its `main` is earned again. Test: `test/screened-only.test.mjs`. Rollback: `screened_only: null`.
- **Light-filter time limits (`pre_merge.prescreen_phase_minutes`, `prescreen_go_cache`, `prescreen_timeout_minutes`; off by default).** Live: `{quick: 15, fitness: 20, go: 80, main: 25}`, cache on, overall 210. Each phase of `bin/light-filter.sh` has its own limit (`bin/light-phase.mjs` ends only the processes that phase started); a phase that runs out is cut off, the later phases still run, and `light-incomplete …` lines name what was not checked. Findings of what finished still refuse the ticket; with none the pre-screen's verdict is `partial`: no pass, no strike, tried again. Finished work is not redone: a quick or fitness phase that passed on the same tree within 24 h is skipped (`state/lightfilter/`), and the Go tests use Go's test cache with one `go test` per package, so a retry or re-check runs only what changed, failed or did not finish. A cached Go pass can hide a flaky or environment-dependent failure from the pre-screen; the full gate runs every test uncached. A cut-off run of `main` is no baseline. The same limits apply to the train check. Test: `test/light-phases.test.mjs`.
- **Blame by what a failing target reads (`pre_merge.culprit_target_scopes`, `unattributed_hold_minutes`; off by default).** The train check (off since 2026-12-02) is `bash factory/bin/light-filter.sh group` (quick checks, website checks and the cheap fitness checks on the combined tree; before: `make -k prescreen`). When a refusal holds a failing target listed in the table (`lint-web` reads `web/`, `lint-go` and `vuln-scan` Go files, `lab-test-*` `lab/`, `workflows-check` `.github/`; a `Makefile`, `*.mk` or `tools/ci/` change counts for all), the one member that changed such a path is ejected and checked alone, with no halving. When a refusal consists only of targets that no member changed an input of (and lines they printed that name no member's file), nobody is struck, nothing is split and the screened train size is not cut: the tickets wait `unattributed_hold_minutes` (live 120), an event says why and one action is filed per finding. The pre-screen does not send a ticket back for such a failure either. Add a target to the table only when its inputs are certain: a wrong entry delays a refusal for as long as the ticket is held and retried. Test: `test/culprit-scope.test.mjs`.
- **Batch size (`pre_merge.train_prescreened_max` live 8, was 6; `train_prescreened_start` live 5; `train_fill` live `{min: 4, wait_minutes: 45}`).** The first screened train takes `start` tickets, grows by one per clean train to the maximum and halves after a refused one. An idle gate that would start fewer than `min` while screening can still add some waits up to `wait_minutes`. Basis, 2026-11-26 to 12-02: 127 tickets landed in 50 passed runs (16 single, 15 pairs), 18 multi-ticket runs were refused and 17 of them were halved. In a model with a 9 % failure rate per screened ticket and 85-minute runs, going from 5 to 8 adds about 4 % tickets per gate hour when failures are found only by halving, 10 % when the train check catches 6 in 10 early, and 25 % when 4 in 10 are also attributed to their ticket. Risk: a batch of 8 passes first time only about half the time (47 %), and above 12 % failures a larger batch gains nothing while a bad one costs more runs. Roll back to 6 if the pass rate of screened trains falls below one half.
- **Pre-screen ahead (`pre_merge.prescreen_ahead`, default off; `prescreen_argv` default `make prescreen`).** While a gate run is in flight, the first tickets of the line (as many as the next train) are run through the cheap pre-screen (about 5 minutes) in a scratch worktree, one at a time, side by side with the gate. A ticket that fails it (new findings against main) is reopened to its owner at once, with **no gate strike**, so the failure costs no gate run; its `prescreen_failures` count rises and after 3 the pre-screen leaves it to the gate. A pass changes nothing: the full gate still judges the ticket. While a ticket's pre-screen is still running, no new gate run takes it, because a failing verdict arrives only after the comparison with `main` and would be dropped; other tickets in line go ahead, and if none can, the gate lane waits (at most the gate timeout). Each branch commit is screened once. Rollback: `prescreen_ahead: false`.
- **Trains of pre-screened tickets (`pre_merge.train_prescreened_max`, default 0 = off; 2 or more turns it on).** Merge plan 5.5. While a gate run is in flight the pre-screen records each ticket that passed on its current branch commit (a worker adding a commit voids the pass). When the gate is free and at least one such ticket is in line, the next train is built only from them, in queue order, up to a size that starts at 4, grows by one after each clean train (up to this setting) and halves after a refused one (never below 2). Unscreened tickets wait behind the screened ones and go as before once none is left, so the gate never idles. The usual checks still apply to each train: tickets that touch `go.mod`, `Makefile`, `*.mk` or `tools/ci/` go alone, tickets that clash with main or with an earlier member are left out, and a refused train is split to find the culprit. The pre-screen looks `2 x` this setting tickets down the line so there are enough to fill a train. This replaces `train_size` and `train_size_max` only while a screened ticket is in line. Turn off with 0 (needs `factory restart`, or lands on its own when this file changes). The passes are saved in `state/prescreen-pass.json`, so a restart or reload of the dispatcher does not lose them; a saved pass still counts only while the ticket's branch is at the commit that passed, and a missing or malformed file just means the passes are earned again.
- **Light filter ahead of the gate (`pre_merge.prescreen_argv`, `prescreen_parallel`, `prescreen_lookahead`).** The pre-screen can run the light filter, `bash factory/bin/light-filter.sh`: the 5-minute prescreen, the cheap fitness checks, the offline Windows lab tests (`lab-test-windows-unit`) and the Go tests of the packages the merge result changes and everything that imports them (`factory/bin/affected-packages.py`; `go.mod`, `go.sum`, Makefile, `*.mk` and `tools/ci/` mean all packages). It reports only problems main does not already have: a Go test that fails is re-run on main's commit and counts only if it passes there. `prescreen_parallel` pre-screens that many tickets at once and `prescreen_lookahead` is how many tickets down the line it looks (0 = as many as the next train); parked and embargoed tickets, and those out of pre-screen tries, are left out first and take no place. A ticket that fails is reopened with no strike and no gate run; the full gate still judges every ticket that passes. Defaults: `make prescreen`, 1, 0. Rollback: set `prescreen_argv` back and `prescreen_parallel` to 1. The quick checks are `make prescreen` and the website checks `make lint-web` (types, ESLint, Prettier); the gate reads each unformatted file Prettier names as a finding. The Go tests run only on a merge result that main does not have yet: the comparison run on main itself runs none, although main's tip is usually a merge commit (before, it ran the tests of the last merge's packages, the whole repository when that merge touched `tools/ci/`). **Faster Go phase (merge plan 5.13).** `factory/bin/split-go-test.py` runs the two slow packages (`internal/directory/inventory` and `internal/directory/sync`) in 3 parts each, 3 parts at a time, beside the other packages with `-p 2`: every test still runs once, with names listed from the tree under test. Settings: `LIGHT_SPLIT` (empty = off), `LIGHT_SPLIT_PARTS`, `LIGHT_SPLIT_WORKERS`, `LIGHT_REST_P`. The comparison run on main now re-runs only the tests that failed and compares them by name (the running time after a name used to make a failure main also had look new), and a package that fails without naming a test (crash, timeout) now counts unless main's run of it fails too. **The full gate splits them too (T-2619).** `make test-go` (tools/ci/ci.mk) runs `python3 factory/bin/split-go-test.py --exactly-once ./...`: inventory and sync in 3 parts each, other packages with `-p 3`, so at most 6 `go test` processes at once (3 parts + 3 packages; 3 while only parts remain). Each part runs with `-json` and the script proves every top-level test listed by `go test -list` started exactly once over the parts; a test that ran zero or two times, or one that is not in the listing, prints `EXACTLY-ONCE: <package>: <test> …` and fails the step. The printed text keeps `--- FAIL: <test>` and `FAIL<TAB><package><TAB><time>`, so the baseline comparison, failed-package retry and culprit finder read it as before. No test is removed or skipped and the 45m timeout is per part. Parts are round robin, not balanced by past duration. Proof: `node --test factory/test/split-go-test.test.mjs`.
- **Train check before the full run (`pre_merge.train_check_argv`, default null = off; off since 2026-12-02, see Affected-only gate; was `bash factory/bin/light-filter.sh group`).** Merge plan 5.12. Before a train's full gate run, the combined tree gets the quick checks, the website checks and the cheap fitness checks (no Go tests), compared with main as any gate run is. A new finding refuses or splits the train there, so the culprit finder works after minutes, not after a full run; each part of a split train is checked again before its full run, a ticket left alone by a split included. It can only refuse: a pass merges nothing and the full gate still runs. If the check cannot judge (timeout, error) the full gate runs. A train it refuses does not change the train size, because no full run was spent. It costs its own run time on every train. Rollback: `train_check_argv: null`. Test: `factory/test/train-check.test.mjs`.
- **Re-run before refusing (`pre_merge.retry_failed_jobs`, default off).** When a candidate would be refused for new findings, the failed jobs are run once more in the same tree and a finding counts only if it appears in both runs. With `make`, only the targets named by `FAILED <target>` findings are re-run (same flags); any other command is re-run whole. Findings that do not reproduce are listed in the verdict (`retry.dropped`) and the summary, and what is saved as the next baseline is only the findings seen in both runs (see below). Cost: the re-run time, only when a refusal was about to happen. Rollback: `false`. For `make`, a failed `test-go` is re-run as `go test -count=1 -run <the failed tests> <their packages>` (a package with no named failing test, such as a build failure or panic, is re-run whole), a few minutes instead of the whole target; any other failed target is re-run as before, and a failed test name or package path that is not a plain Go identifier or import path falls back to the whole target.
- **Baseline saved after a re-run.** A pass cleared by the re-run saves, as the baseline of the next `main`, only the findings seen in both runs: a finding that did not reproduce is never excused later, and the next failing run does not spend a full run on `main` (2026-11-28/29). Nothing is saved when the re-run was red with no readable finding (it must not pass for a green `main`), when the first run stopped early (its findings were seen once), or when the run could not be shown complete (next bullet): completeness is checked before anything is saved.
- **A red run passes only when every job ran.** `make -k` skips every job that waits for a failed one, and re-running only the failed job says nothing about those. A red `make` run can pass only if it ended as `make -k` ends (exit 2 and the `not remade` line, so make was not killed), no rule was missing, and every job behind a failed job has run. Those jobs (read with `make -pRrq :`; a recipe that only prints does not count; only jobs the gate command's goals reach) are run once, on their own, in the same tree with the same flags and environment (`make -k <jobs>`, log `*-skipped.log`, verdict field `ran`, summary "held back"). If they all pass, the run is complete. A finding of theirs is compared with `main`'s like any other (and re-run once first when `retry_failed_jobs` is on); a new one refuses the ticket. The gate gives **no verdict** (nothing merges, no ticket is blamed, it runs again later) when the held-back run is killed, times out, fails a prerequisite again (so jobs behind it still never ran), a rule is missing, the make database cannot be read or is cut off, the gate command names no goal make knows, or anything else is unclear. A job that fails on `main` and that no job waits for (2026-12-01: `fitness-profiles` and `ci-proof`) is no problem: there is nothing behind it. A `make: *** [target] Error` line glued to output without a newline (`-O`) still counts as that target failing, and a red run whose failed jobs cannot be read from the log gives no verdict. A failed `test-go` is narrowed to the failed Go packages only if every failed package in the log is in its own output or in another job's output that make itself reported as failed (`[Makefile:N: job]`).
- **A saved result is dated when its run started.** The daily refresh reads the file time of a saved result; it is set to the start of the run, so a run that began before midnight UTC and ended after it is never used the next day (2026-12-01: three full runs were wrongly refused for exactly that).
- **No verdict, again and again (`state/gate-no-verdict.json`).** When the gate cannot judge, the tickets of that run wait 10 minutes. If the same kind of error (the message with paths, ids, numbers and commits removed) keeps ending the runs on the same `main` commit, whatever the train, the wait doubles (10, 20, 40, 80, 120 minutes at most), and the third time in a row a dispatcher event and a CEO action (`The merge gate cannot judge …`) are raised once for that streak. The streak is saved, so a restart does not start it again; it ends when any run reaches a verdict (a pass or a refusal), when the error kind changes (a new streak starts), or when `main` moves (a new streak starts). A conflict, a train-check refusal and a per-ticket error (a failed trial merge) neither end nor count in it. A stopped gate (shutdown) is not a failure. The waits themselves are in memory: after a restart the first retry is immediate, then the saved streak sets the wait.
- **Baseline expires daily (`pre_merge.baseline_daily_refresh`, default off).** A saved baseline of `main` is reused only on the UTC day it was made. A check that depends on the date (an expiring deferral) can fail on an unchanged tree after midnight; without this, the old result kept being used and every ticket looked like it added the finding. Cost: one fresh baseline run (about 45 minutes) the first time a candidate needs one each UTC day. Rollback: `false`.
- **Where a gate run's time goes (`factory/bin/gate-timing <log>`).** The gate log has no timestamps, so nobody could say which of the ~60 commands of `make ci` takes the 75 minutes. Every gate and post-merge run now leaves `<log>.timing` next to its log: every 2 s, if the log grew, one `<ms since start>\t<bytes>` line (about 30 KB per run; best effort, a failure to write it never fails the run). `gate-timing` lists the commands of `make -n -k ci` (`--repo DIR`, default this checkout), finds the first line of the log that is exactly each command, turns that byte position into a time and prints a per-step table with the top 5. A serial run gives each step's own time; with `make -O` (side by side) make holds a target's output until it is done, so the table gives when each step *finished* and the gap since the previous one, the best a log can say when steps overlap. Resolution is the 2 s sampling, so read steps of a few seconds loosely. Silent (`@`) make lines are never echoed and are counted as not found. Runs from before the note have none.
- **Merge drain (`factory drain`).** A gate run that finishes after `main` moved is discarded ("main moved under this gate run"), and `pause` does not stop the gate, so a hand merge to `main` during a run wastes up to an hour of the lane. `factory drain` writes `state/merge-drain.json` (its own file: `pause` rewrites `control.json` whole) and `mergePass` then starts no gate run and makes no automatic merge, gated or not, because both move `main`. A run already in flight is untouched: it finishes and lands, since that path does not go through `mergePass`. No further gate run starts: not the full run after a train check, and not a part of a refused train's split or culprit plan; those tickets stay done with no strike. The drain always ends by itself at `until` (default 30 min, at most 120), so a forgotten drain cannot stall merging; a missing end time, a corrupt file or an expired drain all read as "not draining". The dispatcher reports the start and the end (or expiry) of a drain once each; `factory status` and `.merge_queue.drain` in the board state show it. Routine: `factory drain`, wait until `factory status` says `no gate run in flight`, merge by hand, `factory undrain`. `factory restart` is the way to abort a run that is already doomed.
- **Self-reload (T-1336).** A daemon dispatcher remembers the `main` commit whose code it loaded (`code_sha` in `dispatcher.json`). At the start of each tick, if `main` moved and the diff touches `factory/lib`, `factory/bin` or `factory/board`, it reloads — a merge it made itself and a hand merge look the same. Commits that touch only `knowledge/`, `factory/test`, product code etc. move the baseline and reload nothing. The safe point is between ticks with no merge gate in flight (a gate's `make` belongs to this process, so the reload waits for it; an automatic reload never aborts one). The reload: stop stale `make` processes under `worktree_root/.premerge`; start the successor detached (`FACTORY_REPLACES=<pid>`), which loads the new code, announces itself (`successor_ready` in `dispatcher.json`) and waits for the old pid to be gone; restart the board (SIGTERM, then a detached `factory board --port <same port>`), so new state fields such as `merge_queue` show; log one `reload: … main <old12> → <new12> …` event; exit **without signalling workers or running the shutdown** — the successor's first tick adopts every `running` run. A successor that does not come up within 20 s is killed, the old dispatcher keeps running and logs `reload to <sha> failed …` once (it does not retry that commit; fix `main`, then `factory restart`). `factory restart` signals the dispatcher with SIGUSR2 and takes the same path immediately, aborting a gate in flight (its tickets stay `done` and are re-gated). A dispatcher older than this feature has no SIGUSR2 handler and dies from the signal; `restart` then starts a fresh one (workers are unaffected and adopted). A dispatcher also sweeps stale `.premerge` processes at start (Linux, via `/proc`). A foreground `factory run` that reloads leaves the terminal and continues detached; `run --once` never reloads.
- **One dispatcher at a time, a restart that waits, a merge that waits for a clean checkout (step 1b).**
  - *Singleton.* `factory run` takes `state/dispatcher.lock`, created exclusively (O_EXCL) and holding `{pid, start, created}`. The lock is live only while that pid is alive and started at the recorded time (`/proc/<pid>/stat`; a lock with no recorded start falls back to a `factory … run` command line), so a reused pid or a crash leaves a stale lock, which is reclaimed under a second exclusive guard file (`dispatcher.lock.reclaim`). `factory run --once` is refused while the lock is live. A second `factory run` prints `a dispatcher is already running (pid N); lock …` and exits having touched nothing. Any other failure to create or write the lock (a full disk, bad permissions) also refuses to start: it fails closed. On a reload the predecessor does not release the lock: it exits holding it and the successor, which already waits for that pid to be gone (`FACTORY_REPLACES`), reclaims it; a normal stop releases it. The older `dispatcher.json` pid check stays as a second check (it covers a running dispatcher from before this change, which holds no lock). A dispatcher also clears `merge_gates` in `dispatcher.json` at start.
  - *Stale gate sweep.* `stopStaleGateChildren` signals only processes whose cwd is under `.premerge` and whose scratch dir owner (the pid in the tagged names `cand-<ticket or train>-<pid>-<hex>`, `base-/main-numbering-/verify-<sha12>-<pid>-<hex>`) is dead, is not a factory process (a reused pid), is this process, or is unknown (older names such as `cand-T-1555-6b58476e`: the ticket number is not read as a pid). A dir owned by another live factory process (a second dispatcher, a `factory premerge`) is never touched.
  - *`factory restart`.* It first reads `merge_gates` from `dispatcher.json` and, while any gate lane is in flight, waits (polling every second, default 120 min, `--wait-minutes N`), printing one line naming the tickets. On a timeout it exits with an error and signals nothing. `--force` signals at once and aborts the gate, exactly as before. While it waits it holds a short merge drain (10 min, `reason: restart waiting for the gate`, by `restart`) so the lane empties instead of refilling, renewed on every poll only while the file is still its own; a restart that dies without cleanup (SIGKILL, crash) therefore frees merging within 10 minutes. It is held through the signal and handover and released on success, timeout, error, Ctrl+C, SIGTERM and SIGHUP. A drain somebody else set is left alone. If the dispatcher dies during the wait there is nothing to signal and the not-running path is taken. If the old dispatcher dies from the signal while a successor is already coming up (`successor_ready`, or a live lock owner other than the old pid), `restart` waits for that successor instead of starting another. Automatic reloads are unchanged: they already wait for a gate.
  - *Checkout that blocks the merge.* Before the real merge of a passed group (and of an ungated spec/docs ticket) the dispatcher asks git what would refuse it: a merge, rebase, cherry-pick or revert in progress in the main checkout, or uncommitted changes (staged or not, tracked files only, `git status --porcelain --untracked-files=no`) to a file the merge writes: the files each member branch changed since it left `main` (`git diff --name-only HEAD...<branch>`), plus the migrations directory when the gate planned a renumber. Dirt in other files (a docs worker's edit, a hand merge's leftovers) does not block and raises nothing. A git failure while checking counts as a blocker (the merge is never started blind). When blocked it changes nothing: one event names the files per streak, and a gated group keeps its verdict, its lane stays in flight and it re-checks every 60 s, merging once clear (the staleness check against `verdict.mainSha` still runs then). After 10 consecutive blocked checks of the same lane (or the same ungated ticket) it files one action item (`createAction`) per streak; streaks are per lane, so other lanes' checks neither add to nor end it. An abort (`factory restart --force`, stop) ends the wait and leaves the ticket `done` for a fresh gate run.
- **`factory run --once`** performs one tick and returns; workers it started keep running and are adopted by the next dispatcher.
- **`factory feedback triage --done`** closes feedback that needs no ticket.
- **Repository without commits, or `isolation: "none"`:** one code ticket at a time runs in the main checkout; other tickets run in parallel.
- **`config.json` currently defines `"ceo"` twice** (a name string, then the settings object). JSON keeps the last, so the settings apply and the name is lost; `factory doctor` warns about duplicate top-level keys.
