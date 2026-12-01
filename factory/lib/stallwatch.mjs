// Hung-job detector for the pre-merge gate (Step 1d). A gate run is `make -k -j2 -O ci`, and with `make -O` a target's
// output appears only when the target ends: `test-go` is silent for 50-95 minutes, so "no output" says nothing. This
// watches what the process tree does instead, and says "stalled" only when NOTHING moved for the whole window:
//   - CPU time of any process in the tree (the group the run leads, plus every descendant) went up,
//   - a process in the tree appeared or ended,
//   - the write/read bytes of any process in the tree (/proc/<pid>/io) went up,
//   - the run log grew,
//   - Docker did work: the tests start PostgreSQL containers and then wait on them, and the work happens outside the
//     tree. The test harness labels each container with the pid of its owner (`activediq.harness.pid`), so one
//     `docker ps` per sample (8 s limit) names the containers owned by a process of this run; while one of those burns
//     CPU, or appears or ends, the run is alive. While a `docker` client is in the tree (a pull or a start), dockerd and
//     containerd CPU counts too. When the owners cannot be listed (no Docker CLI, a slow daemon) every container on the
//     host counts, which can only keep a run alive longer. If Docker is present but container CPU cannot be read, the
//     run is treated as alive, never as hung.
// A stall is "could not judge", never a verdict: the caller kills the run and throws, nothing is passed or refused.
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';

/** Docker CPU (all containers, dockerd, containerd) must rise by this fraction of a core, averaged over a sample, to count as work. */
export const DOCKER_BUSY_FRACTION = 0.02;
export const DEFAULT_STALL_MINUTES = 25;
export const OWNER_LABEL = 'activediq.harness.pid';

/** Containers labelled by the test harness: id -> owner pid; null when Docker cannot be asked in time. */
export function listHarnessContainers({ timeoutMs = 8000 } = {}) {
  return new Promise((resolve) => {
    execFile('docker', ['ps', '--no-trunc', '--filter', 'label=activediq.harness=1', '--format', `{{.ID}} {{.Label "${OWNER_LABEL}"}}`], { timeout: timeoutMs, killSignal: 'SIGKILL' }, (err, out) => {
      if (err) { resolve(null); return; }
      const map = new Map();
      for (const line of String(out).split('\n')) { const [id, pid] = line.trim().split(' '); if (/^[0-9a-f]{64}$/.test(id ?? '')) map.set(id, Number(pid)); }
      resolve(map);
    });
  });
}

const CLK_TCK = 100; // Linux USER_HZ; fixed at 100 on every platform Node runs on

/**
 * One /proc/<pid>/stat as {ppid, pgrp, cpu (ticks), start, comm}; null when it cannot be read or parsed.
 * @param {string} text
 */
export function parseStat(text) {
  const close = text.lastIndexOf(')');
  const open = text.indexOf('(');
  if (open < 0 || close < open) return null;
  const f = text.slice(close + 2).split(' ');
  const n = (i) => Number(f[i]);
  const ppid = n(1); const pgrp = n(2); const cpu = n(11) + n(12) + n(13) + n(14); const start = f[19];
  if (![ppid, pgrp, cpu].every(Number.isFinite) || start === undefined) return null;
  return { ppid, pgrp, cpu, start, comm: text.slice(open + 1, close) };
}

const readIo = (file) => {
  try {
    let sum = 0;
    for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
      const m = /^(rchar|wchar|write_bytes):\s+(\d+)/.exec(line);
      if (m) sum += Number(m[2]);
    }
    return sum;
  } catch { return null; } // another user's process, or gone
};

/**
 * Whether this host can be watched at all (a readable Linux /proc).
 * @param {string} [procRoot]
 */
export function procAvailable(procRoot = '/proc') {
  try { return parseStat(fs.readFileSync(path.join(procRoot, 'self', 'stat'), 'utf8')) !== null; } catch { return false; }
}

/**
 * Samples one run's process tree. `sample()` returns how long nothing has moved; the caller compares it with the window.
 */
export class StallWatch {
  /**
   * @param {object} o
   * @param {number} o.rootPid the leader of the run's process group (the spawned make)
   * @param {string} [o.logFile] growth of this file is progress
   * @param {() => number} [o.now]
   * @param {string} [o.procRoot]
   * @param {string[]} [o.cgroupRoots] directories whose docker-*.scope (or <64 hex>) children are container cgroups
   * @param {string} [o.dockerSocket] its presence means Docker may be in use
   */
  constructor({ rootPid, logFile = null, now = Date.now, procRoot = '/proc', cgroupRoots = ['/sys/fs/cgroup/system.slice', '/sys/fs/cgroup/docker'], dockerSocket = '/var/run/docker.sock', listOwned = listHarnessContainers }) {
    this.rootPid = rootPid; this.logFile = logFile; this.now = now; this.procRoot = procRoot;
    this.cgroupRoots = cgroupRoots; this.dockerSocket = dockerSocket; this.listOwned = listOwned;
    this.owners = null; // container id -> owner pid, as of the last refresh(); null = unknown
    this.procs = null; // pid -> {id, cpu, io} from the last sample
    this.logSize = -1;
    this.containers = null; // container id -> cpu microseconds
    this.dockerCpu = null; // ticks of dockerd + containerd
    this.lastAt = now();
    this.lastProgressAt = this.lastAt;
    this.treeSize = 0;
    this.why = 'start';
  }

  /** @returns {Map<number, {ppid: number, pgrp: number, cpu: number, start: string, comm: string}>} every readable process */
  #scan() {
    const all = new Map();
    let names;
    try { names = fs.readdirSync(this.procRoot); } catch { return all; }
    for (const name of names) {
      if (!/^\d+$/.test(name)) continue;
      try {
        const st = parseStat(fs.readFileSync(path.join(this.procRoot, name, 'stat'), 'utf8'));
        if (st) all.set(Number(name), st);
      } catch { /* gone, or not ours to read */ }
    }
    return all;
  }

  /** The run's processes: its process group and everything descended from the leader. */
  #tree(all) {
    const kids = new Map();
    for (const [pid, st] of all) { if (!kids.has(st.ppid)) kids.set(st.ppid, []); kids.get(st.ppid).push(pid); }
    const tree = new Set();
    const queue = [this.rootPid];
    while (queue.length) {
      const pid = queue.pop();
      if (tree.has(pid)) continue;
      tree.add(pid);
      queue.push(...(kids.get(pid) ?? []));
    }
    for (const [pid, st] of all) if (st.pgrp === this.rootPid) tree.add(pid);
    for (const pid of [...tree]) if (!all.has(pid)) tree.delete(pid);
    return tree;
  }

  /** @returns {{ids: Map<string, number>|null}} container id -> cpu usec; null when Docker may be running but cannot be seen */
  #containers() {
    const ids = new Map();
    let readable = false;
    for (const root of this.cgroupRoots) {
      let entries;
      try { entries = fs.readdirSync(root); } catch { continue; }
      for (const e of entries) {
        const m = /^(?:docker-)?([0-9a-f]{64})(?:\.scope)?$/.exec(e);
        if (!m) continue;
        try {
          const usage = /^usage_usec (\d+)/m.exec(fs.readFileSync(path.join(root, e, 'cpu.stat'), 'utf8'));
          if (usage) { ids.set(m[1], Number(usage[1])); readable = true; }
        } catch { /* ended between the listing and the read */ }
      }
    }
    if (readable || ids.size) return ids;
    let dockerHere = false;
    try { dockerHere = fs.existsSync(this.dockerSocket); } catch { /* no socket */ }
    // Docker is installed but no container cgroup could be read: either there are no containers or we cannot see them.
    // Telling these apart would need `docker ps`; the safe answer is "cannot tell".
    const anyScope = this.cgroupRoots.some((r) => { try { return fs.readdirSync(r).some((e) => /docker|[0-9a-f]{64}/.test(e)); } catch { return false; } });
    return dockerHere && anyScope ? null : ids;
  }

  /** Ask Docker which harness containers exist. Never throws; a failure means "unknown". */
  async refresh() {
    let dockerHere = false;
    try { dockerHere = fs.existsSync(this.dockerSocket); } catch { /* no socket */ }
    if (!dockerHere) { this.owners = null; return; }
    try { this.owners = await this.listOwned(); } catch { this.owners = null; }
  }

  /**
   * Take one sample (call `refresh()` first).
   * @returns {{idleMs: number, progress: boolean, why: string, treeSize: number}} `idleMs` is the time since anything moved
   */
  sample() {
    const t = this.now();
    const elapsed = Math.max(1, t - this.lastAt);
    const reasons = [];
    const all = this.#scan();
    const tree = this.#tree(all);
    this.treeSize = tree.size;

    const next = new Map();
    for (const pid of tree) {
      const st = all.get(pid);
      const id = `${pid}:${st.start}`;
      next.set(pid, { id, cpu: st.cpu, io: readIo(path.join(this.procRoot, String(pid), 'io')) });
    }
    if (!this.procs) reasons.push('first sample'); // the baseline: the window starts here, not at spawn
    if (this.procs) {
      for (const [pid, cur] of next) {
        const old = this.procs.get(pid);
        if (!old || old.id !== cur.id) { reasons.push(`process ${pid} started`); continue; }
        if (cur.cpu > old.cpu) reasons.push(`process ${pid} used CPU`);
        else if (cur.io !== null && old.io !== null && cur.io > old.io) reasons.push(`process ${pid} did I/O`);
      }
      for (const [pid, old] of this.procs) { const cur = next.get(pid); if (!cur || cur.id !== old.id) reasons.push(`process ${pid} ended`); }
    }
    this.procs = next;

    if (this.logFile) {
      let size = -1;
      try { size = fs.statSync(this.logFile).size; } catch { /* not there yet */ }
      if (this.logSize >= 0 && size !== this.logSize) reasons.push('the log grew');
      if (size >= 0) this.logSize = size;
    }

    let boxes = this.#containers();
    let dockerTicks = 0;
    const owned = this.owners ? new Set([...this.owners].filter(([, pid]) => tree.has(pid)).map(([id]) => id)) : null;
    const dockerClient = [...tree].some((pid) => all.get(pid).comm === 'docker');
    if (!owned || dockerClient) for (const st of all.values()) if (st.comm === 'dockerd' || st.comm === 'containerd') dockerTicks += st.cpu;
    if (owned && boxes) {
      // A container this run owns whose CPU cannot be read cannot be judged: the run is treated as alive.
      if ([...owned].some((id) => !boxes.has(id)) && owned.size) boxes = null;
      else boxes = new Map([...boxes].filter(([id]) => owned.has(id)));
    }
    if (boxes === null) {
      reasons.push('containers cannot be seen, so the run is treated as alive');
    } else {
      if (this.containers) {
        let usec = 0;
        for (const [id, cpu] of boxes) {
          if (!this.containers.has(id)) reasons.push('a container started');
          else if (cpu > this.containers.get(id)) usec += cpu - this.containers.get(id);
        }
        for (const id of this.containers.keys()) if (!boxes.has(id)) reasons.push('a container ended');
        const usedMs = usec / 1000 + (this.dockerCpu === null ? 0 : Math.max(0, dockerTicks - this.dockerCpu) * (1000 / CLK_TCK));
        if (usedMs >= elapsed * DOCKER_BUSY_FRACTION) reasons.push('Docker is busy');
      }
      this.containers = boxes;
    }
    this.dockerCpu = dockerTicks;

    this.lastAt = t;
    if (reasons.length) { this.lastProgressAt = t; this.why = reasons[0]; }
    return { idleMs: t - this.lastProgressAt, progress: reasons.length > 0, why: this.why, treeSize: this.treeSize };
  }
}
