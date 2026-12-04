// The Samba lab of a scratch worktree. A check takes down the lab it booted (lab/bin/lab-for-run.sh); one that was
// killed outright could not, and once its scratch worktree is gone nothing else knows of the lab. Only labs of a scratch
// worktree being dropped are touched, so a lab a developer started in a worktree of their own stays.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { appendEvent } from './store.mjs';

const docker = (args) => new Promise((resolve) => {
  execFile('docker', args, { timeout: 60_000, killSignal: 'SIGKILL' }, (err, stdout) => resolve({ code: err ? 1 : 0, out: String(stdout) }));
});

/** The compose project `lab/lab.mk` gives the lab of the worktree at `dir`. */
export const labProject = (dir) => `activediq-lab-${crypto.createHash('sha256').update(fs.realpathSync(dir)).digest('hex').slice(0, 8)}`;

/**
 * Remove what is left of the lab of the scratch worktree at `dir`. Docker is asked only when a lab was booted there
 * (`lab/.lab.env`, which a boot writes first and a clean takedown removes). Never throws.
 * @param {object} ctx `ctx.labDocker` replaces the `docker` command (tests)
 * @param {string} dir
 */
export async function removeScratchLab(ctx, dir) {
  try {
    if (!fs.existsSync(path.join(dir, 'lab', '.lab.env'))) return;
    const project = labProject(dir);
    const run = ctx.labDocker ?? docker;
    const removed = [];
    for (const [what, list, remove] of [['container', ['ps', '-aq'], ['rm', '-f', '-v']], ['network', ['network', 'ls', '-q'], ['network', 'rm']], ['volume', ['volume', 'ls', '-q'], ['volume', 'rm', '-f']]]) {
      const found = await run([...list, '--filter', `label=com.docker.compose.project=${project}`]);
      const ids = found.code === 0 ? found.out.split('\n').filter(Boolean) : [];
      if (ids.length && (await run([...remove, ...ids])).code === 0) removed.push(`${ids.length} ${what}(s)`);
    }
    await run(['rmi', `${project}-dc`]);
    if (removed.length) appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `removed the lab ${project} that a run left behind in ${path.basename(dir)}: ${removed.join(', ')}` });
  } catch { /* leftovers only: the run's own result stands */ }
}
