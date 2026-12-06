// `ticket advance` runs the code of the factory it records in, not of the checkout it was started
// from: a worker calls `factory/bin/factory` in its own worktree, and the pre-done check must be the
// main checkout's, whatever the ticket branch holds.
import fs from 'node:fs';
import path from 'node:path';

const real = (p) => { try { return fs.realpathSync(p); } catch { return null; } };

/**
 * The `bin/factory` this command must be handed to, or null to run it here.
 * @param {string[]} argv arguments after the program name
 * @param {NodeJS.ProcessEnv} env
 * @param {string} self the running bin/factory
 */
export function homeBin(argv, env, self) {
  if (argv[0] !== 'ticket' || argv[1] !== 'advance' || !env.FACTORY_HOME || env.FACTORY_DELEGATED) return null;
  const home = real(path.join(env.FACTORY_HOME, 'bin', 'factory'));
  return home && home !== real(self) ? home : null;
}
