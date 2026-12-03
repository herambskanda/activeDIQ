#!/usr/bin/env node
// The light filter's comparison run on main (merge plan 5.13): print, one word per line, the `go test` command that re-runs
// only the tests that failed on the merge result, chosen exactly as the gate's own re-run chooses them. A package with no
// named failing test (build failure, panic, timeout) is run whole. Usage: light-main-argv.mjs <go-test.log>
// Exit 1 when the command cannot be built safely: the filter then re-runs the failed packages whole.
// With --nameless <go-test.log> <main-tests.log> it prints `FAIL <package>` for each package that failed on the merge
// result without naming a test and did not fail on main.
import fs from 'node:fs';
import { failedGoTests, goTestRetryArgv } from '../lib/premerge.mjs';

if (process.argv[2] === '--nameless') {
  const [head, main] = process.argv.slice(3, 5).map((f) => failedGoTests(fs.readFileSync(f, 'utf8')));
  for (const [name, tests] of head) if (!tests.size && !main.has(name)) console.log(`FAIL ${name}`);
  process.exit(0);
}
const argv = process.argv[2] ? goTestRetryArgv(fs.readFileSync(process.argv[2], 'utf8')) : null;
if (!argv) process.exit(1);
console.log(argv.join('\n'));
