#!/usr/bin/env node
// Run one phase of the light filter under its own time limit. Usage: light-phase.mjs <minutes> [--completed-only] -- <cmd…>
// Exit: the command's own code, or 124 when the limit ended it. Only the processes this command started are signalled
// (the tree under it, read from /proc), and the command stays in the caller's process group, so a stop of the whole
// run still reaches everything.
// With --completed-only the output is held back and, when the limit ends the command, only what finished checks printed
// comes out: the text up to the last report of a check that ended on its own (a make error that no signal caused, or the
// prescreen's `== prescreen: <target> ok|FAILED` line). A check cut off half way must not turn into findings.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseStat } from '../lib/stallwatch.mjs';

const args = process.argv.slice(2);
const split = args.indexOf('--');
const minutes = Number(args[0]);
const argv = split < 0 ? [] : args.slice(split + 1);
if (!(minutes > 0) || !argv.length) { console.error('usage: light-phase.mjs <minutes> [--completed-only] -- <command…>'); process.exit(2); }
const held = args.slice(1, split).includes('--completed-only');

const ENDED = /^make(?:\[\d+\])?: \*\*\* \[[^\]\n]*\] (.*)$/;
const BY_SIGNAL = /^(?:Terminated|Killed|Interrupt|Hangup|Error (?:137|143))\b/;
const MARK = /^== prescreen: \S+ (?:ok|FAILED) \(/;
function completed(text) {
  let out = '';
  let block = '';
  for (const line of text.split('\n')) {
    const end = ENDED.exec(line);
    if (end && BY_SIGNAL.test(end[1])) { block = ''; continue; }
    block += `${line}\n`;
    if (end || MARK.test(line)) { out += block; block = ''; }
  }
  return out;
}

/** `root` and everything under it, parents first. */
function tree(root) {
  const children = new Map();
  for (const name of fs.readdirSync('/proc')) {
    if (!/^\d+$/.test(name)) continue;
    let stat = null;
    try { stat = parseStat(fs.readFileSync(`/proc/${name}/stat`, 'utf8')); } catch { /* gone */ }
    if (stat) children.set(stat.ppid, [...(children.get(stat.ppid) ?? []), Number(name)]);
  }
  const out = [root];
  for (let i = 0; i < out.length; i++) out.push(...(children.get(out[i]) ?? []));
  return out;
}
const signal = (pids, sig) => { for (const pid of pids) try { process.kill(pid, sig); } catch { /* gone */ } };

const scratch = held ? fs.mkdtempSync(path.join(os.tmpdir(), 'light-phase-')) : null;
const file = held ? path.join(scratch, 'out') : null;
const fd = held ? fs.openSync(file, 'w') : null;
const child = spawn(argv[0], argv.slice(1), { stdio: held ? ['ignore', fd, fd] : 'inherit' });
let overdue = false;
let hunted = [];
const timer = setTimeout(() => {
  overdue = true;
  hunted = tree(child.pid);
  signal(hunted, 'SIGTERM');
  setTimeout(() => signal(hunted, 'SIGKILL'), 5000).unref();
}, minutes * 60_000);
child.on('error', (err) => { console.error(`light-phase: could not start ${argv[0]}: ${err.message}`); process.exit(127); });
child.on('exit', (code) => {
  clearTimeout(timer);
  if (overdue) signal(hunted, 'SIGKILL'); // whatever of the tree ignored the first signal
  if (held) {
    const text = fs.readFileSync(file, 'utf8');
    fs.rmSync(scratch, { recursive: true, force: true });
    process.stdout.write(overdue ? completed(text) : text);
  }
  process.exitCode = overdue ? 124 : code ?? 1;
});
