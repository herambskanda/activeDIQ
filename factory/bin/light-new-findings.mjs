#!/usr/bin/env node
// The light filter's early stop (merge plan 5.11): print the findings of a failed quick check on the merge result that the
// same check on main's commit does not have, read and compared exactly as the merge gate does it.
// Usage: light-new-findings.mjs <merge-result.log> <merge-result-dir> <main.log> <main-dir>
// Exit 0 and one finding per line (none = nothing new). Any other exit means "cannot tell": the filter then runs in full.
import fs from 'node:fs';
import { excuseRefFindings, extractFindings, newFindings } from '../lib/premerge.mjs';

const [headLog, headDir, baseLog, baseDir] = process.argv.slice(2);
if (!baseDir) { console.error('usage: light-new-findings.mjs <log> <dir> <main log> <main dir>'); process.exit(2); }
const read = (log, dir) => excuseRefFindings(extractFindings(fs.readFileSync(log, 'utf8'), [fs.realpathSync(dir), dir])).kept;
for (const f of newFindings(read(baseLog, baseDir), read(headLog, headDir))) console.log(f.key);
