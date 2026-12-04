// A worker stops only processes its own run started. The merge gate runs on the same machine under the same user, and
// its processes have the same names as a worker's (make, go, node): on 2026-12-02 a worker's `pkill` ended a job inside
// a running gate. This reads the command text, so it catches a shell command that names the processes to stop; it cannot
// catch a signal sent from inside a program or script the worker runs, or a command assembled at run time.
import fs from 'node:fs';

const BY_NAME = new Set(['pkill', 'killall', 'killall5', 'skill']);
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh']);
const KEYWORDS = new Set(['{', '}', '!', 'then', 'do', 'else', 'elif', 'if', 'while', 'until', 'time']);
// Commands that run another command, with the options of theirs that take a value in the next word.
const WRAPPERS = new Map(Object.entries({
  sudo: ['-u', '-g'], doas: ['-u'], nohup: [], setsid: [], exec: [], command: [], builtin: [], env: ['-u'], nice: ['-n'],
  ionice: ['-c', '-n'], stdbuf: ['-i', '-o', '-e'], timeout: ['-s', '-k', '--signal', '--kill-after'],
  xargs: ['-I', '-n', '-P', '-L', '-d', '-E', '-s', '-a'],
}));

const base = (word) => word.slice(word.lastIndexOf('/') + 1);

/** The index just past the `)` that closes the `(` at `open`, skipping quoted text. */
function closing(s, open) {
  let depth = 0;
  let heredoc = null;
  for (let i = open; i < s.length; i++) {
    const c = s[i];
    if (c === '\n' && heredoc) { // its body may hold any quote or parenthesis: skip to the closing word
      const m = new RegExp(`\n[ \\t]*${heredoc.replace(/\./g, '\\.')}(?![\\w.-])`).exec(s.slice(i));
      if (!m) break;
      i += m.index + m[0].length - 1;
      heredoc = null;
      continue;
    }
    const doc = c === '<' && /^<<-?\s*(["']?)([\w.-]+)\1/.exec(s.slice(i));
    if (doc) { heredoc = doc[2]; i += doc[0].length - 1; continue; }
    if (c === '\\') i++;
    else if (c === "'" || c === '"') { const end = s.indexOf(c, i + 1); if (end < 0) break; i = end; }
    else if (c === '(') depth++;
    else if (c === ')' && --depth === 0) return i + 1;
  }
  return s.length;
}

/**
 * The simple commands of a shell text, each a list of words with quotes removed; redirections are dropped, a command
 * substitution adds its own commands and stays in its word as `$()`. Not a full shell parser: enough to find who calls what.
 */
export function simpleCommands(s) {
  const out = [];
  let words = [];
  let word = null;
  let skipNext = false; // the word after a redirection is its file
  const heredocs = [];
  const add = (c) => { word = (word ?? '') + c; };
  const endWord = () => { if (word !== null) { if (skipNext) skipNext = false; else words.push(word); word = null; } };
  const endCommand = () => { endWord(); if (words.length) out.push(words); words = []; skipNext = false; };
  const substitute = (i) => { // `$(…)` or a backtick pair at i: returns the index of its last character
    if (s[i] === '`') {
      const end = s.indexOf('`', i + 1);
      out.push(...simpleCommands(s.slice(i + 1, end < 0 ? s.length : end)));
      add('$()');
      return end < 0 ? s.length : end;
    }
    const end = closing(s, i + 1);
    out.push(...simpleCommands(s.slice(i + 2, end - 1)));
    add('$()');
    return end - 1;
  };
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\') { if (s[i + 1] !== '\n') add(s[i + 1] ?? ''); i++; }
    else if (c === "'") { const end = s.indexOf("'", i + 1); add(s.slice(i + 1, end < 0 ? s.length : end)); i = end < 0 ? s.length : end; }
    else if (c === '"') {
      add('');
      for (i++; i < s.length && s[i] !== '"'; i++) {
        if (s[i] === '\\' && '"\\$`'.includes(s[i + 1])) add(s[++i]);
        else if (s[i] === '`' || (s[i] === '$' && s[i + 1] === '(')) i = substitute(i);
        else add(s[i]);
      }
    } else if (c === '`' || (c === '$' && s[i + 1] === '(')) i = substitute(i);
    else if (c === '#' && word === null) { while (i + 1 < s.length && s[i + 1] !== '\n') i++; }
    else if (c === '<' && s[i + 1] === '<' && s[i + 2] !== '<') { // here-document: its body is data, unless a shell reads it
      const m = /^<<-?\s*(["']?)([\w.-]+)\1/.exec(s.slice(i));
      if (!m) { i++; continue; }
      endWord();
      heredocs.push({ end: m[2], toShell: words.some((w) => SHELLS.has(base(w))) });
      i += m[0].length - 1;
    } else if (c === '<' || c === '>' || (c === '&' && s[i + 1] === '>')) {
      if (word !== null && /^\d+$/.test(word)) word = null; else endWord();
      while (i + 1 < s.length && '<>&|'.includes(s[i + 1])) i++;
      skipNext = true;
    } else if (c === '\n') {
      endCommand();
      while (heredocs.length) {
        const doc = heredocs.shift();
        const body = [];
        while (i + 1 < s.length) {
          let eol = s.indexOf('\n', i + 1);
          if (eol < 0) eol = s.length;
          const line = s.slice(i + 1, eol);
          i = eol;
          if (line.trim() === doc.end) break;
          body.push(line);
        }
        if (doc.toShell) out.push(...simpleCommands(body.join('\n')));
      }
    } else if (';|&()'.includes(c)) endCommand();
    else if (c === ' ' || c === '\t') endWord();
    else add(c);
  }
  endCommand();
  return out;
}

/** Whether the process carries this run's id in its environment, which everything a worker starts inherits. */
function startedByRun(pid, run) {
  if (!run) return false;
  try {
    return fs.readFileSync(`/proc/${pid}/environ`, 'utf8').split('\0').includes(`FACTORY_RUN_ID=${run}`);
  } catch {
    // No such process: there is nothing to stop. Without /proc, or for another user's process, nothing can be checked.
    return fs.existsSync('/proc/self') && !fs.existsSync(`/proc/${pid}`);
  }
}

/** Why a `kill` with these arguments may reach a process the worker did not start, or null. */
function killArgsReason(args, command, run) {
  let i = 0;
  let signal = null;
  if (args[0] === '-l' || args[0] === '-L') return null;
  if (args[0] === '-s' || args[0] === '-n') { signal = args[1]; i = 2; }
  else if (/^-(?!-$)\w+$/.test(args[0] ?? '')) { signal = args[0].slice(1); i = 1; }
  if (args[i] === '--') i++;
  if (signal === '0') return null; // only asks whether the process is there
  for (const target of args.slice(i)) {
    if (/^%/.test(target) || target === '$!' || target === '$$' || target === '0') continue;
    const name = /^\$\{?([A-Za-z_]\w*)\}?$/.exec(target)?.[1];
    if (name && new RegExp(`(^|[\\s;&|(])${name}=["']?\\$!`).test(command)) continue;
    if (!/^-?\d+$/.test(target)) return `kill ${target}: the guard cannot tell which process that is`;
    const pid = Math.abs(Number(target));
    if (pid <= 1) return `kill ${target} reaches every process`;
    if (!startedByRun(pid, run)) return `kill ${target}: that process was not started by this run`;
  }
  return null;
}

/** Why one simple command may stop another's processes, or null. */
function commandReason(words, command, run) {
  let i = 0;
  let viaXargs = false;
  for (;;) {
    while (i < words.length && (KEYWORDS.has(words[i]) || /^[A-Za-z_]\w*=/.test(words[i]))) i++;
    const valued = WRAPPERS.get(base(words[i] ?? ''));
    if (!valued) break;
    const wrapper = base(words[i++]);
    if (wrapper === 'command' && /^-[vV]$/.test(words[i] ?? '')) return null; // only looks the name up
    while (i < words.length && words[i].startsWith('-')) i += valued.includes(words[i]) ? 2 : 1;
    if (wrapper === 'timeout') i++; // the duration
    if (wrapper === 'xargs') viaXargs = true;
  }
  if (i >= words.length) return null;
  const name = base(words[i]);
  const args = words.slice(i + 1);
  if (BY_NAME.has(name)) return `${name} picks processes by name, the merge gate's among them`;
  if (name === 'fuser' && args.some((a) => /^-\w*k|^--kill$/.test(a))) return 'fuser -k stops whatever holds the file or port';
  if (name === 'kill') return viaXargs ? 'xargs kill stops whatever it is fed' : killArgsReason(args, command, run);
  if (SHELLS.has(name)) {
    const at = args.findIndex((a) => /^-\w*c$/.test(a));
    return at >= 0 && args[at + 1] ? killReason(args[at + 1], run) : null;
  }
  if (name === 'eval') return killReason(args.join(' '), run);
  if (name === 'find') {
    const at = args.findIndex((a) => a === '-exec' || a === '-execdir');
    const run1 = at >= 0 ? base(args[at + 1] ?? '') : '';
    return BY_NAME.has(run1) || run1 === 'kill' ? `find -exec ${run1} stops processes picked by the search` : null;
  }
  return null;
}

/**
 * Why a worker's shell command may stop processes it did not start, or null.
 * @param {string} command
 * @param {string|null} run the worker's FACTORY_RUN_ID
 */
export function killReason(command, run) {
  for (const words of simpleCommands(command)) {
    const why = commandReason(words, command, run);
    if (why) return why;
  }
  return null;
}
