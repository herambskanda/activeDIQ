#!/usr/bin/env python3
"""Run `go test` over the given packages, with the slow ones cut into parts that run side by side (merge plan 5.13).

Every test of a split package runs exactly once: the names come from `go test -list` on this very tree, so a new test is
included by itself. A package whose names cannot be listed (it does not build) runs unsplit. The other packages run
together as one `go test`, as before. Each process's output is printed in one piece when it ends, so the log reads like
`go test` output; a split package has one result line per part. Exit 1 when anything failed.

Gate mode (`--exactly-once`, used by `make test-go`): each part of a split package runs with `-json`, and the script then
proves from the events that every top-level test listed for the package started exactly once over all its parts and no
other test started; zero or two runs, or a part that vanished, fail the run with `EXACTLY-ONCE: ...` lines and exit 1.
The text it prints is the `go test` text a failure has (`--- FAIL:` blocks, `panic:`, `FAIL<TAB>pkg<TAB>time`), so
the gate's baseline comparison, retry of failed jobs and culprit finder read it as for an unsplit package. In gate mode
the other packages use `-p LIGHT_REST_P` (default 3; `make test-go` sets it to cores minus headroom, T-1615). At most LIGHT_SPLIT_WORKERS (3) parts plus `-p` (3) other
packages run at once: 6 `go test` processes at the very most, and 3 while only the parts remain.

Environment: LIGHT_SPLIT (package path endings to split; empty = split nothing), LIGHT_SPLIT_PARTS (default 3),
LIGHT_SPLIT_WORKERS (parts running at once, default 3), beside `-p LIGHT_REST_P` (default 2) for the other packages.

LIGHT_GO_CACHE=1 lets Go's own test cache answer: a package that passed and whose inputs did not change is not run again.
LIGHT_MINUTES_GO (a number of minutes above 0) limits the whole run: every package is then its own `go test` (so each
one that ends is known), what is still running at the limit is stopped and not judged, and one line
`light-incomplete go …` names it. Exit 1 when anything failed, else 124 when something was not checked.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

SLOW = 'internal/directory/inventory internal/directory/sync'
HERE = os.path.dirname(os.path.abspath(__file__))
READS = os.environ.get('TEST_READS_DIR')  # the full run of main records what each test binary opens (lib/testreads.mjs)
BASE = (['go', 'test'] + ([] if os.environ.get('LIGHT_GO_CACHE') == '1' else ['-count=1']) + ['-timeout', '45m']
        + (['-exec', os.path.join(HERE, 'test-reads-exec')] if READS else []))
NAME = re.compile(r'^(Test|Fuzz|Example)\w*$')
lock = threading.Lock()


def number(name, default):
    value = os.environ.get(name, '')
    return int(value) if value.isdigit() and int(value) > 0 else default


def minutes():
    try:
        return max(0.0, float(os.environ.get('LIGHT_MINUTES_GO') or 0))
    except ValueError:
        return 0.0


LIMIT = minutes()
DEADLINE = time.monotonic() + LIMIT * 60
unchecked = []


def run(argv, what=None):
    if LIMIT:
        left = (DEADLINE - time.monotonic()) / 60
        if left <= 0:
            unchecked.append(what)
            return 0
        argv = ['node', os.path.join(HERE, 'light-phase.mjs'), '%.4f' % left, '--'] + argv
    with tempfile.TemporaryFile() as out:
        code = subprocess.run(argv, stdout=out, stderr=subprocess.STDOUT).returncode
        if LIMIT and code == 124:
            unchecked.append(what)  # cut off: its output is not a result
            return 0
        out.seek(0)
        text = out.read()
    with lock:
        sys.stdout.buffer.write(text if text.endswith(b'\n') or not text else text + b'\n')
        sys.stdout.flush()
    return code


def run_json(argv, listed=None):
    """Run one part with -json. Returns (exit code, {top-level test: times started}, text for the log)."""
    with tempfile.TemporaryFile() as out:
        code = subprocess.run(argv + ['-json'], stdout=out, stderr=subprocess.STDOUT).returncode
        out.seek(0)
        lines = out.read().decode('utf-8', 'replace').split('\n')
    started, text, failed = {}, [], set()
    events = []
    for line in lines:
        try:
            ev = json.loads(line)
            assert isinstance(ev, dict)
        except (ValueError, AssertionError):
            if line:
                events.append(line)   # not a test event (build output, a crash of go itself): shown as it is
            continue
        events.append(ev)
        test = ev.get('Test')
        if ev.get('Action') == 'run' and test and '/' not in test:
            started[test] = started.get(test, 0) + 1
        if ev.get('Action') == 'fail' and test:
            failed.add(test.split('/')[0])
    for ev in events:
        if isinstance(ev, str):
            text.append(ev)
        elif ev.get('Action') == 'output' and (not ev.get('Test') or ev['Test'].split('/')[0] in failed):
            text.append(ev.get('Output', '').rstrip('\n'))
    with lock:
        sys.stdout.write('\n'.join(text) + '\n')
        sys.stdout.flush()
    return code, started


def exactly_once(package, listed, results):
    """Problems (strings) unless every listed top-level test started once over the parts of the package."""
    seen = {}
    for started in results:
        for name, n in started.items():
            seen[name] = seen.get(name, 0) + n
    problems = [f'EXACTLY-ONCE: {package}: {name} ran {seen.get(name, 0)} times, not once'
                for name in listed if seen.get(name, 0) != 1]
    problems += [f'EXACTLY-ONCE: {package}: {name} ran but is not in the package listing'
                 for name in sorted(seen) if name not in set(listed)]
    return problems


def names_of(package):
    listed = subprocess.run(['go', 'test', '-list', '.', package], capture_output=True, text=True)
    return [n for n in listed.stdout.split('\n') if NAME.match(n)] if listed.returncode == 0 else []


def main(packages, once=False):
    if packages == ['./...']:
        packages = subprocess.run(['go', 'list', './...'], capture_output=True, text=True, check=True).stdout.split()
    slow = os.environ.get('LIGHT_SPLIT', SLOW).split()
    parts, workers = number('LIGHT_SPLIT_PARTS', 3), number('LIGHT_SPLIT_WORKERS', 3)
    rest_p = number('LIGHT_REST_P', 3 if once else 2)
    split, rest, jobs = [], [], []
    for package in packages:
        names = names_of(package) if any(package == s or package.endswith('/' + s) for s in slow) else []
        if len(names) > 1:
            split.append((package, names, [names[i::parts] for i in range(min(parts, len(names)))]))
        else:
            rest.append(package)
    if not split and not LIMIT:
        return 1 if run(BASE + ['-p', str(number('LIGHT_REST_P', 3))] + rest) else 0
    for package, names, cut in split:
        print(f'light: {package}: {sum(map(len, cut))} tests in {len(cut)} parts', flush=True)
        jobs += [(package, names, BASE + ['-run', '^(%s)$' % '|'.join(part), package]) for part in cut]
    if LIMIT and not once:   # the light filter, with a time limit: every package is its own `go test`
        alone = [(BASE + [package], package) for package in rest]
        with ThreadPoolExecutor(max_workers=workers) as pool, ThreadPoolExecutor(max_workers=number('LIGHT_REST_P', 2) if split else 3) as aside:
            futures = [pool.submit(run, j[2], j[0] + ' (a part)') for j in jobs] + [aside.submit(run, *a) for a in alone]
            codes = [f.result() for f in futures]
    else:
        with ThreadPoolExecutor(max_workers=1) as aside, ThreadPoolExecutor(max_workers=workers) as pool:
            others = aside.submit(run, BASE + ['-p', str(rest_p)] + rest) if rest else None
            if once:
                results = list(pool.map(lambda j: run_json(j[2], j[1]), jobs))
            else:
                results = [(code, None) for code in pool.map(lambda j: run(j[2]), jobs)]
            codes = [c for c, _ in results]
            if others:
                codes.append(others.result())
        if once:
            for package, names, _ in split:
                mine = [r[1] for j, r in zip(jobs, results) if j[0] == package]
                for problem in exactly_once(package, names, mine):
                    print(problem, flush=True)
                    codes.append(1)
    if unchecked:
        print('light-incomplete go %d package run(s) did not finish within %g minutes: %s' % (len(unchecked), LIMIT, ' '.join(sorted(unchecked))), flush=True)
    if any(codes):
        return 1
    return 124 if unchecked else 0


def single_tests(names, packages):
    """The named top-level tests (comma separated) of `packages`: what the affected-only gate runs outside affected packages."""
    wanted = [n for n in names.split(',') if n]
    if not wanted or not packages:
        return 0
    if not all(NAME.match(n) for n in wanted):
        print('usage: --only takes test names', flush=True)
        return 1
    print(f'light: {len(wanted)} single test name(s) in {len(packages)} more package(s)', flush=True)
    if run(BASE + ['-p', '2', '-run', '^(%s)$' % '|'.join(wanted)] + packages, 'single tests'):
        return 1
    if 'single tests' not in unchecked:
        return 0
    print('light-incomplete go the single tests did not finish within %g minutes' % LIMIT, flush=True)
    return 124


def cli(argv):
    only, only_packages, args, once = '', [], [], False
    for a in argv:
        if a == '--exactly-once':
            once = True
        elif a.startswith('--only='):
            only = a[len('--only='):]
        elif a.startswith('--only-packages='):
            only_packages = a[len('--only-packages='):].split()
        else:
            args.append(a)
    if not args and not any(a.startswith('--only') for a in argv):
        sys.exit('usage: split-go-test.py [--exactly-once] [--only=Test,… --only-packages="pkg …"] <packages…>')
    if not args and not only:
        print('test-go: no package is affected', flush=True)
        return 0
    with ThreadPoolExecutor(max_workers=1) as beside:  # not one after the other: the slow packages take longest
        singles = beside.submit(single_tests, only, only_packages)
        first = main(args, once) if args else 0
        second = singles.result()
    return 1 if 1 in (first, second) else first or second


if __name__ == '__main__':
    sys.exit(cli(sys.argv[1:]))
