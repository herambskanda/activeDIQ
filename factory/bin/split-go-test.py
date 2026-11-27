#!/usr/bin/env python3
"""Run `go test` over the given packages, with the slow ones cut into parts that run side by side (merge plan 5.13).

Every test of a split package runs exactly once: the names come from `go test -list` on this very tree, so a new test is
included by itself. A package whose names cannot be listed (it does not build) runs unsplit. The other packages run
together as one `go test`, as before. Each process's output is printed in one piece when it ends, so the log reads like
`go test` output; a split package has one result line per part. Exit 1 when anything failed.

Environment: LIGHT_SPLIT (package path endings to split; empty = split nothing), LIGHT_SPLIT_PARTS (default 3),
LIGHT_SPLIT_WORKERS (parts running at once, default 3), beside `-p LIGHT_REST_P` (default 2) for the other packages.
"""
import os
import re
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor

SLOW = 'internal/directory/inventory internal/directory/sync'
BASE = ['go', 'test', '-count=1', '-timeout', '45m']
NAME = re.compile(r'^(Test|Fuzz|Example)\w*$')
lock = threading.Lock()


def number(name, default):
    value = os.environ.get(name, '')
    return int(value) if value.isdigit() and int(value) > 0 else default


def run(argv):
    with tempfile.TemporaryFile() as out:
        code = subprocess.run(argv, stdout=out, stderr=subprocess.STDOUT).returncode
        out.seek(0)
        text = out.read()
    with lock:
        sys.stdout.buffer.write(text if text.endswith(b'\n') or not text else text + b'\n')
        sys.stdout.flush()
    return code


def names_of(package):
    listed = subprocess.run(['go', 'test', '-list', '.', package], capture_output=True, text=True)
    return [n for n in listed.stdout.split('\n') if NAME.match(n)] if listed.returncode == 0 else []


def main(packages):
    if packages == ['./...']:
        packages = subprocess.run(['go', 'list', './...'], capture_output=True, text=True, check=True).stdout.split()
    slow = os.environ.get('LIGHT_SPLIT', SLOW).split()
    parts, workers = number('LIGHT_SPLIT_PARTS', 3), number('LIGHT_SPLIT_WORKERS', 3)
    split, rest, jobs = [], [], []
    for package in packages:
        names = names_of(package) if any(package == s or package.endswith('/' + s) for s in slow) else []
        if len(names) > 1:
            split.append((package, [names[i::parts] for i in range(min(parts, len(names)))]))
        else:
            rest.append(package)
    if not split:
        return 1 if run(BASE + ['-p', '3'] + rest) else 0
    for package, cut in split:
        print(f'light: {package}: {sum(map(len, cut))} tests in {len(cut)} parts', flush=True)
        jobs += [BASE + ['-run', '^(%s)$' % '|'.join(part), package] for part in cut]
    with ThreadPoolExecutor(max_workers=1) as aside, ThreadPoolExecutor(max_workers=workers) as pool:
        others = aside.submit(run, BASE + ['-p', str(number('LIGHT_REST_P', 2))] + rest) if rest else None
        codes = list(pool.map(run, jobs))
        if others:
            codes.append(others.result())
    return 1 if any(codes) else 0


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit('usage: split-go-test.py <packages…>')
    sys.exit(main(sys.argv[1:]))
