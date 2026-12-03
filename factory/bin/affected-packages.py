#!/usr/bin/env python3
"""Print the Go packages a merge result needs tested: the packages with changed files, everything that imports them
(transitively), and packages whose tests import any of those. Prints ALL for changes that can affect everything.

With --depends: print what a pass of that test run depends on, for the re-check of a pre-screen pass (lib/passcheck.mjs),
as two lines `light-depends <scope> <directories…>`: `affected` = everything the tested packages (and their tests) import,
`changed` = only what the changed packages (and their tests) import."""
import subprocess, sys, collections
depends = '--depends' in sys.argv
base = [a for a in sys.argv[1:] if a != '--depends'][0]
changed = subprocess.run(['git', 'diff', '--name-only', base, 'HEAD'], capture_output=True, text=True).stdout.split()
if any(f in ('go.mod', 'go.sum', 'Makefile') or f.endswith('.mk') or f.startswith('tools/ci/') for f in changed):
    print('light-depends affected ALL\nlight-depends changed ALL' if depends else 'ALL'); sys.exit(0)
fmt = '{{.ImportPath}}|{{.Dir}}|{{join .Imports ","}}|{{join .TestImports ","}}|{{join .XTestImports ","}}'
out = subprocess.run(['go', 'list', '-f', fmt, './...'], capture_output=True, text=True).stdout.splitlines()
root = subprocess.run(['git', 'rev-parse', '--show-toplevel'], capture_output=True, text=True).stdout.strip()
pk = {}
for line in out:
    ip, d, imps, timps, xt = (line.split('|') + ['', '', '', ''])[:5]
    pk[ip] = (d, set(filter(None, imps.split(','))), set(filter(None, (timps + ',' + xt).split(','))))
bydir = {d.replace(root + '/', ''): ip for ip, (d, _, _) in pk.items()}
hit = set()
for f in changed:
    parts = f.split('/')
    for i in range(len(parts) - 1, 0, -1):          # nearest package dir at or above the file
        ip = bydir.get('/'.join(parts[:i]))
        if ip: hit.add(ip); break
rev = collections.defaultdict(set)
for ip, (_, imps, _) in pk.items():
    for i in imps: rev[i].add(ip)
closure, todo = set(hit), list(hit)
while todo:
    for r in rev[todo.pop()]:
        if r not in closure: closure.add(r); todo.append(r)
for ip, (_, _, timps) in pk.items():
    if timps & closure: closure.add(ip)
def imported_by(start):
    """`start`, what its tests import, and everything any of those imports, as directories in this repository."""
    seen = set(start)
    for ip in start: seen |= pk[ip][2] & pk.keys()
    todo = list(seen)
    while todo:
        for i in pk[todo.pop()][1] & pk.keys():
            if i not in seen: seen.add(i); todo.append(i)
    return sorted(pk[ip][0].replace(root + '/', '') for ip in seen)
if depends:
    for scope, start in (('affected', closure), ('changed', hit)):
        print(' '.join(['light-depends', scope] + imported_by(start)))
else:
    print(' '.join(sorted(closure)))
