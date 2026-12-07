#!/usr/bin/env python3
"""Refuse a server log that holds the contents of a lab keytab (M1-F4 S1).

usage: python3 -I keytab-log-scan.py KEYTAB LOG

Exit 0: clean. Exit 1: the log holds keytab contents (nothing secret is printed, only what matched and where).
Exit 2: the scan could not run (empty or unreadable keytab or log): the caller must treat that as a refusal too.

A leak is any of:
  - the whole keytab file in base64 (standard or URL-safe alphabet);
  - any 16-byte window of the keytab that is not all printable ASCII, raw or as hex (either case).
Windows that are all printable text (realm, principal) are skipped: they are in a healthy log anyway.
The keytab PATH is not looked for: only its contents matter.
"""
import base64
import sys

WINDOW = 16


def printable(b: bytes) -> bool:
    return all(0x20 <= c <= 0x7E for c in b)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: keytab-log-scan.py KEYTAB LOG", file=sys.stderr)
        return 2
    try:
        with open(argv[1], "rb") as f:
            kt = f.read()
        with open(argv[2], "rb") as f:
            log = f.read()
    except OSError as e:
        print(f"keytab-log-scan: cannot read {e.filename}: {e.strerror}", file=sys.stderr)
        return 2
    if len(kt) < WINDOW:
        print("keytab-log-scan: the keytab is empty or too short to scan: refusing", file=sys.stderr)
        return 2

    hits: list[str] = []
    for name, enc in (("standard", base64.b64encode), ("urlsafe", base64.urlsafe_b64encode)):
        if enc(kt) in log:
            hits.append(f"the whole keytab in base64 ({name})")
    low = log.lower()
    for off in range(len(kt) - WINDOW + 1):
        w = kt[off : off + WINDOW]
        if printable(w):
            continue
        if w in log:
            hits.append(f"16 raw keytab bytes (keytab offset {off})")
        elif w.hex().encode() in low:
            hits.append(f"16 keytab bytes as hex (keytab offset {off})")
    if hits:
        print("keytab-log-scan: the log holds keytab contents: " + "; ".join(hits[:5]), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
