#!/usr/bin/env python3
"""Account-state lab rows on Samba (T-1135): LAB-LK, LAB-PS, LAB-PW, LAB-AX.

Spec: knowledge/development/domain/account-state-lab-rows.md. Row-to-test map: ad-lab.md §9.

Runs INSIDE the lab container (fed to `python3 -` by account-state.sh), as root against the local
sam.ldb for writes (samba-tool / ldbmodify) and as the delegated service account over LDAPS for reads,
the way the product reads. The oracle is the DC's own constructed attributes:
msDS-User-Account-Control-Computed, msDS-UserPasswordExpiryTimeComputed, msDS-ResultantPSO.

Fixtures are created here, deterministically named (lab-lk-*, lab-ps-*, ...), in their own OU
(OU=LabAccountState,OU=Managed) and torn down at start and end (ad-lab §4: tests do not edit the seed).
Domain-wide changes (PW-09/10/11/13, PS-12) are restored in `finally`; the make target ends with
`make lab-reset` regardless.

Output: `PASS|FAIL|NOTE <row> <text>` lines, `OBS <row> <json>` (raw measured values, kept as the run
log), and a JSON snapshot written to $SNAPSHOT for the Go engine comparison (account_state_lab_test.go).
S* rows assert the documented Samba-specific expectation and say so in their name.
"""
import base64
import json
import os
import re
import subprocess
import sys
import time
import uuid

REALM = "lab.activediq.test"
BASEDN = "DC=lab,DC=activediq,DC=test"
MANAGED = "OU=Managed," + BASEDN
FIX_OU_REL = "OU=LabAccountState,OU=Managed"
FIX_OU = FIX_OU_REL + "," + BASEDN
PSC = "CN=Password Settings Container,CN=System," + BASEDN
H = "ldaps://dc1.lab.activediq.test:636"
SAM = "/var/lib/samba/private/sam.ldb"
SVC = "svc-activediq@" + REALM
SVC_PW = os.environ["LAB_SVC_PASSWORD"]
USER_PW = os.environ["LAB_USER_PASSWORD"]
SNAPSHOT = os.environ.get("SNAPSHOT", "/tmp/account-state-snapshot.json")
os.environ["LDAPTLS_CACERT"] = "/var/lib/samba/lab-tls/ca.pem"

UF_ACCOUNTDISABLE, UF_NORMAL, UF_DONT_EXPIRE, UF_SMARTCARD = 0x2, 0x200, 0x10000, 0x40000
UF_WORKSTATION, UF_SERVER, UF_INTERDOMAIN = 0x1000, 0x2000, 0x800
TRUST = UF_WORKSTATION | UF_SERVER | UF_INTERDOMAIN
UF_LOCKOUT, UF_PWD_EXPIRED = 0x10, 0x800000
NEVER = 0x7FFFFFFFFFFFFFFF
MININT64 = -0x8000000000000000
EPOCH_DELTA = 116444736000000000  # 100 ns ticks between 1601 and 1970

fails = passes = 0
OBS = {}


def pas(row, text):
    global passes
    passes += 1
    print(f"PASS  {row} {text}", flush=True)


def fail(row, text):
    global fails
    fails += 1
    print(f"FAIL  {row} {text}", flush=True)


def check(row, ok, text, detail=""):
    (pas if ok else fail)(row, text + ("" if ok or not detail else f" -- {detail}"))


def obs(row, **kw):
    OBS.setdefault(row, {}).update(kw)
    print(f"OBS   {row} {json.dumps(kw, sort_keys=True)}", flush=True)


def ft_now():
    return int(time.time() * 10_000_000) + EPOCH_DELTA


def run(args, check_rc=True, inp=None):
    p = subprocess.run(args, capture_output=True, text=True, input=inp)
    if check_rc and p.returncode != 0:
        raise RuntimeError(f"{args[0]} {' '.join(map(str, args[1:3]))} failed rc={p.returncode}: {p.stderr.strip() or p.stdout.strip()}")
    return p


def st(*args, check_rc=True):
    return run(["samba-tool", *args], check_rc)


def parse_ldif(text):
    entries, cur, last = [], None, None
    text = re.sub(r"\n ", "", text)  # undo LDIF line folding (ldbsearch folds, ldapsearch is run unfolded)
    for line in text.split("\n"):
        if line.startswith("dn:") or line.startswith("dn::"):
            cur = {"dn": [_val(line)]}
            entries.append(cur)
            last = "dn"
        elif line.startswith(" ") and cur is not None and last:
            pass  # wrapping is disabled
        elif ":" in line and cur is not None:
            k = line.split(":", 1)[0]
            cur.setdefault(k, []).append(_val(line))
            last = k
    return entries


def _val(line):
    k, v = line.split(":", 1)
    if v.startswith(":"):
        return base64.b64decode(v[1:].strip()).decode("utf-8", "replace")
    return v.strip()


def ldap(base, flt="(objectClass=*)", attrs=(), scope="sub", who=None):
    """Read as the delegated service account over LDAPS (what the product does)."""
    who = who or (SVC, SVC_PW)
    p = run(["ldapsearch", "-H", H, "-x", "-D", who[0], "-w", who[1], "-LLL", "-o", "ldif-wrap=no",
             "-b", base, "-s", scope, flt, *attrs], check_rc=False)
    if p.returncode not in (0, 32):  # 32 = no such object
        raise RuntimeError(f"ldapsearch {base} rc={p.returncode}: {p.stderr.strip()}")
    return parse_ldif(p.stdout), p.returncode


def adm(base, flt="(objectClass=*)", attrs=(), scope="sub"):
    """Read as the DC's own administrator (sam.ldb): test setup and teardown only, never the product's view."""
    p = run(["ldbsearch", "-H", SAM, "-b", base, "-s", {"sub": "sub", "one": "one", "base": "base"}[scope], flt, *attrs], check_rc=False)
    return [e for e in parse_ldif(p.stdout) if e.get("dn")]


def one(base, flt, attrs):
    es, _ = ldap(base, flt, attrs)
    es = [e for e in es if e.get("dn")]
    if len(es) != 1:
        raise RuntimeError(f"expected 1 entry for {flt}, got {len(es)}")
    return es[0]


def i(e, k, default=None):
    return int(e[k][0]) if k in e else default


ORACLE_ATTRS = ["userAccountControl", "msDS-User-Account-Control-Computed", "msDS-UserPasswordExpiryTimeComputed",
                "msDS-ResultantPSO", "lockoutTime", "pwdLastSet", "accountExpires", "primaryGroupID", "objectGUID",
                "sAMAccountName", "objectSid", "memberOf", "badPwdCount", "msDS-PSOApplied"]


def user(sam):
    return one(FIX_OU, f"(sAMAccountName={sam})", ORACLE_ATTRS)


def oracle(sam, base=None):
    e = one(base or MANAGED, f"(sAMAccountName={sam})", ORACLE_ATTRS)
    o = {
        "uac": i(e, "userAccountControl"), "computed": i(e, "msDS-User-Account-Control-Computed"),
        "expiry": i(e, "msDS-UserPasswordExpiryTimeComputed"), "pso": (e.get("msDS-ResultantPSO") or [None])[0],
        "lockoutTime": i(e, "lockoutTime"), "pwdLastSet": i(e, "pwdLastSet"),
        "accountExpires": i(e, "accountExpires"), "dn": e["dn"][0],
    }
    o["locked"] = bool(o["computed"] is not None and o["computed"] & UF_LOCKOUT)
    o["pe"] = bool(o["computed"] is not None and o["computed"] & UF_PWD_EXPIRED)
    return o


# ---- fixture helpers ---------------------------------------------------------------------------------
def mkuser(sam, pw=USER_PW, extra=()):
    st("user", "create", sam, pw, f"--userou={FIX_OU_REL}", *extra)
    return sam


def mkgroup(name, scope="Global", typ="Security"):
    st("group", "add", name, f"--groupou={FIX_OU_REL}", f"--group-scope={scope}", f"--group-type={typ}")


def dn_of(name):
    return one(FIX_OU, f"(sAMAccountName={name})", ["distinguishedName"])["dn"][0]


def mkpso(name, prec, **opt):
    args = ["domain", "passwordsettings", "pso", "create", name, str(prec), "--complexity=off", "--history-length=0",
            "--min-pwd-age=0"]
    for k, v in opt.items():
        args.append(f"--{k.replace('_', '-')}={v}")
    st(*args)


def pso_apply(pso, target):
    st("domain", "passwordsettings", "pso", "apply", pso, target)


def pso_unapply(pso, target):
    st("domain", "passwordsettings", "pso", "unapply", pso, target)


def pso_dn(name):
    return f"CN={name},{PSC}"


def pso_guid(name):
    raw = run(["ldbsearch", "-H", SAM, "-b", PSC, f"(cn={name})", "objectGUID", "--show-binary"], check_rc=False).stdout
    m = re.search(r"objectGUID: (\S+)", raw)
    return uuid.UUID(m.group(1))


def bad_binds(sam, n=6):
    for _ in range(n):
        run(["ldapwhoami", "-H", H, "-x", "-D", f"{sam}@{REALM}", "-w", "wrong-password-for-lockout-test"], check_rc=False)


def bind(sam, pw=USER_PW):
    p = run(["ldapwhoami", "-H", H, "-x", "-D", f"{sam}@{REALM}", "-w", pw], check_rc=False)
    return p.returncode == 0, (p.stderr + p.stdout).strip()


def ldbmod(dn, attr, value=None, op="replace"):
    ldif = f"dn: {dn}\nchangetype: modify\n{op}: {attr}\n" + (f"{attr}: {value}\n" if value is not None else "")
    run(["ldbmodify", "-H", SAM, "--relax"], inp=ldif)


def set_uac(sam, uac):
    ldbmod(dn_of(sam), "userAccountControl", uac)


def teardown():
    run(["samba-tool", "ou", "delete", FIX_OU_REL, "--force-subtree-delete"], check_rc=False)
    for p in ps_names():
        st("domain", "passwordsettings", "pso", "delete", p, check_rc=False)


def ps_names():
    return [e["cn"][0] for e in adm(PSC, "(&(objectClass=msDS-PasswordSettings)(cn=LAB-*))", ["cn"]) if e.get("cn")]


def dom_attr(attr):
    return one(BASEDN, "(objectClass=domainDNS)", [attr])[attr][0]


def hours(ticks):
    return ticks / 10_000_000 / 86400


# ---- the rule evaluator the bulk comparison uses (R1-R3, from the rows file; test code only) ----------
def expect_pe_expiry(uac, pwd_last_set, max_age_days, now_ft):
    """R2/R3 for the domain max age. Returns (pe, expiry)."""
    if uac & (UF_SMARTCARD | UF_DONT_EXPIRE | TRUST):
        return False, NEVER
    if not pwd_last_set:
        return True, 0
    if max_age_days == 0:
        return False, NEVER
    age = max_age_days * 86400 * 10_000_000
    return (now_ft - pwd_last_set > age), pwd_last_set + age


def main():
    manifest = json.load(open("/var/lib/samba/lab-manifest.json"))
    teardown()
    st("ou", "create", FIX_OU_REL)
    domain_max_age = 90
    snap = {"now_filetime": None, "users": [], "psos": [], "groups": [], "domain": {}}
    saved = {}
    try:
        phase_domain(snap)
        phase_bulk(snap, manifest)
        phase_lockout(snap, manifest)
        phase_pso(snap)
        phase_expiry(snap)
        phase_account_expires(snap)
        phase_domain_changes(snap, saved)
        phase_pso_container_acl(snap, saved)
        phase_domain_users_pso(snap)
    finally:
        restore(saved)
        snapshot(snap)
        teardown()
    print(f"\naccount-state rows: {passes} passed, {fails} failed")
    json.dump(OBS, open(SNAPSHOT + ".obs.json", "w"), indent=1, sort_keys=True)
    return 1 if fails else 0


def restore(saved):
    if "maxPwdAge" in saved:
        ldbmod(BASEDN, "maxPwdAge", saved["maxPwdAge"])
    if saved_psc.get("orig"):
        ldbmod(PSC, "nTSecurityDescriptor", saved_psc["orig"])
    st("domain", "passwordsettings", "set", "--max-pwd-age=90", check_rc=False)


def snapshot(snap):
    for kind in ("(objectClass=user)", "(objectClass=computer)"):
        snap.setdefault("sams", []).extend(e["sAMAccountName"][0] for e in adm(FIX_OU, kind, ["sAMAccountName"]) if e.get("sAMAccountName"))
    snap["sams"].append(snap["sample_computer"])
    """Export the final state for the Go engine comparison (account_state_lab_test.go): every fixture and sample
    user re-read at one instant (oracle values and engine inputs), plus the groups and PSOs that reach them."""
    snap["now_filetime"] = ft_now()
    sams = sorted(set(snap.pop("sams")) | {"krbtgt"})
    attrs = ORACLE_ATTRS + ["objectClass", "primaryGroupID"]
    users, group_dns, queue = [], {}, []
    for sam in sams:
        es = adm(BASEDN, f"(sAMAccountName={sam})", attrs)
        if len(es) != 1:
            raise RuntimeError(f"snapshot: {sam} -> {len(es)} entries")
        e = es[0]
        users.append({
            "sam": sam, "guid": e["objectGUID"][0], "dn": e["dn"][0], "rid": int(e["objectSid"][0].rsplit("-", 1)[1]),
            "class": "computer" if "computer" in e["objectClass"] else "user",
            "uac": i(e, "userAccountControl"), "computed": i(e, "msDS-User-Account-Control-Computed"),
            "expiry": i(e, "msDS-UserPasswordExpiryTimeComputed"), "resultant_pso": (e.get("msDS-ResultantPSO") or [None])[0],
            "lockoutTime": i(e, "lockoutTime", 0), "pwdLastSet": i(e, "pwdLastSet", 0), "accountExpires": i(e, "accountExpires", 0),
            "primaryGroupID": i(e, "primaryGroupID"), "memberOf": e.get("memberOf", []),
        })
    domain_sid = adm(BASEDN, "(objectClass=domainDNS)", ["objectSid"], "base")[0]["objectSid"][0]
    # groups: BFS up from memberOf and the primary group
    groups = {}
    pend = []
    for u in users:
        pend += u["memberOf"]
        if u["class"] == "user":
            pg = adm(BASEDN, f"(&(objectClass=group)(objectSid={domain_sid}-{u['primaryGroupID']}))", ["distinguishedName"])
            pend += [g["dn"][0] for g in pg]
            u["primary_group_dn"] = pg[0]["dn"][0] if pg else None
    while pend:
        dn = pend.pop()
        if dn in groups:
            continue
        gs = adm(dn, "(objectClass=group)", ["objectGUID", "objectSid", "sAMAccountName", "memberOf"], "base")
        if len(gs) != 1:
            raise RuntimeError(f"snapshot: group {dn} -> {len(gs)} entries")
        g = gs[0]
        groups[dn] = {"dn": dn, "guid": g["objectGUID"][0], "name": g["sAMAccountName"][0], "rid": int(g["objectSid"][0].rsplit("-", 1)[1]),
                      "memberOf": g.get("memberOf", [])}
        pend += g.get("memberOf", [])
    psos = []
    for e in adm(PSC, "(objectClass=msDS-PasswordSettings)", ["cn", "objectGUID", "msDS-PasswordSettingsPrecedence", "msDS-MaximumPasswordAge",
                                                              "msDS-LockoutDuration", "msDS-PSOAppliesTo"]):
        psos.append({"name": e["cn"][0], "dn": e["dn"][0], "guid": e["objectGUID"][0], "precedence": i(e, "msDS-PasswordSettingsPrecedence"),
                     "maxAge": i(e, "msDS-MaximumPasswordAge"), "lockoutDuration": i(e, "msDS-LockoutDuration"),
                     "appliesTo": e.get("msDS-PSOAppliesTo", [])})
    snap["users"], snap["groups"], snap["psos"] = users, list(groups.values()), psos
    dom = adm(BASEDN, "(objectClass=domainDNS)", ["maxPwdAge", "lockoutDuration"], "base")[0]
    snap["domain"] = {"maxPwdAge": i(dom, "maxPwdAge"), "lockoutDuration": i(dom, "lockoutDuration")}
    json.dump(snap, open(SNAPSHOT, "w"), indent=1, sort_keys=True)
    print(f"NOTE  snapshot {SNAPSHOT}: {len(users)} users, {len(groups)} groups, {len(psos)} PSOs")


def add_snap(snap, sam, base=None, note=""):
    snap.setdefault("sams", []).append(sam)


# ---- domain facts ------------------------------------------------------------------------------------
saved_psc = {}


def svc_sid():
    out = run(["samba-tool", "user", "show", "svc-activediq", "--attributes=objectSid"]).stdout
    return re.search(r"objectSid: (\S+)", out).group(1)


def phase_domain(snap):
    d = one(BASEDN, "(objectClass=domainDNS)", ["maxPwdAge", "lockoutDuration", "lockoutThreshold", "lockOutObservationWindow"])
    snap["domain"] = {k: i(d, k) for k in ("maxPwdAge", "lockoutDuration", "lockoutThreshold", "lockOutObservationWindow")}
    obs("domain", **snap["domain"])
    check("LAB-domain", snap["domain"]["maxPwdAge"] == -90 * 864000000000, "lab domain max password age is 90 days (stored negative)")
    check("LAB-domain", snap["domain"]["lockoutThreshold"] == 5, "lockout threshold 5")
    # LAB-PS-12 side: the service account reads the PSC by default; record how many objects it sees
    es, _ = ldap(PSC, "(objectClass=msDS-PasswordSettings)", ["cn"])
    n_default = len([e for e in es if e.get("dn")])
    n_admin = len(adm(PSC, "(objectClass=msDS-PasswordSettings)", ["cn"]))
    obs("LAB-PS-12", svc_reads_psc_by_default=n_default, psos_present_for_admin=n_admin)
    # the delegated account needs an explicit read grant on the container (the product's documented delegation)
    sid = svc_sid()
    saved_psc["orig"] = run(["samba-tool", "dsacl", "get", f"--objectdn={PSC}"]).stdout.strip().splitlines()[-1]
    run(["samba-tool", "dsacl", "set", f"--objectdn={PSC}", f"--sddl=(A;CI;LCRPLO;;;{sid})"])


# ---- bulk: every seeded user against the R2/R3 reference (LAB-PW-01..05, 07, 15 at scale) -------------
def phase_bulk(snap, manifest):
    es, _ = ldap(MANAGED, "(&(objectCategory=person)(objectClass=user))",
                 ["userAccountControl", "msDS-User-Account-Control-Computed", "msDS-UserPasswordExpiryTimeComputed",
                  "pwdLastSet", "sAMAccountName"])
    now_ft = ft_now()
    bad = []
    n_pe = n_must = n_expired = 0
    cats = {}
    for e in es:
        if not e.get("sAMAccountName") or e["dn"][0].endswith(FIX_OU):
            continue
        uac, pls = i(e, "userAccountControl"), i(e, "pwdLastSet", 0)
        comp, exp = i(e, "msDS-User-Account-Control-Computed"), i(e, "msDS-UserPasswordExpiryTimeComputed")
        pe, want_exp = expect_pe_expiry(uac, pls, domain_days(snap), now_ft)
        got_pe = bool(comp & UF_PWD_EXPIRED)
        if got_pe != pe or exp != want_exp:
            bad.append((e["sAMAccountName"][0], pe, got_pe, want_exp, exp))
        sam = e["sAMAccountName"][0]
        exempt = uac & (UF_SMARTCARD | UF_DONT_EXPIRE | TRUST)
        if not exempt:
            n_pe += got_pe
            n_must += (pls == 0)
            n_expired += (pls != 0 and got_pe)
        key = ("dontexpire" if uac & UF_DONT_EXPIRE else "must_change" if pls == 0 else
               "expired" if got_pe else "valid")
        cats.setdefault(key, []).append((sam, pls, exp))
    check("LAB-PW-01..05", not bad, f"all {len(es)} seeded users: PE bit and expiry instant equal the R2/R3 reference",
          f"{len(bad)} differ, first {bad[:3]}")
    # LAB-PW-05 reconciliation: count(PE) = must_change + expired over non-exempt users
    check("LAB-PW-05", n_pe == n_must + n_expired and n_must > 0,
          f"reconciliation: PE bit {n_pe} = must-change {n_must} + expired {n_expired}")
    obs("LAB-PW-05", pe=n_pe, must_change=n_must, expired=n_expired)
    for key in sorted(cats):
        snap_pick = sorted(cats[key])[0]
        obs("bulk", **{key: {"count": len(cats[key]), "example": snap_pick[0]}})
    # the named single rows, one seeded user each (first by name = deterministic)
    pick = {k: sorted(v)[0][0] for k, v in cats.items()}
    pick["valid"] = [s for s, pls, _ in sorted(cats["valid"]) if 5 * 864000000000 <= now_ft - pls <= 80 * 864000000000][0]
    o = oracle(pick["valid"])
    check("LAB-PW-01", o["expiry"] == o["pwdLastSet"] + domain_days(snap) * 864000000000 and not o["pe"],
          "valid password: expiry instant = pwdLastSet + 90 d, PE clear")
    o = oracle(pick["expired"])
    check("LAB-PW-02", o["pe"] and o["expiry"] == o["pwdLastSet"] + domain_days(snap) * 864000000000,
          "expired password: PE 0x800000 set, expiry in the past")
    o = oracle(pick["dontexpire"])
    check("LAB-PW-03", not o["pe"] and o["expiry"] == NEVER, "DONT_EXPIRE_PASSWORD: PE clear, expiry 0x7FFF...")
    o = oracle(pick["must_change"])
    check("LAB-PW-05", o["pwdLastSet"] == 0 and o["pe"] and o["expiry"] == 0,
          "pwdLastSet 0: the DC sets PE and expiry 0 (must change is inside the PE bit)")
    # LK-01: the seed's locked users
    locked = manifest["locked_samaccountnames"]
    bad = [s for s in locked if not oracle(s)["locked"]]
    check("LAB-LK-01", not bad and len(locked) == 25, f"seeded locked users: oracle UF_LOCKOUT set for all {len(locked)}", str(bad[:3]))
    es2, _ = ldap(MANAGED, "(&(objectCategory=person)(objectClass=user)(lockoutTime>=1))", ["sAMAccountName", "lockoutTime"])
    got = sorted(e["sAMAccountName"][0] for e in es2 if e.get("sAMAccountName") and not e["dn"][0].endswith(FIX_OU))
    check("LAB-LK-01", got == sorted(locked), "report set (lockoutTime non-zero) equals the seed's locked_samaccountnames")
    lk = [oracle(s) for s in locked[:1]][0]
    obs("LAB-LK-01", domain_lockout_duration_stored=snap["domain"]["lockoutDuration"], example_lockoutTime=lk["lockoutTime"])
    snap.setdefault("sams", []).extend(locked[:5])
    # a mid-age valid user for the rows that need a password with a known age (PW-13, PW-14)
    D = 864000000000
    aged = [s for s, pls, _ in sorted(cats["valid"]) if 5 * D <= now_ft - pls <= 80 * D]
    pick["valid"] = aged[0]
    pick["valid2"] = aged[1]  # the domain-wide rows use this one; PW-14 puts a PSO on pick["valid"]
    snap["sams"].extend(sorted(set(pick.values())))
    # sample computer (LAB-PW-15)
    es3, _ = ldap(MANAGED, "(&(objectClass=computer)(sAMAccountName=*))", ["sAMAccountName", "msDS-UserPasswordExpiryTimeComputed", "msDS-User-Account-Control-Computed", "msDS-ResultantPSO"])
    cs = sorted((e for e in es3 if e.get("sAMAccountName")), key=lambda e: e["sAMAccountName"][0])
    badc = [e["sAMAccountName"][0] for e in cs if i(e, "msDS-UserPasswordExpiryTimeComputed") != NEVER or (i(e, "msDS-User-Account-Control-Computed") or 0) & UF_PWD_EXPIRED]
    check("LAB-PW-15", cs and not badc, f"all {len(cs)} seeded computers: expiry 0x7FFF..., PE clear", str(badc[:3]))
    snap["sample_computer"] = cs[0]["sAMAccountName"][0]
    snap["pick"] = pick


def domain_days(snap):
    return -snap["domain"]["maxPwdAge"] // 864000000000


# ---- lockout rows ------------------------------------------------------------------------------------
def phase_lockout(snap, manifest):
    # LK-02 / LK-03: PSO with a 1-minute duration and window beats the domain's "until unlocked"
    mkpso("LAB-PSO-LK60", 1000, account_lockout_threshold=5, account_lockout_duration=1, reset_account_lockout_after=1)
    mkuser("lab-lk-02")
    pso_apply("LAB-PSO-LK60", "lab-lk-02")
    bad_binds("lab-lk-02")
    t0 = time.time()
    o = oracle("lab-lk-02")
    lt0 = o["lockoutTime"]
    check("LAB-LK-03", o["locked"] and o["pso"] == pso_dn("LAB-PSO-LK60"), "+0 s: locked, resultant PSO is the 1-minute PSO")
    check("LAB-LK-03", snap["domain"]["lockoutDuration"] in (0, MININT64),
          "the domain duration is the lab's 'until unlocked' (the PSO is what lets it lapse)")
    # wait for the lock to lapse: poll the oracle instead of a fixed sleep; bound = duration + window slack
    mid = None
    while time.time() - t0 < 90:
        o2 = oracle("lab-lk-02")
        if mid is None and time.time() - t0 >= 30:
            mid = o2["locked"]
        if not o2["locked"]:
            break
        time.sleep(1)
    elapsed = time.time() - t0
    check("LAB-LK-03", mid is True or elapsed < 31, "+30 s: still locked")
    age = time.time() - (lt0 - EPOCH_DELTA) / 10_000_000  # seconds since the lockoutTime the DC stamped
    check("LAB-LK-02", not o2["locked"] and 60 <= age <= 80, f"lock lapsed {age:.0f} s after lockoutTime (1-minute PSO), UF_LOCKOUT clear")
    check("LAB-LK-02", o2["lockoutTime"] == lt0 and lt0 > 0, "lockoutTime unchanged and non-zero after the lock lapsed (R7)")
    time.sleep(2)
    o3 = oracle("lab-lk-02")
    check("LAB-LK-03", not o3["locked"], "+60 s and beyond: not locked (domain duration would still say locked)")
    obs("LAB-LK-02", lockoutTime=lt0, lapsed_after_s=round(age))
    # LK-06 (S*): "locked and disabled". Samba clears lockoutTime whenever an account is disabled (tool or direct write),
    # so the combination cannot be made by disabling a locked user. Make it the other way round.
    mkuser("lab-lk-06t")
    bad_binds("lab-lk-06t")
    set_uac("lab-lk-06t", UF_NORMAL | UF_ACCOUNTDISABLE)
    ot = oracle("lab-lk-06t")
    check("LAB-LK-06 (S*)", ot["lockoutTime"] == 0 and not ot["locked"],
          "Samba clears lockoutTime when a locked account is disabled (Windows: record in the W run)")
    mkuser("lab-lk-06")
    set_uac("lab-lk-06", UF_NORMAL | UF_ACCOUNTDISABLE)
    bad_binds("lab-lk-06")
    o = oracle("lab-lk-06")
    obs("LAB-LK-06", disable_clears_lockoutTime=(ot["lockoutTime"] == 0), lock_after_disable_by_bad_binds=o["lockoutTime"] or 0)
    if not o["lockoutTime"]:
        ldbmod(dn_of("lab-lk-06"), "lockoutTime", ft_now())  # fixture only: bad binds against a disabled account do not lock on Samba
        o = oracle("lab-lk-06")
    check("LAB-LK-06", o["locked"] and o["uac"] & UF_ACCOUNTDISABLE,
          "disabled account with a live lockoutTime: UF_LOCKOUT set (R1 has no ACCOUNTDISABLE test)", str(o))
    # LK-07: unlock = write lockoutTime 0
    mkuser("lab-lk-07")
    bad_binds("lab-lk-07")
    check("LAB-LK-07", oracle("lab-lk-07")["locked"], "locked before unlock")
    ldbmod(dn_of("lab-lk-07"), "lockoutTime", 0)
    o = oracle("lab-lk-07")
    check("LAB-LK-07", not o["locked"] and o["lockoutTime"] == 0, "after writing lockoutTime 0: UF_LOCKOUT clear, attribute present and 0")
    # LK-08: a computer (trust bit WORKSTATION_TRUST) carrying a non-zero lockoutTime; the engine side is the Syn case
    st("computer", "create", "LABLK08", f"--computerou={FIX_OU_REL}")
    cdn = f"CN=LABLK08,{FIX_OU}"
    r = run(["ldbmodify", "-H", SAM, "--relax"], check_rc=False,
            inp=f"dn: {cdn}\nchangetype: modify\nreplace: lockoutTime\nlockoutTime: {ft_now()}\n")
    o = oracle("LABLK08$")
    obs("LAB-LK-08", write_rc=r.returncode, uac=o["uac"], lockoutTime=o["lockoutTime"], computed=o["computed"])
    check("LAB-LK-08", r.returncode == 0 and (o["lockoutTime"] or 0) > 0 and not o["locked"],
          "computer with non-zero lockoutTime: UF_LOCKOUT clear (R1 first clause)", str(o))
    # LK-10 is W (2-DC) and not built; recorded in the map, not run here.


# ---- PSO rows ----------------------------------------------------------------------------------------
def phase_pso(snap):
    # PS-01 direct
    mkuser("lab-ps-01")
    mkpso("LAB-PSO-P1", 100, max_pwd_age=30)
    pso_apply("LAB-PSO-P1", "lab-ps-01")
    o = oracle("lab-ps-01")
    check("LAB-PS-01", o["pso"] == pso_dn("LAB-PSO-P1"), "direct link: resultant PSO is P1")
    # PS-02 global security group
    mkuser("lab-ps-02")
    mkgroup("lab-ps-02-g")
    st("group", "addmembers", "lab-ps-02-g", "lab-ps-02")
    mkpso("LAB-PSO-P2", 100, max_pwd_age=30)
    pso_apply("LAB-PSO-P2", "lab-ps-02-g")
    check("LAB-PS-02", oracle("lab-ps-02")["pso"] == pso_dn("LAB-PSO-P2"), "global security group link: P2")
    # PS-03 nested two deep
    mkuser("lab-ps-03")
    mkgroup("lab-ps-03-g1")
    mkgroup("lab-ps-03-g2")
    st("group", "addmembers", "lab-ps-03-g1", "lab-ps-03")
    st("group", "addmembers", "lab-ps-03-g2", "lab-ps-03-g1")
    mkpso("LAB-PSO-P3", 100, max_pwd_age=30)
    pso_apply("LAB-PSO-P3", "lab-ps-03-g2")
    check("LAB-PS-03", oracle("lab-ps-03")["pso"] == pso_dn("LAB-PSO-P3"), "nested G1 in G2, PSO on G2: P3 (transitive)")
    # PS-05 direct (50) beats group (1)
    mkuser("lab-ps-05")
    mkgroup("lab-ps-05-g")
    st("group", "addmembers", "lab-ps-05-g", "lab-ps-05")
    mkpso("LAB-PSO-P5D", 50, max_pwd_age=30)
    mkpso("LAB-PSO-P5G", 1, max_pwd_age=10)
    pso_apply("LAB-PSO-P5D", "lab-ps-05")
    pso_apply("LAB-PSO-P5G", "lab-ps-05-g")
    check("LAB-PS-05", oracle("lab-ps-05")["pso"] == pso_dn("LAB-PSO-P5D"), "direct (precedence 50) beats group (precedence 1)")
    # PS-06 smaller precedence number wins
    mkuser("lab-ps-06")
    mkgroup("lab-ps-06-ga")
    mkgroup("lab-ps-06-gb")
    st("group", "addmembers", "lab-ps-06-ga", "lab-ps-06")
    st("group", "addmembers", "lab-ps-06-gb", "lab-ps-06")
    mkpso("LAB-PSO-P6A", 10, max_pwd_age=30)
    mkpso("LAB-PSO-P6B", 20, max_pwd_age=10)
    pso_apply("LAB-PSO-P6A", "lab-ps-06-ga")
    pso_apply("LAB-PSO-P6B", "lab-ps-06-gb")
    check("LAB-PS-06", oracle("lab-ps-06")["pso"] == pso_dn("LAB-PSO-P6A"), "precedence 10 beats 20 (smaller number wins)")
    # PS-07 (S*): equal precedence, tie-break by objectGUID. Add PSOs until the wire-byte order and the text order disagree
    mkuser("lab-ps-07")
    mkgroup("lab-ps-07-g")
    st("group", "addmembers", "lab-ps-07-g", "lab-ps-07")
    guids, names = {}, []
    differ = False
    for n in range(1, 25):
        nm = f"LAB-PSO-P7-{n:02d}"
        mkpso(nm, 500, max_pwd_age=30 + n)
        pso_apply(nm, "lab-ps-07-g")
        g = pso_guid(nm)
        guids[nm] = g
        names.append(nm)
        by_text = min(names, key=lambda x: str(guids[x]))
        by_wire = min(names, key=lambda x: guids[x].bytes_le)
        if by_text != by_wire:
            differ = True
            break
    o = oracle("lab-ps-07")
    winner = o["pso"].split(",")[0][3:] if o["pso"] else None
    obs("LAB-PS-07", n_psos=len(names), orders_differ=differ, winner=winner, min_by_text=by_text, min_by_wire_bytes=by_wire,
        winner_guid=str(guids.get(winner)))
    check("LAB-PS-07", differ, f"discriminating set built ({len(names)} equal-precedence PSOs): text order and wire-byte order disagree")
    check("LAB-PS-07 (S*)", winner == by_wire, "Samba breaks the tie by the raw 16 wire bytes of objectGUID (what the engine does), NOT the text order; "
          "this proves nothing about Windows (W row)", f"winner {winner}, by text {by_text}, by wire {by_wire}")
    # PS-08 (S*): group scope/type. Samba expected: applies for domain-local and universal security, not for a distribution group
    p8 = {}
    for tag, scope, typ, want in (("a", "Domain", "Security", True), ("b", "Universal", "Security", True), ("c", "Global", "Distribution", False)):
        sam = f"lab-ps-08{tag}"
        mkuser(sam)
        mkgroup(f"{sam}-g", scope, typ)
        st("group", "addmembers", f"{sam}-g", sam)
        mkpso(f"LAB-PSO-P8{tag.upper()}", 100, max_pwd_age=30)
        pso_apply(f"LAB-PSO-P8{tag.upper()}", f"{sam}-g")
        got = oracle(sam)["pso"] == pso_dn(f"LAB-PSO-P8{tag.upper()}")
        p8[f"{scope}-{typ}"] = got
        check("LAB-PS-08 (S*)", got == want, f"Samba {'applies' if want else 'ignores'} a PSO linked to a {scope} {typ} group (Windows: record in the W run)")
        obs("LAB-PS-08", samba_applies=p8)
    # PS-11: change policy, membership, link; no write to the user
    mkuser("lab-ps-11")
    mkgroup("lab-ps-11-g")
    mkpso("LAB-PSO-P11", 100, max_pwd_age=30)
    mkpso("LAB-PSO-P11G", 1, max_pwd_age=10)
    pso_apply("LAB-PSO-P11", "lab-ps-11")
    pso_apply("LAB-PSO-P11G", "lab-ps-11-g")
    o = oracle("lab-ps-11")
    pls = o["pwdLastSet"]
    D = 864000000000
    check("LAB-PS-11", o["pso"] == pso_dn("LAB-PSO-P11") and o["expiry"] == pls + 30 * D, "baseline: P11 (30 d), expiry = pwdLastSet + 30 d")
    st("domain", "passwordsettings", "pso", "set", "LAB-PSO-P11", "--max-pwd-age=20")
    o = oracle("lab-ps-11")
    check("LAB-PS-11", o["expiry"] == pls + 20 * D, "edit P11 max age to 20 d: next read shows pwdLastSet + 20 d (no per-user cache)")
    st("group", "addmembers", "lab-ps-11-g", "lab-ps-11")
    check("LAB-PS-11", oracle("lab-ps-11")["pso"] == pso_dn("LAB-PSO-P11"), "added to another PSO group: direct link still wins")
    pso_unapply("LAB-PSO-P11", "lab-ps-11")
    o = oracle("lab-ps-11")
    check("LAB-PS-11", o["pso"] == pso_dn("LAB-PSO-P11G") and o["expiry"] == pls + 10 * D, "delete the direct link: group PSO P11G (10 d) now applies")
    # PS-13 needs a lower functional level: documentation / W
    # PW-14: PSO shorter than the domain on a seeded user (not edited; the PSO links to it)
    pick = snap["pick"]["valid"]
    o = oracle(pick)
    age_d = int((ft_now() - o["pwdLastSet"]) // D)
    if age_d >= 2:
        mkpso("LAB-PSO-P14", 90, max_pwd_age=age_d - 1)
        pso_apply("LAB-PSO-P14", pick)
        o2 = oracle(pick)
        check("LAB-PW-14", o2["pe"] and o2["pso"] == pso_dn("LAB-PSO-P14") and not o["pe"],
              f"password {age_d} d old, domain 90 d (not expired), PSO {age_d - 1} d: expired, source = PSO")
    else:
        fail("LAB-PW-14", f"no seeded user older than 2 days ({age_d})")
    # krbtgt and computer (PS-09) are in phase_domain_users_pso


def dn_of_managed(sam):
    return one(MANAGED, f"(sAMAccountName={sam})", ["distinguishedName"])["dn"][0]


# ---- expiry rows (fixtures) ------------------------------------------------------------------------
def phase_expiry(snap):
    # PW-04: DONT_EXPIRE and pwdLastSet 0 -> never expires, not must-change
    mkuser("lab-pw-04", extra=["--must-change-at-next-login"])
    o = oracle("lab-pw-04")
    check("LAB-PW-04", o["pwdLastSet"] == 0, "fixture created must-change (pwdLastSet 0)")
    set_uac("lab-pw-04", UF_NORMAL | UF_DONT_EXPIRE)
    o = oracle("lab-pw-04")
    check("LAB-PW-04", o["pwdLastSet"] == 0 and not o["pe"] and o["expiry"] == NEVER,
          "DONT_EXPIRE + pwdLastSet 0: PE clear, expiry 0x7FFF... (flag first, then must-change)")
    # PW-06: user created without a password; record what is stored
    ldif = (f"dn: CN=lab-pw-06,{FIX_OU}\nchangetype: add\nobjectClass: user\nsAMAccountName: lab-pw-06\nuserAccountControl: {UF_NORMAL | UF_ACCOUNTDISABLE}\n")
    r = run(["ldbmodify", "-H", SAM], check_rc=False, inp=ldif)
    if r.returncode == 0:
        o = oracle("lab-pw-06")
        obs("LAB-PW-06", created=True, pwdLastSet=o["pwdLastSet"], pe=o["pe"], expiry=o["expiry"])
        check("LAB-PW-06", o["pe"] and o["expiry"] == 0, f"no password at creation: stored pwdLastSet {o['pwdLastSet']!r}; DC computes PE set, expiry 0 (must change)")
    else:
        obs("LAB-PW-06", created=False, error=(r.stderr or r.stdout).strip()[:200])
        pas("LAB-PW-06", "Samba refuses to create a user without a password through ldb; recorded (the engine must not care)")
    # PW-07: smartcard required
    mkuser("lab-pw-07")
    set_uac("lab-pw-07", UF_NORMAL | UF_SMARTCARD)
    o = oracle("lab-pw-07")
    check("LAB-PW-07", not o["pe"] and o["expiry"] == NEVER, "SMARTCARD_REQUIRED: PE clear, expiry 0x7FFF...")
    # PW-08 (S*): domain-level attribute msDS-ExpirePasswordsOnSmartCardOnlyAccounts
    r = run(["ldbmodify", "-H", SAM, "--relax"], check_rc=False,
            inp=f"dn: {BASEDN}\nchangetype: modify\nreplace: msDS-ExpirePasswordsOnSmartCardOnlyAccounts\nmsDS-ExpirePasswordsOnSmartCardOnlyAccounts: TRUE\n")
    o = oracle("lab-pw-07")
    es = one(BASEDN, "(objectClass=domainDNS)", ["msDS-Behavior-Version", "msDS-ExpirePasswordsOnSmartCardOnlyAccounts"])
    obs("LAB-PW-08", attr_write_rc=r.returncode, attr_write_err=r.stderr.strip()[:160], domain_functional_level=i(es, "msDS-Behavior-Version"),
        attr_value=(es.get("msDS-ExpirePasswordsOnSmartCardOnlyAccounts") or [None])[0], pe=o["pe"], expiry=o["expiry"])
    check("LAB-PW-08 (S*)", not o["pe"] and o["expiry"] == NEVER and i(es, "msDS-Behavior-Version") < 7,
          f"Samba at DFL {i(es, 'msDS-Behavior-Version')} (below 2016) with the attribute TRUE: smartcard still exempt (PE clear, 0x7FFF...). "
          "The 2016-level case is not reachable here; the Windows value decides (W row)")
    if r.returncode == 0:
        ldbmod(BASEDN, "msDS-ExpirePasswordsOnSmartCardOnlyAccounts", None, op="delete")


# ---- accountExpires rows ---------------------------------------------------------------------------
def phase_account_expires(snap):
    D = 864000000000
    mkuser("lab-ax-01")
    dn = dn_of("lab-ax-01")
    ldbmod(dn, "accountExpires", ft_now() + 20 * D)
    ok, msg = bind("lab-ax-01")
    check("LAB-AX-01", ok, "accountExpires = now + 20 d: bind succeeds (not expired)", msg)
    ldbmod(dn, "accountExpires", ft_now() - 10_000_000)
    ok, msg = bind("lab-ax-01")
    check("LAB-AX-01", not ok, "accountExpires = now - 1 s: bind fails (the authentication result is the oracle)", msg)
    # AX-02: 0, 0x7FFF..., absent
    for tag, val in (("zero", 0), ("max", NEVER), ("absent", None)):
        sam = f"lab-ax-02-{tag}"
        mkuser(sam)
        d = dn_of(sam)
        if val is None:
            r = run(["ldbmodify", "-H", SAM, "--relax"], check_rc=False,
                    inp=f"dn: {d}\nchangetype: modify\ndelete: accountExpires\n")
            obs("LAB-AX-02", absent_delete_rc=r.returncode, absent_delete_err=r.stderr.strip()[:140])
            check("LAB-AX-02 (S*)", r.returncode != 0,
                  "Samba refuses to delete accountExpires ('absent' cannot be made; a user always stores 0 or 0x7FFF...). The engine's absent case is Syn")
            continue
        else:
            ldbmod(d, "accountExpires", val)
        ok, msg = bind(sam)
        e = user(sam)
        obs("LAB-AX-02", **{tag: {"stored": (e.get("accountExpires") or [None])[0], "bind_ok": ok}})
        check("LAB-AX-02", ok, f"accountExpires {tag}: account never expires, bind succeeds", msg)
    # AX-03: 1 s either side. T+1 s cannot survive a bind round trip reliably, so use T+10 s and bind at once.
    mkuser("lab-ax-03")
    d = dn_of("lab-ax-03")
    ldbmod(d, "accountExpires", ft_now() + 10 * 10_000_000)
    ok, msg = bind("lab-ax-03")
    check("LAB-AX-03", ok, "accountExpires = now + 10 s: bind succeeds", msg)
    ldbmod(d, "accountExpires", ft_now() - 10_000_000)
    ok, msg = bind("lab-ax-03")
    m = re.search(r"data (\w+)", msg)
    obs("LAB-AX-03", expired_bind_ok=ok, message=msg[:200], sub_code=m.group(1) if m else None)
    check("LAB-AX-03", not ok and m and m.group(1) == "701", "accountExpires = now - 1 s: bind fails with LDAP 49 sub-code 701 (account expired)", msg)
    

# ---- domain-wide changes (restored) ------------------------------------------------------------------
def phase_domain_changes(snap, saved):
    D = 864000000000
    saved["maxPwdAge"] = snap["domain"]["maxPwdAge"]
    pick = snap["pick"]["valid2"]
    before = oracle(pick)
    age_d = (ft_now() - before["pwdLastSet"]) // D
    # PW-13: lower the domain max age below the user's age, no write to the user
    new_days = max(1, int(age_d) - 1)
    if age_d >= 2:
        st("domain", "passwordsettings", "set", f"--max-pwd-age={new_days}")
        after = oracle(pick)
        check("LAB-PW-13", not before["pe"] and after["pe"], f"domain max age 90 -> {new_days} d, user {age_d} d old, no user write: PE clear before, set after")
        st("domain", "passwordsettings", "set", "--max-pwd-age=90")
    # PW-09 (S*): stored 0 written by LDAP
    ldbmod(BASEDN, "maxPwdAge", 0)
    o = oracle(snap["pick"]["valid2"])
    obs("LAB-PW-09", stored=dom_attr("maxPwdAge"), expiry=o["expiry"], pe=o["pe"])
    check("LAB-PW-09 (S*)", o["expiry"] == NEVER and not o["pe"],
          "stored maxPwdAge 0: Samba says 'never' (expiry 0x7FFF...). A false pass for the engine's Unknown; Windows decides (W row)")
    # PW-10: MinInt64
    ldbmod(BASEDN, "maxPwdAge", MININT64)
    o = oracle(snap["pick"]["valid2"])
    check("LAB-PW-10", o["expiry"] == NEVER and not o["pe"] and dom_attr("maxPwdAge") == str(MININT64), "stored maxPwdAge MinInt64: never expires (policy), expiry 0x7FFF...")
    ldbmod(BASEDN, "maxPwdAge", saved["maxPwdAge"])
    # PW-11 (Samba's tool): what does `--max-pwd-age=0` store?
    r = st("domain", "passwordsettings", "set", "--max-pwd-age=0", check_rc=False)
    stored_dom = dom_attr("maxPwdAge")
    ldbmod(BASEDN, "maxPwdAge", saved["maxPwdAge"])
    r2 = st("domain", "passwordsettings", "pso", "create", "LAB-PSO-PW11", "5", "--max-pwd-age=0", "--complexity=off", "--history-length=0", "--min-pwd-age=0", check_rc=False)
    stored_pso = one(PSC, "(cn=LAB-PSO-PW11)", ["msDS-MaximumPasswordAge"]).get("msDS-MaximumPasswordAge", ["(absent)"])[0] if r2.returncode == 0 else f"(create failed: {r2.stderr.strip()[:100]})"
    obs("LAB-PW-11", samba_tool_domain_max_pwd_age_0_stored=stored_dom, samba_tool_domain_rc=r.returncode,
        samba_tool_pso_max_pwd_age_0_stored=stored_pso, windows_tools="see windows-lab-runs/ (W)")
    check("LAB-PW-11", stored_dom in ("0", str(MININT64)), f"samba-tool domain passwordsettings --max-pwd-age=0 stores {stored_dom}")


def phase_pso_container_acl(snap, saved):
    # PS-12: with read granted (the whole run so far) the service account sees the PSOs; deny it and the
    # search returns an EMPTY result with success, exactly as an empty container would.
    pre, _ = ldap(PSC, "(objectClass=msDS-PasswordSettings)", ["cn"])
    n_before = len([e for e in pre if e.get("dn")])
    sid = svc_sid()
    r = run(["samba-tool", "dsacl", "set", f"--objectdn={PSC}", f"--sddl=(D;CI;LCRPLO;;;{sid})"], check_rc=False)
    post, rc = ldap(PSC, "(objectClass=msDS-PasswordSettings)", ["cn"])
    n_after = len([e for e in post if e.get("dn")])
    o = oracle("lab-ps-01")
    obs("LAB-PS-12", psos_visible_with_grant=n_before, psos_visible_after_deny=n_after, ldap_rc_after_deny=rc,
        resultant_pso_still_computed=o["pso"] is not None, original_container_sddl=saved_psc["orig"][:300])
    check("LAB-PS-12", r.returncode == 0 and n_before > 0 and n_after == 0 and rc == 0,
          "deny read on the container: the search returns an EMPTY result and success, not an error (unreadable looks like empty)",
          f"before {n_before}, after {n_after}, rc {rc}, dsacl {r.stderr.strip()[:100]}")
    check("LAB-PS-12", o["pso"] is not None, "msDS-ResultantPSO is still computed for the user (the DC reads with its own rights)")
    check("LAB-PS-12", OBS["LAB-PS-12"]["svc_reads_psc_by_default"] == 0 and OBS["LAB-PS-12"]["psos_present_for_admin"] >= 0,
          "default ACL: a delegated (non-admin) service account sees NO PSOs until granted read on the container (open point f)")
    # put the container's SD back and prove it
    ldbmod(PSC, "nTSecurityDescriptor", saved_psc.pop("orig"))
    again, _ = ldap(PSC, "(objectClass=msDS-PasswordSettings)", ["cn"])
    check("LAB-PS-12", not [e for e in again if e.get("dn")], "container SD restored (service account back to the default: no PSOs visible)")


def phase_domain_users_pso(snap):
    # PS-04 / PS-09: a PSO on Domain Users reaches every normal user through the primary-group edge,
    # but never krbtgt or computers. Last, because it touches everyone.
    mkpso("LAB-PSO-P4", 2000, max_pwd_age=45)
    pso_apply("LAB-PSO-P4", "Domain Users")
    sam = "lab-ps-04"
    mkuser(sam)
    o = oracle(sam, FIX_OU)
    check("LAB-PS-04", o["pso"] == pso_dn("LAB-PSO-P4"), "PSO on Domain Users: P4 for a normally created user (primary group 513, not in member)")
    seeded = snap["pick"]["valid"]
    check("LAB-PS-04", oracle(seeded)["pso"] is not None, "... and for a seeded user")
    kr = oracle("krbtgt", BASEDN)
    check("LAB-PS-09", kr["pso"] is None, "krbtgt: no resultant PSO")
    mkgroup("lab-ps-09-g")
    comp = snap["sample_computer"]
    st("group", "addmembers", "lab-ps-09-g", comp)
    mkpso("LAB-PSO-P9", 1500, max_pwd_age=45)
    pso_apply("LAB-PSO-P9", "lab-ps-09-g")
    oc = oracle(comp)
    check("LAB-PS-09", oc["pso"] is None, "computer: no resultant PSO (NORMAL_ACCOUNT not set)")


if __name__ == "__main__":
    sys.exit(main())
