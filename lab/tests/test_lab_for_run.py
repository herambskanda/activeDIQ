"""A check that boots the Samba lab takes down what it booted, pass or fail (lab/bin/lab-for-run.sh).

The real `make fitness-p3` and `make lab-up` recipes of lab/lab.mk run in a throw-away copy of lab/, with a fake
`docker` that only keeps a list of resources and a fake `go`. No Docker daemon and no lab is needed.
"""
import json
import os
import shutil
import signal
import subprocess
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]

DOCKER = r'''#!/usr/bin/env python3
import fcntl, json, os, sys
state = os.environ["FAKE_DOCKER_STATE"]
lock = open(state + ".lock", "w")
fcntl.flock(lock, fcntl.LOCK_EX)
d = json.load(open(state)) if os.path.exists(state) else {"containers": {}, "volumes": {}, "networks": {}, "images": []}
a = sys.argv[1:]

def save():
    with open(state + ".new", "w") as out:
        json.dump(d, out)
    os.replace(state + ".new", state)

def wanted(kind):
    out = []
    labels = [a[i + 1][len("label="):] for i, x in enumerate(a) if x == "--filter" and a[i + 1].startswith("label=")]
    project = next((l.split("=", 1)[1] for l in labels if l.startswith("com.docker.compose.project=")), None)
    for name, r in d[kind].items():
        if r["project"] != project:
            continue
        if "com.docker.compose.oneoff=True" in labels and not r.get("oneoff"):
            continue
        if kind == "containers" and a[0] == "ps" and "-a" not in a[1] and not r["running"]:
            continue
        out.append(name)
    return out

if a[0] == "info":
    pass
elif a[0] == "compose":
    p = a[a.index("-p") + 1]
    verb = next(x for x in a if x in ("build", "run", "up", "cp", "down", "ps"))
    if verb == "build":
        if p + "-dc" not in d["images"]:
            d["images"].append(p + "-dc")
    elif verb == "run" and "init" in a:
        d["volumes"].update({p + "_lab-state": {"project": p}, p + "_lab-snapshots": {"project": p}})
        d["networks"][p + "_default"] = {"project": p}
    elif verb == "up":
        d["containers"][p + "-dc-1"] = {"project": p, "running": True}
        d["networks"][p + "_default"] = {"project": p}
        if os.environ.get("FAKE_UP_FAILS"):
            save()
            sys.exit(1)
    save()
elif a[0] == "ps":
    print("\n".join(wanted("containers")))
elif a[:2] == ["volume", "ls"]:
    print("\n".join(wanted("volumes")))
elif a[:2] == ["network", "ls"]:
    print("\n".join(wanted("networks")))
elif a[0] == "rm":
    for n in [x for x in a[1:] if not x.startswith("-")]:
        d["containers"].pop(n, None)
    save()
elif a[:2] in (["volume", "rm"], ["network", "rm"]):
    for n in [x for x in a[2:] if not x.startswith("-")]:
        d[a[0] + "s"].pop(n, None)
    save()
elif a[:2] == ["image", "inspect"]:
    sys.exit(0 if a[-1] in d["images"] else 1)
elif a[0] == "rmi":
    d["images"] = [i for i in d["images"] if i not in a]
    save()
else:
    sys.exit("fake docker: " + " ".join(a))
'''

GO = r'''#!/bin/sh
echo "$@" >> "$FAKE_GO_LOG"
if [ -n "$FAKE_GO_RUNS_LAB_UP" ] && [ "$1" = test ]; then make -s lab-up >/dev/null; fi
if [ -n "$FAKE_GO_SLEEPS" ] && [ "$1" = test ]; then touch "$FAKE_GO_LOG.sleeping"; sleep "$FAKE_GO_SLEEPS"; fi
if [ "$1" = test ]; then exit "${FAKE_GO_EXIT:-0}"; fi
'''


@unittest.skipUnless(shutil.which("make") and shutil.which("openssl"), "needs make and openssl")
class LabForRun(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="lab-for-run-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, True)
        shutil.copytree(LAB / "bin", self.root / "lab" / "bin")
        shutil.copy(LAB / "lab.mk", self.root / "lab" / "lab.mk")
        shutil.copy(LAB / "prod-add.mk", self.root / "lab" / "prod-add.mk")  # lab.mk includes it
        (self.root / "Makefile").write_text("include lab/lab.mk\n")
        fake = self.root / "fake"
        fake.mkdir()
        for name, body in (("docker", DOCKER), ("go", GO)):
            (fake / name).write_text(body)
            (fake / name).chmod(0o755)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("MAKE", "MFLAGS", "LAB_"))}
        self.env.update(PATH=f"{fake}{os.pathsep}{os.environ['PATH']}", FAKE_DOCKER_STATE=str(fake / "state.json"), FAKE_GO_LOG=str(fake / "go.log"))

    def make(self, *targets, **env):
        return subprocess.run(["make", *targets], cwd=self.root, env={**self.env, **env}, capture_output=True, text=True, timeout=120)

    def docker(self):
        state = self.root / "fake" / "state.json"
        d = json.loads(state.read_text()) if state.exists() else {"containers": {}, "volumes": {}, "networks": {}, "images": []}
        return {k: sorted(v) for k, v in d.items()}

    def running(self):
        d = json.loads((self.root / "fake" / "state.json").read_text())
        return [n for n, c in d["containers"].items() if c["running"]]

    NOTHING = {"containers": [], "volumes": [], "networks": [], "images": []}

    def assert_all_gone(self):
        self.assertEqual(self.docker(), self.NOTHING)
        for left in (".lab.env", ".lab-ca.pem", ".lab-run", ".lab-run.d"):
            self.assertFalse((self.root / "lab" / left).exists(), left)

    def test_a_passing_check_takes_down_the_lab_it_booted(self):
        r = self.make("fitness-p3")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("test -tags lab", (self.root / "fake" / "go.log").read_text())
        self.assert_all_gone()

    def test_a_failing_check_does_too_and_stays_failed(self):
        r = self.make("fitness-p3", FAKE_GO_EXIT="1")
        self.assertNotEqual(r.returncode, 0)
        self.assert_all_gone()
        self.assertNotIn("lab-up]", r.stderr, "no second failed target for the gate to re-run on its own")

    def test_a_boot_that_fails_half_way_leaves_nothing(self):
        r = self.make("fitness-p3", FAKE_UP_FAILS="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.root / "fake" / "go.log").exists(), "no check runs without a lab")
        self.assert_all_gone()

    def test_a_lab_that_was_up_stays_up(self):
        self.assertEqual(self.make("lab-up").returncode, 0)
        before = self.docker()
        r = self.make("fitness-p3")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.docker(), before)
        self.assertEqual(len(self.running()), 1)
        self.assertTrue((self.root / "lab" / ".lab.env").exists())

    def test_a_lab_that_was_stopped_is_stopped_again_with_its_state_kept(self):
        self.assertEqual(self.make("lab-up").returncode, 0)
        state = self.root / "fake" / "state.json"
        d = json.loads(state.read_text())
        d["containers"], d["networks"] = {}, {}  # what `make lab-down` leaves
        state.write_text(json.dumps(d))
        before = self.docker()
        env = (self.root / "lab" / ".lab.env").read_text()
        self.assertEqual(self.make("fitness-p3").returncode, 0)
        self.assertEqual(self.docker(), before)
        self.assertEqual((self.root / "lab" / ".lab.env").read_text(), env)

    def test_make_lab_up_during_the_run_keeps_the_lab(self):
        r = self.make("fitness-p3", FAKE_GO_RUNS_LAB_UP="1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(len(self.running()), 1)

    def test_a_run_that_is_told_to_stop_takes_its_lab_down(self):
        p = subprocess.Popen(["make", "fitness-p3"], cwd=self.root, env={**self.env, "FAKE_GO_SLEEPS": "60"},
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.wait_for(self.root / "fake" / "go.log.sleeping", p)
        os.killpg(p.pid, signal.SIGTERM)  # the group this test started, as the gate stops its own run
        p.wait(timeout=30)
        self.wait_until(lambda: self.docker() == self.NOTHING)
        self.assert_all_gone()

    def test_what_a_killed_run_left_is_taken_down_by_the_next(self):
        p = subprocess.Popen(["make", "fitness-p3"], cwd=self.root, env={**self.env, "FAKE_GO_SLEEPS": "60"},
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.wait_for(self.root / "fake" / "go.log.sleeping", p)
        os.killpg(p.pid, signal.SIGKILL)
        p.wait(timeout=30)
        self.assertEqual(len(self.running()), 1)
        time.sleep(0.2)
        self.assertEqual(self.make("fitness-p3").returncode, 0)
        self.assert_all_gone()

    def test_of_two_runs_side_by_side_the_last_one_takes_the_lab_down(self):
        p = subprocess.Popen(["make", "fitness-p3"], cwd=self.root, env={**self.env, "FAKE_GO_SLEEPS": "4"},
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.wait_for(self.root / "fake" / "go.log.sleeping", p)
        self.assertEqual(self.make("fitness-p3").returncode, 0)
        self.assertEqual(len(self.running()), 1, "the first run still uses it")
        self.assertEqual(p.wait(timeout=60), 0)
        self.assert_all_gone()

    def test_printing_the_recipe_touches_nothing(self):
        r = self.make("-n", "fitness-p3")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.docker(), self.NOTHING)
        self.assertFalse((self.root / "lab" / ".lab.env").exists())

    def wait_for(self, path, proc):
        self.wait_until(lambda: path.exists() or proc.poll() is not None)
        self.assertTrue(path.exists(), "the run ended early")

    def wait_until(self, ok, seconds=60):
        deadline = time.time() + seconds
        while not ok():
            if time.time() >= deadline:
                self.fail(textwrap.shorten(str(self.docker()), 300))
            time.sleep(0.05)


if __name__ == "__main__":
    unittest.main()
