"""Offline proof for T-1275: an IP clash (another MAC answering for the dc1 address) stops every dc1 session before any
WinRM call and names both MACs; an unset DC_MAC warns once and changes nothing. The neighbour table is stubbed: no network.

Each group has a failing counterpart (the conflicting table) so the guard is shown to bite.
"""
import importlib.machinery, importlib.util, os, stat, subprocess, sys, tempfile, unittest
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB / "lib"))
import dc1arp

DC1 = "BC:24:11:6E:FD:32"
OTHER = "70:08:94:95:cc:ed"
IP = "192.168.1.250"


def table(mac, state="REACHABLE", ip=IP):
    return f"{ip} dev eth0 lladdr {mac} {state}\n" if mac else f"{ip} dev eth0  FAILED\n"


class Check(unittest.TestCase):
    def test_other_device_holds_the_ip(self):
        code, msg = dc1arp.check(IP, DC1, lambda ip: table(OTHER))
        self.assertEqual(code, dc1arp.EXIT_CONFLICT)
        self.assertIn(f"IP conflict: {IP} is held by {OTHER}, expected {DC1.lower()}", msg)
        self.assertIn("A-0032", msg)
        self.assertIn("Restart-NetAdapter", msg)

    def test_own_mac_passes_whatever_the_case_or_separator(self):
        for exp in (DC1, DC1.lower(), DC1.replace(":", "-"), DC1.replace(":", "")):
            self.assertEqual(dc1arp.check(IP, exp, lambda ip: table("bc:24:11:6e:fd:32"))[0], 0, exp)

    def test_both_macs_listed_is_still_a_clash(self):
        both = table("bc:24:11:6e:fd:32") + table(OTHER)
        code, msg = dc1arp.check(IP, DC1, lambda ip: both)
        self.assertEqual(code, dc1arp.EXIT_CONFLICT)
        self.assertIn(OTHER, msg)

    def test_stale_entry_with_other_mac_is_a_clash(self):
        self.assertEqual(dc1arp.check(IP, DC1, lambda ip: table(OTHER, "STALE"))[0], dc1arp.EXIT_CONFLICT)

    def test_no_answer_is_an_outage_not_a_clash(self):
        for t in (table(None), "", f"{IP} dev eth0  INCOMPLETE\n"):
            code, msg = dc1arp.check(IP, DC1, lambda ip, t=t: t)
            self.assertEqual(code, dc1arp.EXIT_SILENT)
            self.assertIn("outage", msg)
            self.assertNotIn("IP conflict", msg)

    def test_malformed_mac_fails_closed(self):
        for bad in ("nonsense", "BC:24:11:6E:FD", "BC:24:11:6E:FD:32:00"):
            self.assertEqual(dc1arp.check(IP, bad, lambda ip: table(DC1))[0], dc1arp.EXIT_CONFIG, bad)

    def test_the_address_asked_for_is_the_one_in_the_check(self):
        asked = []
        dc1arp.check(IP, DC1, lambda ip: asked.append(ip) or table(DC1))
        self.assertEqual(asked, [IP])


class Preflight(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.envf = Path(self.tmp.name) / ".win-lab.env"
        self._saved = dict(os.environ)
        for k in ("DC_MAC", dc1arp.DONE_VAR, "WIN_LAB_DC_ADDR"):
            os.environ.pop(k, None)
        os.environ["WIN_LAB_ENV"] = str(self.envf)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(self._saved)))
        self.said = []

    def run_pre(self, env_text, neigh):
        self.envf.write_text(env_text)
        return dc1arp.preflight("t", neigh=neigh, say=self.said.append)

    def test_mismatch_stops_and_names_both_macs(self):
        rc = self.run_pre(f'WIN_LAB_ADMIN_PASSWORD="x"\nWIN_LAB_DC_ADDR="{IP}"\nDC_MAC="{DC1}"\n', lambda ip: table(OTHER))
        self.assertEqual(rc, dc1arp.EXIT_CONFLICT)
        self.assertIn(f"IP conflict: {IP} is held by {OTHER}, expected {DC1.lower()}", "\n".join(self.said))

    def test_match_carries_on_silently(self):
        self.assertEqual(self.run_pre(f'WIN_LAB_DC_ADDR="{IP}"\nDC_MAC="{DC1}"\n', lambda ip: table(DC1)), 0)
        self.assertEqual(self.said, [])

    def test_unset_warns_and_never_reads_the_table(self):
        def boom(ip):
            raise AssertionError("neighbour table read although DC_MAC is unset")
        self.assertEqual(self.run_pre('WIN_LAB_DC_ADDR="192.0.2.1"\n', boom), 0)
        self.assertEqual(len(self.said), 1)
        self.assertIn("DC_MAC is not set", self.said[0])

    def test_missing_env_file_is_the_same_as_unset(self):
        rc = dc1arp.preflight("t", neigh=lambda ip: self.fail("read"), say=self.said.append)
        self.assertEqual((rc, len(self.said)), (0, 1))

    def test_done_marker_means_once(self):
        os.environ[dc1arp.DONE_VAR] = "1"
        self.assertEqual(self.run_pre(f'DC_MAC="{DC1}"\n', lambda ip: table(OTHER)), 0)
        self.assertEqual(self.said, [])

    def test_env_override_of_address_is_used(self):
        os.environ["WIN_LAB_DC_ADDR"] = "192.168.1.77"
        asked = []
        self.run_pre(f'WIN_LAB_DC_ADDR="{IP}"\nDC_MAC="{DC1}"\n', lambda ip: asked.append(ip) or table(DC1, ip=ip))
        self.assertEqual(asked, ["192.168.1.77"])


def load_script(name, mod_name):
    loader = importlib.machinery.SourceFileLoader(mod_name, str(LAB / "bin" / name))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class Wired(unittest.TestCase):
    """dc1-policy and with-dc1-lock really call the preflight, and before any WinRM call or any wrapped command."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        self.envf = d / ".win-lab.env"
        self.fakebin = d / "bin"
        self.fakebin.mkdir()

    def fake(self, name, body):
        p = self.fakebin / name
        p.write_text("#!/bin/sh\n" + body)
        p.chmod(p.stat().st_mode | stat.S_IEXEC)

    def lock_run(self, mac_line, neigh_mac):
        self.envf.write_text(f'WIN_LAB_ADMIN_PASSWORD="x"\nWIN_LAB_DC_ADDR="{IP}"\n{mac_line}')
        self.fake("ping", "exit 1\n")
        self.fake("ip", f'echo "{IP} dev eth0 lladdr {neigh_mac} STALE"\n')
        env = {k: v for k, v in os.environ.items() if not k.startswith("DIQ_DC1_") and k != "DC_MAC"}
        env.update(PATH=f"{self.fakebin}:{env['PATH']}", WIN_LAB_ENV=str(self.envf), DIQ_DC1_LOCK=str(Path(self.tmp.name) / "l"), DIQ_DC1_LOCK_WAIT="2")
        marker = Path(self.tmp.name) / "ran"
        r = subprocess.run([str(LAB / "bin" / "with-dc1-lock"), "--", "touch", str(marker)], env=env, capture_output=True, text=True)
        return r, marker

    def test_lock_wrapper_refuses_on_conflict(self):
        r, marker = self.lock_run(f"DC_MAC={DC1}\n", OTHER)
        self.assertEqual(r.returncode, dc1arp.EXIT_CONFLICT, r.stderr)
        self.assertIn(f"held by {OTHER}, expected {DC1.lower()}", r.stderr)
        self.assertFalse(marker.exists(), "the wrapped command ran despite the IP conflict")
        self.assertNotIn("holding dc1 lock", r.stderr)

    def test_lock_wrapper_runs_when_mac_matches(self):
        r, marker = self.lock_run(f"DC_MAC={DC1}\n", DC1.lower())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(marker.exists())

    def test_lock_wrapper_warns_once_when_unset(self):
        r, marker = self.lock_run("", OTHER)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(marker.exists())
        self.assertEqual(r.stderr.count("DC_MAC is not set"), 1)

    def test_dc1_policy_stops_before_any_winrm_call(self):
        dc1policy_bin = load_script("dc1-policy", "dc1_policy_under_test")
        self.envf.write_text(f'WIN_LAB_ADMIN_PASSWORD="x"\nWIN_LAB_DC_ADDR="{IP}"\nDC_MAC="{DC1}"\n')
        os.environ["WIN_LAB_ENV"] = str(self.envf)
        os.environ.pop(dc1arp.DONE_VAR, None)
        self.addCleanup(os.environ.pop, "WIN_LAB_ENV", None)
        winrm = []
        # load_env only reads config (no connection) and runs first since T-1279; make_ps is the first WinRM entry point.
        # dc1winrm is a shared module: restore both afterwards.
        self.addCleanup(setattr, dc1arp.dc1winrm, "make_ps", dc1arp.dc1winrm.make_ps)
        self.addCleanup(setattr, dc1arp.dc1winrm, "load_env", dc1arp.dc1winrm.load_env)
        dc1arp.dc1winrm.make_ps = lambda *a: winrm.append(a)
        dc1arp.dc1winrm.load_env = lambda tool: ({}, str(self.envf), IP)
        self.addCleanup(setattr, dc1arp, "system_neigh", dc1arp.system_neigh)
        dc1arp.system_neigh = lambda ip: table(OTHER)
        for sub in ("check", "restore"):
            with self.assertRaises(SystemExit) as cm:
                dc1policy_bin.main(["dc1-policy", sub])
            self.assertEqual(cm.exception.code, dc1arp.EXIT_CONFLICT)
        self.assertEqual(winrm, [], "dc1-policy made a WinRM call although another device holds the dc1 address")


if __name__ == "__main__":
    unittest.main()
