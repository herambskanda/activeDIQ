"""Offline proof for T-2053: dc1-schema-lync passes only on a real success and fails on an absent attribute or a script
error; the guest script keeps its idempotency and no-Lync-install properties."""
import importlib.machinery, importlib.util, io, unittest
from contextlib import redirect_stdout
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
loader = importlib.machinery.SourceFileLoader("schema_lync", str(LAB / "bin" / "dc1-schema-lync"))
spec = importlib.util.spec_from_loader(loader.name, loader)
M = importlib.util.module_from_spec(spec)
loader.exec_module(M)


def run(args, reply):
    sent = []
    def ps(s):
        sent.append(s)
        return reply
    with redirect_stdout(io.StringIO()):
        rc = M.main(args, ps=ps)
    return rc, sent


class T(unittest.TestCase):
    def test_check_present_passes(self):
        self.assertEqual(run(["check"], (0, "PRESENT"))[0], 0)

    def test_check_absent_fails(self):
        self.assertEqual(run(["check"], (0, "ABSENT"))[0], 1)

    def test_apply_ok_passes_and_sends_script(self):
        rc, sent = run(["apply"], (0, "created attribute x\nOK"))
        self.assertEqual(rc, 0)
        self.assertIn("msRTCSIP-UserEnabled", sent[0])

    def test_apply_error_fails(self):
        self.assertEqual(run(["apply"], (1, "set True read back False"))[0], 1)

    def test_apply_exit0_without_ok_fails(self):
        self.assertEqual(run(["apply"], (0, "attribute present"))[0], 1)

    def test_bad_args_exit(self):
        with self.assertRaises(SystemExit):
            run(["nope"], (0, ""))

    def test_guest_script_is_idempotent_and_lync_free(self):
        s = (LAB / "guest" / "schema-lync.ps1").read_text()
        self.assertIn("already present", s)
        self.assertIn("already has", s)
        self.assertIn("2.5.5.8", s)  # Boolean syntax
        code = "\n".join(l for l in s.splitlines() if not l.lstrip().startswith("#"))
        self.assertNotRegex(code, r"(?i)ocsprep|lcsprep|setup\.exe|Install-")
        self.assertNotRegex(code, r"(?i)password")


if __name__ == "__main__":
    unittest.main()
