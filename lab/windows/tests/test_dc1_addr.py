"""Offline proof for T-1683: `dc1-addr` against a mocked Proxmox API (no network, no password on disk).

Each good path has a failing counterpart: no usable IPv4, missing credentials, missing env file.
"""
import importlib.machinery, importlib.util, io, json, os, sys, tempfile, unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

LAB = Path(__file__).resolve().parent.parent
MAC = "BC:24:11:6E:FD:32"


def load():
    loader = importlib.machinery.SourceFileLoader("dc1_addr_under_test", str(LAB / "bin" / "dc1-addr"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def iface(mac, *ips):
    return {"name": "Ethernet", "hardware-address": mac.lower(),
            "ip-addresses": [{"ip-address": i, "ip-address-type": "ipv6" if ":" in i else "ipv4"} for i in ips]}


class FakePVE:
    def __init__(self, ifaces):
        self.ifaces, self.seen = ifaces, []

    def __call__(self, req, timeout=None, context=None):
        self.seen.append((req.full_url, req.data, req.get_header("Cookie")))
        if req.full_url.endswith("/access/ticket"):
            body = {"data": {"ticket": "T0K"}}
        else:
            assert req.get_header("Cookie") == "PVEAuthCookie=T0K"
            assert "/nodes/prod1/qemu/119/agent/network-get-interfaces" in req.full_url
            body = {"data": {"result": self.ifaces}}
        return io.BytesIO(json.dumps(body).encode())


class Dc1Addr(unittest.TestCase):
    def run_main(self, ifaces, args=(), env=None):
        e = {"PVE_HOST": "pve.test:8006", "PVE_USER": "root@pam", "PVE_PASSWORD": "s3cret"}
        e.update(env or {})
        fake, out, err = FakePVE(ifaces), io.StringIO(), io.StringIO()
        with mock.patch("urllib.request.urlopen", fake), redirect_stdout(out), redirect_stderr(err):
            load().main(list(args), e)
        return out.getvalue(), err.getvalue(), fake

    def test_prints_address_of_dc1_nic_only(self):
        out, err, fake = self.run_main([iface("00:11:22:33:44:55", "10.9.9.9"), iface(MAC, "fe80::1", "192.168.1.250")])
        self.assertEqual(out.strip(), "192.168.1.250")
        self.assertNotIn("s3cret", out + err)

    def test_write_updates_existing_and_appends_missing(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / ".win-lab.env"
            p.write_text('A=1\nWIN_LAB_DC_ADDR=192.168.1.9\nB=2\n')
            self.run_main([iface(MAC, "192.168.1.250")], ["--write"], {"WIN_LAB_ENV": str(p)})
            self.assertEqual(p.read_text(), 'A=1\nWIN_LAB_DC_ADDR=192.168.1.250\nB=2\n')
            p.write_text("A=1\n")
            self.run_main([iface(MAC, "192.168.1.251")], ["--write"], {"WIN_LAB_ENV": str(p)})
            self.assertEqual(p.read_text(), "A=1\nWIN_LAB_DC_ADDR=192.168.1.251\n")
            self.assertNotIn("s3cret", p.read_text())

    def test_no_write_without_flag(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / ".win-lab.env"
            p.write_text("WIN_LAB_DC_ADDR=1.1.1.1\n")
            self.run_main([iface(MAC, "192.168.1.250")], [], {"WIN_LAB_ENV": str(p)})
            self.assertEqual(p.read_text(), "WIN_LAB_DC_ADDR=1.1.1.1\n")

    def test_link_local_only_fails(self):
        with self.assertRaises(SystemExit) as c:
            self.run_main([iface(MAC, "169.254.3.4")])
        self.assertIn("no usable IPv4", str(c.exception))

    def test_link_local_alongside_warns(self):
        out, err, _ = self.run_main([iface(MAC, "169.254.3.4", "192.168.1.250")])
        self.assertEqual(out.strip(), "192.168.1.250")
        self.assertIn("169.254", err)

    def test_missing_credentials_fails(self):
        with self.assertRaises(SystemExit) as c:
            load().main([], {"PVE_HOST": "h", "PVE_USER": "u"})
        self.assertIn("PVE_PASSWORD", str(c.exception))

    def test_write_with_missing_env_file_fails(self):
        with self.assertRaises(SystemExit) as c:
            self.run_main([iface(MAC, "192.168.1.250")], ["--write"], {"WIN_LAB_ENV": "/nonexistent/x.env"})
        self.assertIn("not found", str(c.exception))


if __name__ == "__main__":
    unittest.main()
