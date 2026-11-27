"""WinRM transport to the lab DC (HTTP 5985, NTLM, lab only; CEO authorisation A-0025). Shared by gssapi-lab and dc1-policy.
Credentials come from the lab env file (WIN_LAB_ENV) and are never printed. Wrap every caller in with-dc1-lock."""
import base64, hashlib, os, sys, time

try:
    from winrm.protocol import Protocol
except ImportError:
    Protocol = None

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labaddr import require_dc_addr  # noqa: E402  (T-1279: no default DC address)


def env_path():
    return os.environ.get("WIN_LAB_ENV") or os.path.join(REPO, "lab", "windows", ".win-lab.env")


def read_env_file(path):
    """-> dict of KEY=VALUE lines (comments and blanks skipped, one pair of double quotes stripped). Needs no WinRM library."""
    env = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k] = v.strip().strip('"')
    return env


def load_env(tool):
    """-> (env dict, env file path, dc address). Exits with a one-line message when the env file is missing."""
    if Protocol is None:
        sys.exit(f"{tool}: pip install pywinrm requests-ntlm")
    path = env_path()
    if not os.path.exists(path):
        sys.exit(f"{tool}: lab env file not found: {path} (set WIN_LAB_ENV)")
    return read_env_file(path), path, require_dc_addr(tool, REPO)


def strip(o):  # drop the CLIXML progress noise PowerShell writes on stderr/stdout
    return "\n".join(l for l in o.splitlines() if not l.startswith(("#< CLIXML", "<Objs")))


def _protocol(env, addr, key="WIN_LAB_ADMIN_PASSWORD"):
    return Protocol(endpoint=f"http://{addr}:5985/wsman", transport="ntlm", username="Administrator",
                    password=env[key], read_timeout_sec=900, operation_timeout_sec=800)


def make_ps(env, addr, key="WIN_LAB_ADMIN_PASSWORD"):  # key: env var holding that host's local Administrator password (fs1: WIN_LAB_FS1_ADMIN_PASSWORD)
    def ps(script, env_vars=None):
        """Run a constant script. Secrets go in env_vars: they travel in the sealed WS-Man shell body, never in the script text."""
        p = _protocol(env, addr, key)
        sh = p.open_shell(env_vars=env_vars)
        enc = base64.b64encode(script.encode("utf-16le")).decode()
        cid = p.run_command(sh, "powershell", ["-NoProfile", "-NonInteractive", "-EncodedCommand", enc])
        out, err, rc = p.get_command_output(sh, cid)
        try:  # a clock change can break the session teardown; the command already ran
            p.cleanup_command(sh, cid)
            p.close_shell(sh)
        except Exception:
            pass
        return rc, strip(out.decode(errors="replace"))
    return ps


def make_put(env, addr):
    def put(src, dst):
        with open(src, "rb") as f:
            data = f.read()
        p = _protocol(env, addr)
        sh = p.open_shell()
        s = (f"$o=[IO.File]::Create('{dst}');$i=[Console]::OpenStandardInput();$b=New-Object byte[] 65536;"
             "while(($n=$i.Read($b,0,$b.Length)) -gt 0){$o.Write($b,0,$n)};$o.Close()")
        cid = p.run_command(sh, "powershell", ["-NoProfile", "-NonInteractive", "-EncodedCommand",
                                               base64.b64encode(s.encode("utf-16le")).decode()])
        for i in range(0, len(data), 32000):
            p.send_command_input(sh, cid, data[i:i + 32000])
        p.send_command_input(sh, cid, b"", end=True)
        p.get_command_output(sh, cid)
        p.cleanup_command(sh, cid)
        p.close_shell(sh)
    return put


class DC:
    """Stateful wrapper for drivers that run many commands (agent-unenrolled-verify, T-0833). The make_ps/make_put
    closures above stay for the one-shot callers."""

    def __init__(self, env, addr):
        self.p = _protocol(env, addr)

    def _open_shell(self):
        """open_shell with a retry: right after another shell closes, WinRM can answer 500 ERROR_KEY_DELETED
        (0x800703FA, the Administrator profile hive is still unloading). Nothing has run yet, so retrying is safe."""
        for attempt in range(5):
            try:
                return self.p.open_shell()
            except Exception as e:  # noqa: BLE001 - winrm raises several types for the same transient fault
                if attempt == 4 or "marked for deletion" not in str(e):
                    raise
                time.sleep(3)

    def ps(self, script):
        """Run PowerShell on dc1; returns (exit code, stdout text)."""
        sh = self._open_shell()
        enc = base64.b64encode(script.encode("utf-16le")).decode()
        cid = self.p.run_command(sh, "powershell", ["-NoProfile", "-NonInteractive", "-EncodedCommand", enc])
        out, _err, rc = self.p.get_command_output(sh, cid)
        self.p.cleanup_command(sh, cid)
        self.p.close_shell(sh)
        return rc, strip(out.decode(errors="replace"))

    def put_bytes(self, data, dst):
        sh = self._open_shell()
        ps = (f"$o=[IO.File]::Create('{dst}');$i=[Console]::OpenStandardInput();$b=New-Object byte[] 65536;"
              "while(($n=$i.Read($b,0,$b.Length)) -gt 0){$o.Write($b,0,$n)};$o.Close()")
        cid = self.p.run_command(sh, "powershell", ["-NoProfile", "-NonInteractive", "-EncodedCommand",
                                                    base64.b64encode(ps.encode("utf-16le")).decode()])
        for i in range(0, len(data), 32000):
            self.p.send_command_input(sh, cid, data[i:i + 32000])
        self.p.send_command_input(sh, cid, b"", end=True)
        self.p.get_command_output(sh, cid)
        self.p.cleanup_command(sh, cid)
        self.p.close_shell(sh)
        _rc, out = self.ps(f"(Get-FileHash '{dst}').Hash")
        if hashlib.sha256(data).hexdigest().upper() not in out:
            sys.exit(f"upload to {dst} corrupted (sha256 mismatch)")

    def put(self, src, dst):
        self.put_bytes(open(src, "rb").read(), dst)
