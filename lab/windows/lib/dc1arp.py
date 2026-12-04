"""Preflight for every dc1 session: is the machine answering at DC_HOST really dc1? (T-1275)

On 2026-11-02 T-1265 blocked with "dc1 unreachable" when the old dc1 address was answering ARP from another device
(70:08:94:95:cc:ed), not dc1 (A-0032). An IP clash and a dc1 outage look the same to WinRM (a timeout) but need
different fixes, so before any WinRM call we compare the neighbour-table MAC of the DC address with the MAC dc1 should
have, DC_MAC in the lab env file. The shell commands used are fixed argument lists (no shell, no string building).

  DC_MAC unset            -> warn once, carry on (nothing changes for existing setups)
  MAC matches             -> carry on
  another MAC holds the IP -> stop, exit 4: "IP conflict: <ip> is held by <mac>, expected <mac>" + recovery steps
  nobody answers ARP       -> stop, exit 5: dc1 is down or off the subnet (an outage, not a clash)
  DC_MAC malformed         -> stop, exit 2

"Once": the first caller exports DIQ_DC1_PREFLIGHT_DONE=1 (with-dc1-lock does), so nested tools do not repeat or re-warn.
Runbook: knowledge/development/runbooks/windows-lab.md section 27.
"""
import ipaddress, os, re, socket, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dc1winrm
from labaddr import require_dc_addr

EXIT_CONFLICT, EXIT_SILENT, EXIT_CONFIG = 4, 5, 2
DONE_VAR = "DIQ_DC1_PREFLIGHT_DONE"
MAC_RE = re.compile(r"^[0-9a-f]{2}([:-]?[0-9a-f]{2}){5}$", re.I)
LLADDR = re.compile(r"\blladdr\s+([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b", re.I)

RECOVERY = """\
Recovery (A-0032): this is an address clash, not a dc1 outage; do not call dc1 unreachable.
  1. Router: reserve {ip} for dc1's MAC {expected} (or exclude it from the DHCP pool), then make the device with MAC {held} renew its lease.
  2. Proxmox console of VM 119: run ipconfig. If {ip} shows (Duplicate) or a 169.254.x address appears, run Restart-NetAdapter -Name Ethernet (or reboot the VM).
  3. Workers have no router or Proxmox access: block the ticket with this message so the note names the cause, and raise `factory action new` for a human.
  Alternatively dc1 may legitimately have moved: set WIN_LAB_DC_ADDR to its new address and update DC_MAC if the NIC changed."""


def norm_mac(mac):
    h = re.sub(r"[^0-9a-f]", "", mac.lower())
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def resolve_ip(host):
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]


def system_neigh(ip):
    """`ip neigh show <ip>` -> its text. One probe first so a STALE entry is re-verified against the wire."""
    try:
        subprocess.run(["ping", "-c", "1", "-W", "1", ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass  # ping blocked or absent: the ARP exchange it triggers is what matters, and the table is read regardless
    r = subprocess.run(["ip", "neigh", "show", ip], capture_output=True, text=True, timeout=10)
    return r.stdout


def holders(table_text):
    """-> sorted list of normalised MACs in `ip neigh show` output (FAILED / INCOMPLETE entries have none)."""
    return sorted({norm_mac(m) for m in LLADDR.findall(table_text)})


def check(host, expected_mac, neigh=None):
    """-> (exit code, message). 0 with an empty message = dc1's own MAC answers."""
    neigh = neigh or system_neigh
    if not MAC_RE.match(expected_mac):
        return EXIT_CONFIG, f"DC_MAC is not a MAC address: {expected_mac!r} (use aa:bb:cc:dd:ee:ff)"
    expected = norm_mac(expected_mac)
    try:
        ip = resolve_ip(host)
        found = holders(neigh(ip))
    except (OSError, subprocess.SubprocessError) as e:
        return EXIT_CONFIG, f"cannot read the neighbour entry for {host}: {e}"
    if not found:
        return EXIT_SILENT, (f"{ip} does not answer ARP (no neighbour entry with a MAC): dc1 is down or not on this subnet. "
                             f"This is an outage, not an IP clash; expected dc1 MAC {expected}.")
    others = [m for m in found if m != expected]
    if others:
        held = ", ".join(others)
        return EXIT_CONFLICT, f"IP conflict: {ip} is held by {held}, expected {expected}\n" + RECOVERY.format(ip=ip, held=others[0], expected=expected)
    return 0, ""


def preflight(tool, environ=os.environ, neigh=None, say=None):
    """-> exit code (0 = carry on). Prints the warning or the stop message to stderr (or `say`)."""
    say = say or (lambda m: print(m, file=sys.stderr))
    if environ.get(DONE_VAR):
        return 0
    path = dc1winrm.env_path()
    env = dc1winrm.read_env_file(path) if os.path.exists(path) else {}
    mac = environ.get("DC_MAC") or env.get("DC_MAC")
    if not mac:
        say(f"{tool}: warning: DC_MAC is not set in {path}; skipping the dc1 ARP check (set it to dc1's MAC to tell an IP clash from an outage)")
        return 0
    code, msg = check(require_dc_addr(tool, dc1winrm.REPO, environ), mac, neigh)
    if code:
        say(f"{tool}: {msg}")
    return code

