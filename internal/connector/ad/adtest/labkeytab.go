package adtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// labKeytabScript creates the service account, restricts it to AES (msDS-SupportedEncryptionTypes 24),
// sets a random password and exports its keytab. The script is constant: the account, realm and domain
// DN reach it only as positional arguments ($1 $2 $3 $4), never spliced into the text.
const labKeytabScript = `set -eu
A="$1"; R="$2"; D="$3"; F="$4"
P="$(head -c 24 /dev/urandom | base64 | tr -d "=+/")Aa1!"
samba-tool user delete "$A" >/dev/null 2>&1 || true
samba-tool user create "$A" "$P" >/dev/null 2>&1
ldbmodify -H /var/lib/samba/private/sam.ldb >/dev/null <<LDIF
dn: CN=$A,CN=Users,$D
changetype: modify
replace: msDS-SupportedEncryptionTypes
msDS-SupportedEncryptionTypes: 24
LDIF
samba-tool user setpassword "$A" --newpassword="$P" >/dev/null 2>&1
rm -f "$F"
samba-tool domain exportkeytab "$F" --principal="$A@$R" >/dev/null 2>&1`

// LabServiceKeytab creates the service account in the Samba lab container, writes its AES-only keytab
// to dir/svc.keytab and returns that path. The account is deleted when tb ends.
func LabServiceKeytab(tb testing.TB, container, account, realm, domainDN, dir string) string {
	tb.Helper()
	remote := "/tmp/" + account + ".keytab"
	if out, err := exec.Command("docker", "exec", container, "sh", "-c", labKeytabScript, "sh", account, realm, domainDN, remote).CombinedOutput(); err != nil {
		tb.Fatalf("create the service account %s: %v\n%s", account, err, out)
	}
	tb.Cleanup(func() { _ = exec.Command("docker", "exec", container, "samba-tool", "user", "delete", account).Run() })
	full := filepath.Join(dir, "full.keytab")
	if out, err := exec.Command("docker", "cp", container+":"+remote, full).CombinedOutput(); err != nil {
		tb.Fatalf("docker cp keytab: %v\n%s", err, out)
	}
	_ = exec.Command("docker", "exec", container, "rm", "-f", remote).Run()
	b, err := AESOnlyKeytab(full)
	if err != nil {
		tb.Fatalf("keytab: %v", err)
	}
	out := filepath.Join(dir, "svc.keytab")
	if err := os.WriteFile(out, b, 0o600); err != nil {
		tb.Fatal(err)
	}
	return out
}
