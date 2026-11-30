// Command egresswitness runs inside the P6 holder container (the network namespace the server shares). It
// prints "EGRESS <proto> <dst>[:port]" once per distinct destination the namespace sends to that is not on
// the allow list. Usage: egresswitness -iface eth0 -allow 10.0.0.2,10.0.0.3
package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/skenzeriq/activediq/tools/fitness/host/egress"
)

func main() {
	iface := flag.String("iface", "eth0", "interface to watch")
	allow := flag.String("allow", "", "comma-separated destination addresses that are allowed")
	flag.Parse()
	var ok []netip.Addr
	for _, s := range strings.Split(*allow, ",") {
		if s == "" {
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			fmt.Fprintln(os.Stderr, "egresswitness: bad -allow address:", s)
			os.Exit(2)
		}
		ok = append(ok, a)
	}
	l := egress.NewLog(ok)
	fmt.Println("WITNESS-READY")
	err := egress.Sniff(*iface, func(f []byte) {
		if a, first := l.Observe(f); first {
			fmt.Println("EGRESS", a.String())
		}
	})
	fmt.Fprintln(os.Stderr, "egresswitness:", err)
	os.Exit(1)
}
