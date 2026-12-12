// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProfile(t *testing.T) {
	p, _ := defaults("strict")
	if !p.DisableRoot || !p.DisablePasswords {
		t.Fatal("strict profile missing controls")
	}
	p.TrustedCIDRs = []string{"192.0.2.12/24", "192.0.2.0/24", "2001:db8::1/64"}
	n, e := normalize(p)
	if e != nil || len(n.TrustedCIDRs) != 2 || n.TrustedCIDRs[0] != "192.0.2.0/24" {
		t.Fatalf("normalization: %+v %v", n, e)
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "invalid", "192.0.2.1;drop"} {
		p.TrustedCIDRs = []string{bad}
		if _, e = normalize(p); e == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	p.SSHPort = 0
	if _, e = normalize(p); e == nil {
		t.Fatal("invalid port accepted")
	}
}
func TestManagedBlock(t *testing.T) {
	original := []byte("# administrator settings\nInclude /etc/ssh/sshd_config.d/*.conf\n")
	a, e := replaceManaged(original, "MaxAuthTries 4\n")
	if e != nil {
		t.Fatal(e)
	}
	b, e := replaceManaged(a, "MaxAuthTries 4\n")
	if e != nil || string(a) != string(b) {
		t.Fatal("not idempotent")
	}
	c, e := replaceManaged(b, "MaxAuthTries 3\n")
	if e != nil || !strings.HasSuffix(string(c), string(original)) {
		t.Fatal("original lost")
	}
	if _, e = replaceManaged([]byte(marker+"broken"), ""); e == nil {
		t.Fatal("broken marker accepted")
	}
}
func TestFirewallPlan(t *testing.T) {
	p, _ := defaults("balanced")
	p.TrustedCIDRs = []string{"192.0.2.0/24", "2001:db8::/64"}
	for _, target := range []string{"ubuntu", "debian", "rhel", "rocky", "almalinux", "freebsd", "openbsd"} {
		pl, e := makePlan(p, target)
		if e != nil {
			t.Fatal(e)
		}
		if !strings.Contains(pl.FirewallPreview, "192.0.2.0/24") || !strings.Contains(pl.FirewallPreview, "2001:db8::/64") {
			t.Fatalf("missing network family for %s", target)
		}
		if strings.Contains(pl.SSHSettings, "KbdInteractiveAuthentication") {
			t.Fatal("MFA must not be disabled")
		}
	}
}
func TestAuditUnknown(t *testing.T) {
	r := audit(func(string, ...string) (string, error) { return "", errors.New("unavailable") }, "openbsd")
	if len(r.Findings) == 0 || r.Findings[0].Status != "unknown" {
		t.Fatal("failed inspection must be unknown")
	}
}
func TestSSHValues(t *testing.T) {
	m := sshValues("port 22\nport 2222\npermitrootlogin no\n")
	if len(m["port"]) != 2 || first(m, "permitrootlogin") != "no" {
		t.Fatal("effective config parsing")
	}
}

func TestFirewallOnlyRestrictsListedFamilies(t *testing.T) {
	cases := []struct {
		cidrs          []string
		want4, want6   bool
		noteMentionsV6 bool
	}{
		{[]string{"192.0.2.0/24"}, true, false, true},
		{[]string{"2001:db8::/64"}, false, true, false},
		{[]string{"192.0.2.0/24", "2001:db8::/64"}, true, true, false},
	}
	for _, c := range cases {
		p, _ := defaults("balanced")
		p.TrustedCIDRs = c.cidrs
		nft, e := makePlan(p, "ubuntu")
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(nft.FirewallPreview, "  tcp dport 22 drop") {
			t.Fatalf("%v: family-wide drop must not be emitted:\n%s", c.cidrs, nft.FirewallPreview)
		}
		if got := strings.Contains(nft.FirewallPreview, "meta nfproto ipv4 tcp dport 22 drop"); got != c.want4 {
			t.Fatalf("%v: ipv4 drop = %v, want %v", c.cidrs, got, c.want4)
		}
		if got := strings.Contains(nft.FirewallPreview, "meta nfproto ipv6 tcp dport 22 drop"); got != c.want6 {
			t.Fatalf("%v: ipv6 drop = %v, want %v", c.cidrs, got, c.want6)
		}
		pf, _ := makePlan(p, "openbsd")
		if got := strings.Contains(pf.FirewallPreview, "block in quick inet proto tcp"); got != c.want4 {
			t.Fatalf("%v: PF inet block = %v, want %v", c.cidrs, got, c.want4)
		}
		if got := strings.Contains(pf.FirewallPreview, "block in quick inet6 proto tcp"); got != c.want6 {
			t.Fatalf("%v: PF inet6 block = %v, want %v", c.cidrs, got, c.want6)
		}
		if got := strings.Contains(strings.Join(nft.Notes, " "), "SSH over IPv6 is left unrestricted"); got != c.noteMentionsV6 {
			t.Fatalf("%v: IPv6 note = %v, want %v", c.cidrs, got, c.noteMentionsV6)
		}
	}
}

func tree(m map[int][2]string) procInfo {
	return func(pid int) (int, string, error) {
		v, ok := m[pid]
		if !ok {
			return 0, "", errors.New("no such process")
		}
		var ppid int
		for i := range v[0] {
			ppid = ppid*10 + int(v[0][i]-'0')
		}
		return ppid, v[1], nil
	}
}

func TestConsoleRefusesSSHAncestry(t *testing.T) {
	noEnv := func(string) string { return "" }
	// sudo strips SSH_* variables, so only the process tree reveals the session.
	overSSH := tree(map[int][2]string{40: {"30", "sudo"}, 30: {"20", "bash"}, 20: {"10", "sshd-session"}, 10: {"1", "sshd"}})
	if e := checkConsole(true, 0, noEnv, overSSH, 40); e == nil || !strings.Contains(e.Error(), "SSH session") {
		t.Fatalf("SSH ancestry not refused: %v", e)
	}
	oldSSH := tree(map[int][2]string{40: {"30", "bash"}, 30: {"1", "sshd"}})
	if e := checkConsole(true, 0, noEnv, oldSSH, 40); e == nil {
		t.Fatal("classic sshd parent not refused")
	}
	inTmux := tree(map[int][2]string{40: {"30", "bash"}, 30: {"1", "tmux: server"}})
	if e := checkConsole(true, 0, noEnv, inTmux, 40); e == nil || !strings.Contains(e.Error(), "tmux") {
		t.Fatalf("tmux not refused: %v", e)
	}
	console := tree(map[int][2]string{40: {"30", "sudo"}, 30: {"20", "bash"}, 20: {"1", "login"}})
	if e := checkConsole(true, 0, noEnv, console, 40); e != nil {
		t.Fatalf("console session refused: %v", e)
	}
	broken := tree(map[int][2]string{40: {"30", "bash"}})
	if e := checkConsole(true, 0, noEnv, broken, 40); e == nil {
		t.Fatal("unverifiable ancestry must fail closed")
	}
	if e := checkConsole(true, 0, func(k string) string {
		if k == "SSH_CONNECTION" {
			return "x"
		}
		return ""
	}, console, 40); e == nil {
		t.Fatal("SSH environment not refused")
	}
	if e := checkConsole(false, 0, noEnv, console, 40); e == nil {
		t.Fatal("missing attestation accepted")
	}
	if e := checkConsole(true, 1000, noEnv, console, 40); e == nil {
		t.Fatal("non-root accepted")
	}
}

func TestParseProcStat(t *testing.T) {
	ppid, name, e := parseProcStat("1234 (sshd: root@pts/0 (x)) S 987 1234 1234 0")
	if e != nil || ppid != 987 || name != "sshd: root@pts/0 (x)" {
		t.Fatalf("got %d %q %v", ppid, name, e)
	}
}

// Test addresses come from the RFC 5737 and RFC 3849 documentation ranges.

// fakeNFT simulates nft and sshd for firewall tests.
type fakeNFT struct{ loaded bool }

func (f *fakeNFT) run(name string, args ...string) (string, error) {
	cmd := name + " " + strings.Join(args, " ")
	switch {
	case cmd == "sshd -T":
		return "port 22\n", nil
	case cmd == "nft list tables":
		if f.loaded {
			return "table inet filter\ntable inet kalkan\n", nil
		}
		return "table inet filter\n", nil
	case strings.HasPrefix(cmd, "nft -c -f"):
		return "", nil
	case strings.HasPrefix(cmd, "nft -f"):
		f.loaded = true
		return "", nil
	case cmd == "nft list table inet kalkan":
		if !f.loaded {
			return "", errors.New("No such file or directory")
		}
		return "table inet kalkan { }\n", nil
	case cmd == "nft delete table inet kalkan":
		f.loaded = false
		return "", nil
	}
	return "", errors.New("unexpected command: " + cmd)
}

func TestFirewallSurvivesReboot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("nftables path is Linux-only")
	}
	d := t.TempDir()
	p, _ := defaults("balanced")
	p.TrustedCIDRs = []string{"192.0.2.0/24"}
	pl, e := makePlan(p, "ubuntu")
	if e != nil {
		t.Fatal(e)
	}
	nft := &fakeNFT{}
	if e = firewallApply(pl, nft.run, d); e != nil {
		t.Fatal(e)
	}
	if e = firewallApply(pl, nft.run, d); e == nil {
		t.Fatal("second apply over a loaded table must be refused")
	}
	// Reboot: the runtime table disappears, the receipt stays.
	nft.loaded = false
	if e = firewallApply(pl, nft.run, d); e != nil {
		t.Fatalf("apply after reboot blocked by stale receipt: %v", e)
	}
	msg, e := firewallRemove(nft.run, d)
	if e != nil || nft.loaded || !strings.Contains(msg, "removed") {
		t.Fatalf("remove: %q %v loaded=%v", msg, e, nft.loaded)
	}
	// Reboot again after a fresh apply: remove must clear the leftover receipt.
	if e = firewallApply(pl, nft.run, d); e != nil {
		t.Fatal(e)
	}
	nft.loaded = false
	msg, e = firewallRemove(nft.run, d)
	if e != nil || !strings.Contains(msg, "stale receipt") {
		t.Fatalf("stale remove: %q %v", msg, e)
	}
	if _, e = os.Stat(filepath.Join(d, "firewall.sha256")); !os.IsNotExist(e) {
		t.Fatal("stale receipt not cleared")
	}
	msg, e = firewallRemove(nft.run, d)
	if e != nil || !strings.Contains(msg, "Nothing to remove") {
		t.Fatalf("empty remove: %q %v", msg, e)
	}
	// A loaded table with no receipt is not ours to delete.
	nft.loaded = true
	if _, e = firewallRemove(nft.run, d); e == nil {
		t.Fatal("removed a table without a receipt")
	}
}
