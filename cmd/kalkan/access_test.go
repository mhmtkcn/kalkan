// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

type fakeInfo struct{ mod time.Time }

func (f fakeInfo) Name() string       { return "f" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() fs.FileMode  { return 0600 }
func (f fakeInfo) ModTime() time.Time { return f.mod }
func (f fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any           { return nil }

var now = time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)

func fakeEnv(files map[string]string, mods map[string]time.Time, journal string) sysEnv {
	return sysEnv{
		run: func(name string, args ...string) (string, error) {
			if name == "journalctl" && journal != "" {
				return journal, nil
			}
			return "", errors.New("unavailable")
		},
		readFile: func(p string) ([]byte, error) {
			if v, ok := files[p]; ok {
				return []byte(v), nil
			}
			return nil, os.ErrNotExist
		},
		stat: func(p string) (os.FileInfo, error) {
			if _, ok := files[p]; !ok {
				return nil, os.ErrNotExist
			}
			return fakeInfo{mods[p]}, nil
		},
		now: func() time.Time { return now },
	}
}

const authLog = `Dec 10 08:01:02 vps sshd[811]: Accepted publickey for deploy from 198.51.100.7 port 50122 ssh2: ED25519 SHA256:abc
Dec 11 09:02:03 vps sshd[812]: Accepted publickey for deploy from 198.51.100.7 port 50123 ssh2: ED25519 SHA256:abc
Dec 12 03:04:05 vps sshd[900]: Accepted password for root from 203.0.113.66 port 41000 ssh2
Dec 12 03:05:00 vps sshd[901]: Failed password for root from 192.0.2.10 port 1 ssh2
Dec 12 03:05:01 vps sshd[902]: Failed password for invalid user admin from 192.0.2.11 port 2 ssh2
Dec 12 03:05:02 vps sshd[903]: Invalid user oracle from 192.0.2.11 port 3
`

func TestParseSSHLog(t *testing.T) {
	logins, failed, ips := parseSSHLog(authLog)
	if len(logins) != 2 || logins[0].user != "deploy" || logins[0].count != 2 || logins[0].last != "Dec 11 09:02:03" {
		t.Fatalf("logins: %+v", logins)
	}
	if failed != 3 || ips != 2 {
		t.Fatalf("failed=%d ips=%d", failed, ips)
	}
	iso := "2026-12-12T03:04:05.123456-05:00 vps sshd-session[77]: Accepted publickey for ops from 2001:db8::5 port 2222 ssh2\n"
	logins, _, _ = parseSSHLog(iso)
	if len(logins) != 1 || logins[0].ip != "2001:db8::5" || !strings.HasPrefix(logins[0].last, "2026-12-12T03:04:05") {
		t.Fatalf("iso: %+v", logins)
	}
}

func TestAccessFindings(t *testing.T) {
	files := map[string]string{
		"/var/log/auth.log":                 authLog,
		"/etc/passwd":                       "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000::/home/deploy:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n",
		"/root/.ssh/authorized_keys":        "# comment\nssh-ed25519 AAAA root@laptop\n\nssh-ed25519 BBBB unknown\n",
		"/home/deploy/.ssh/authorized_keys": "ssh-ed25519 CCCC deploy\n",
		"/etc/ssh/keys/deploy":              "ssh-ed25519 DDDD extra\n",
	}
	mods := map[string]time.Time{
		"/root/.ssh/authorized_keys":        now.Add(-2 * time.Hour),
		"/home/deploy/.ssh/authorized_keys": now.Add(-90 * 24 * time.Hour),
		"/etc/ssh/keys/deploy":              now.Add(-90 * 24 * time.Hour),
	}
	sshT := "port 22\nauthorizedkeysfile .ssh/authorized_keys /etc/ssh/keys/%u\n"
	got := map[string]finding{}
	for _, f := range accessFindings(fakeEnv(files, mods, ""), sshT) {
		got[f.ID] = f
	}
	l := got["access.logins"]
	if l.Severity != "high" || !strings.Contains(l.Detail, "root from 203.0.113.66 by password") || !strings.Contains(l.Detail, "/var/log/auth.log") {
		t.Fatalf("logins: %+v", l)
	}
	if f := got["access.failed"]; !strings.Contains(f.Detail, "3 failed login attempts from 2 addresses") {
		t.Fatalf("failed: %+v", f)
	}
	k := got["access.keys"]
	if k.Severity != "high" || !strings.Contains(k.Detail, "3 authorized_keys file(s)") ||
		!strings.Contains(k.Detail, "root: /root/.ssh/authorized_keys (2 key(s)") ||
		!strings.Contains(k.Detail, "/etc/ssh/keys/deploy") || strings.Count(k.Detail, "CHANGED RECENTLY") != 1 {
		t.Fatalf("keys: %+v", k)
	}
}

func TestAccessFindingsFallbacks(t *testing.T) {
	journal := "2026-12-12T01:00:00-05:00 vps sshd[1]: Accepted publickey for ops from 198.51.100.9 port 1 ssh2\n"
	files := map[string]string{"/etc/passwd": "ops:x:1000:1000::/home/ops:/bin/sh\n"}
	got := map[string]finding{}
	for _, f := range accessFindings(fakeEnv(files, nil, journal), "") {
		got[f.ID] = f
	}
	if l := got["access.logins"]; l.Severity != "medium" || !strings.Contains(l.Detail, "systemd journal") {
		t.Fatalf("journal fallback: %+v", l)
	}
	if k := got["access.keys"]; k.Severity != "medium" || !strings.Contains(k.Detail, "No authorized_keys files found") {
		t.Fatalf("no keys: %+v", k)
	}
	none := accessFindings(fakeEnv(map[string]string{}, nil, ""), "")
	if none[0].ID != "access.logins" || none[0].Status != "unknown" || none[1].Status != "unknown" {
		t.Fatalf("unreadable must be unknown: %+v", none)
	}
}

func TestTrustedInterfaces(t *testing.T) {
	p, _ := defaults("balanced")
	for _, bad := range []string{"wg0;drop", "a b", "averyveryverylong0", "lo", `tun"0`} {
		p.TrustedInterfaces = []string{bad}
		if _, e := normalize(p); e == nil {
			t.Fatalf("accepted interface %q", bad)
		}
	}
	p.TrustedInterfaces = []string{"wg0", " tailscale0", "wg0"}
	p.TrustedCIDRs = []string{"192.0.2.0/24"}
	pl, e := makePlan(p, "ubuntu")
	if e != nil {
		t.Fatal(e)
	}
	if strings.Join(pl.Profile.TrustedInterfaces, ",") != "tailscale0,wg0" {
		t.Fatalf("not normalized: %v", pl.Profile.TrustedInterfaces)
	}
	fw := pl.FirewallPreview
	for _, want := range []string{`iifname "tailscale0" tcp dport 22 accept`, `iifname "wg0" tcp dport 22 accept`,
		"meta nfproto ipv4 tcp dport 22 drop", "meta nfproto ipv6 tcp dport 22 drop"} {
		if !strings.Contains(fw, want) {
			t.Fatalf("missing %q in\n%s", want, fw)
		}
	}
	notes := strings.Join(pl.Notes, " ")
	if !strings.Contains(notes, "second way in") || !strings.Contains(notes, "key expiry") || strings.Contains(notes, "left unrestricted") {
		t.Fatalf("notes: %s", notes)
	}
	pf, _ := makePlan(p, "freebsd")
	if !strings.Contains(pf.FirewallPreview, "pass in quick on wg0 proto tcp to any port 22") || !strings.Contains(pf.FirewallPreview, "block in quick inet6") {
		t.Fatalf("pf:\n%s", pf.FirewallPreview)
	}
	// Interface-only profile is enough to build a policy.
	p.TrustedCIDRs = nil
	pl, _ = makePlan(p, "ubuntu")
	if pl.FirewallPreview == "" {
		t.Fatal("interface-only profile produced no firewall policy")
	}
}

func TestFirewallApplyChecksInterface(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("nftables path is Linux-only")
	}
	old := ifaceExists
	defer func() { ifaceExists = old }()
	p, _ := defaults("balanced")
	p.TrustedInterfaces = []string{"tailscale0"}
	pl, _ := makePlan(p, "ubuntu")
	nft := &fakeNFT{}
	ifaceExists = func(string) bool { return false }
	if e := firewallApply(pl, nft.run, t.TempDir()); e == nil || !strings.Contains(e.Error(), "does not exist") {
		t.Fatalf("missing interface not refused: %v", e)
	}
	ifaceExists = func(string) bool { return true }
	if e := firewallApply(pl, nft.run, t.TempDir()); e != nil {
		t.Fatalf("apply with present interface: %v", e)
	}
}
