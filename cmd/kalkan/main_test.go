// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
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
