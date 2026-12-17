// Copyright 2026 Kalkan contributors
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "0.1.0-dev"
const sshConfig = "/etc/ssh/sshd_config"
const stateDir = "/var/lib/kalkan"
const marker = "# BEGIN KALKAN MANAGED SETTINGS\n"
const endMarker = "# END KALKAN MANAGED SETTINGS\n"

type finding struct {
	ID             string `json:"id"`
	Severity       string `json:"severity"`
	Status         string `json:"status"`
	Detail         string `json:"detail"`
	Recommendation string `json:"recommendation"`
}
type report struct {
	Version  string    `json:"version"`
	OS       string    `json:"os"`
	Findings []finding `json:"findings"`
}
type profile struct {
	Name             string   `json:"name"`
	MaxAuthTries     int      `json:"max_auth_tries"`
	LoginGraceTime   int      `json:"login_grace_seconds"`
	DisableRoot      bool     `json:"disable_root"`
	DisablePasswords bool     `json:"disable_passwords"`
	TrustedCIDRs     []string `json:"trusted_cidrs,omitempty"`
	// TrustedInterfaces lets SSH in only through named interfaces such as a
	// Tailscale or WireGuard tunnel, for administrators without a fixed IP.
	// Matching the interface is safer than trusting Tailscale's addresses,
	// which come from the RFC 6598 shared space also used by carrier-grade NAT.
	TrustedInterfaces []string `json:"trusted_interfaces,omitempty"`
	SSHPort           int      `json:"ssh_port"`
	QuantumReady      bool     `json:"quantum_ready,omitempty"`
}
type plan struct {
	Profile         profile  `json:"profile"`
	OS              string   `json:"os"`
	SSHSettings     string   `json:"ssh_settings"`
	FirewallPreview string   `json:"firewall_preview,omitempty"`
	Notes           []string `json:"notes"`
}
type runner func(string, ...string) (string, error)

func command(name string, args ...string) (string, error) {
	// Never invoke a shell. Search only fixed system directories when elevated.
	var path string
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"} {
		p := filepath.Join(dir, name)
		if s, e := os.Stat(p); e == nil && s.Mode().IsRegular() && s.Mode()&0111 != 0 {
			path = p
			break
		}
	}
	if path == "" {
		return "", fmt.Errorf("%s unavailable", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, path, args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin", "LC_ALL=C"}
	b, e := c.CombinedOutput()
	if ctx.Err() != nil {
		return string(b), ctx.Err()
	}
	if e != nil {
		return string(b), fmt.Errorf("%s: %w: %s", name, e, strings.TrimSpace(string(b)))
	}
	return string(b), nil
}
func platform() string {
	if runtime.GOOS != "linux" {
		return runtime.GOOS
	}
	b, e := os.ReadFile("/etc/os-release")
	if e != nil {
		return "linux"
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "ID=") {
			return strings.Trim(strings.TrimPrefix(l, "ID="), "\"' ")
		}
	}
	return "linux"
}
func supported(osID string) bool {
	switch osID {
	case "ubuntu", "debian", "rhel", "rocky", "almalinux", "freebsd", "openbsd":
		return true
	}
	return false
}
func sshValues(s string) map[string][]string {
	m := map[string][]string{}
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) > 1 {
			m[f[0]] = append(m[f[0]], strings.Join(f[1:], " "))
		}
	}
	return m
}
func first(m map[string][]string, k string) string {
	if len(m[k]) > 0 {
		return m[k][0]
	}
	return ""
}
func audit(run runner, osID string) report {
	return auditWith(hostEnv(run), osID)
}

func auditWith(env sysEnv, osID string) report {
	run := env.run
	r := report{Version: version, OS: osID, Findings: []finding{}}
	add := func(id, sev, status, detail, recommendation string) {
		r.Findings = append(r.Findings, finding{id, sev, status, detail, recommendation})
	}
	out, e := run("sshd", "-T")
	sshT := ""
	if e == nil {
		sshT = out
	}
	if e != nil {
		add("ssh.config", "high", "unknown", "Cannot inspect effective SSH settings; run with appropriate local privileges.", "Validate with sshd -t and inspect Match blocks.")
	} else {
		m := sshValues(out)
		checks := []struct{ k, want, sev, rec string }{{"permitrootlogin", "no", "high", "Use a verified named administrator account."}, {"passwordauthentication", "no", "high", "Prefer verified public-key access; preserve required MFA."}, {"permitemptypasswords", "no", "high", "Reject empty passwords."}, {"pubkeyauthentication", "yes", "high", "Enable public-key authentication."}}
		for _, c := range checks {
			v := first(m, c.k)
			status := "review"
			if v == c.want {
				status = "pass"
			}
			if v == "" {
				status = "unknown"
			}
			add("ssh."+c.k, c.sev, status, v, c.rec)
		}
		add("ssh.port", "info", "review", strings.Join(m["port"], ", "), "Restrict management access with a firewall or private management network. A non-default port is optional.")
		add("ssh.context", "info", "review", "Global effective settings only; Match blocks and systemd socket activation may change behavior.", "Verify effective settings for each administrator and listener.")
	}
	var fw string
	switch osID {
	case "freebsd", "openbsd":
		fw = "pfctl"
	default:
		fw = "nft"
	}
	args := []string{"list", "ruleset"}
	if fw == "pfctl" {
		args = []string{"-s", "info"}
	}
	if b, e := run(fw, args...); e == nil {
		if strings.TrimSpace(b) == "" || (fw == "pfctl" && strings.Contains(strings.ToLower(b), "status: disabled")) {
			add("firewall.state", "high", "review", "No active rules reported.", "Enable a platform-native firewall after reviewing existing services.")
		} else {
			add("firewall.state", "medium", "review", "Native firewall information is available; policy effectiveness is not inferred.", "Review IPv4 and IPv6 inbound policy and upstream security groups.")
		}
	} else {
		add("firewall.state", "high", "unknown", "Native firewall state could not be verified.", "Inspect native firewall and cloud firewall independently.")
	}
	if osID == "freebsd" || osID == "openbsd" {
		add("system.updates", "high", "review", "Patch status not inferred.", "Review vendor security advisories and supported update mechanisms.")
	} else {
		add("system.updates", "high", "review", "Patch status not inferred.", "Use the distribution's security updates and evaluate automatic patching.")
	}
	add("system.users", "medium", "review", "Account access requires administrator review.", "Review privileged accounts, sudo/doas policy, unused accounts, service users and SSH keys.")
	add("system.logging", "medium", "review", "Log retention and forwarding not automatically evaluated.", "Enable protected authentication logs and appropriate alerting.")
	add("system.services", "medium", "review", "Listening services are not automatically stopped.", "Inventory expected listeners, containers, and public services.")
	r.Findings = append(r.Findings, quantumFinding(sshT))
	r.Findings = append(r.Findings, accessFindings(env, sshT)...)
	return r
}
func defaults(name string) (profile, error) {
	p := profile{Name: name, SSHPort: 22, MaxAuthTries: 4, LoginGraceTime: 60}
	switch name {
	case "balanced":
	case "strict":
		p.MaxAuthTries = 3
		p.LoginGraceTime = 30
		p.DisableRoot = true
		p.DisablePasswords = true
	case "custom":
	default:
		return p, errors.New("profile must be balanced, strict or custom")
	}
	return p, nil
}
func normalize(p profile) (profile, error) {
	if _, e := defaults(p.Name); e != nil {
		return p, e
	}
	if p.SSHPort < 1 || p.SSHPort > 65535 {
		return p, errors.New("invalid SSH port")
	}
	if p.MaxAuthTries < 1 || p.MaxAuthTries > 10 || p.LoginGraceTime < 15 || p.LoginGraceTime > 120 {
		return p, errors.New("invalid SSH authentication limits")
	}
	seen := map[string]bool{}
	valid := []string{}
	for _, s := range p.TrustedCIDRs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		x, e := netip.ParsePrefix(s)
		if e != nil {
			return p, fmt.Errorf("invalid CIDR %q", s)
		}
		if x.Bits() == 0 || x.Addr().Is4In6() {
			return p, errors.New("use specific native IPv4 or IPv6 management prefixes")
		}
		v := x.Masked().String()
		if !seen[v] {
			seen[v] = true
			valid = append(valid, v)
		}
	}
	sort.Strings(valid)
	p.TrustedCIDRs = valid
	seenIf := map[string]bool{}
	ifaces := []string{}
	for _, n := range p.TrustedInterfaces {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if !validIfaceName(n) {
			return p, fmt.Errorf("invalid interface name %q", n)
		}
		if n == "lo" || n == "lo0" {
			return p, errors.New("the loopback interface is always allowed; list a VPN interface such as tailscale0 or wg0")
		}
		if !seenIf[n] {
			seenIf[n] = true
			ifaces = append(ifaces, n)
		}
	}
	sort.Strings(ifaces)
	p.TrustedInterfaces = ifaces
	return p, nil
}

// validIfaceName accepts Linux/BSD interface names: 1-15 of [A-Za-z0-9._-],
// which also keeps them safe to quote in nft and PF rules.
func validIfaceName(n string) bool {
	if len(n) == 0 || len(n) > 15 || n == "." || n == ".." {
		return false
	}
	for _, c := range n {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// restrictedFamilies decides which address families the drop rules cover.
// A trusted interface is family-agnostic, so it restricts both.
func restrictedFamilies(p profile) (has4, has6 bool) {
	if len(p.TrustedInterfaces) > 0 {
		return true, true
	}
	return cidrFamilies(p.TrustedCIDRs)
}
func sshSettings(p profile) string {
	s := fmt.Sprintf("PermitEmptyPasswords no\nMaxAuthTries %d\nLoginGraceTime %d\n", p.MaxAuthTries, p.LoginGraceTime)
	if p.DisableRoot {
		s += "PermitRootLogin no\n"
	}
	if p.DisablePasswords {
		// Disables RFC 4252 password authentication only. RFC 4256
		// keyboard-interactive stays on, because MFA often runs over it.
		s += "PasswordAuthentication no\n"
	}
	return s
}
func firewallPreview(p profile, osID string) string {
	if len(p.TrustedCIDRs) == 0 && len(p.TrustedInterfaces) == 0 {
		return ""
	}
	if osID == "freebsd" || osID == "openbsd" {
		var b strings.Builder
		b.WriteString("# PF policy fragment; administrator must review anchor placement and existing rules.\n")
		for _, n := range p.TrustedInterfaces {
			fmt.Fprintf(&b, "pass in quick on %s proto tcp to any port %d keep state\n", n, p.SSHPort)
		}
		for _, s := range p.TrustedCIDRs {
			fmt.Fprintf(&b, "pass in quick proto tcp from %s to any port %d keep state\n", s, p.SSHPort)
		}
		// Block only the address families that have a trusted prefix, so an
		// IPv4-only list never cuts off administrators who connect over IPv6.
		has4, has6 := restrictedFamilies(p)
		if has4 {
			fmt.Fprintf(&b, "block in quick inet proto tcp to any port %d\n", p.SSHPort)
		}
		if has6 {
			fmt.Fprintf(&b, "block in quick inet6 proto tcp to any port %d\n", p.SSHPort)
		}
		return b.String()
	}
	// Isolated nftables table; does not modify existing chains. Existing firewalls may further deny traffic.
	var b strings.Builder
	b.WriteString("table inet kalkan {\n chain management {\n  type filter hook input priority -150; policy accept;\n  ct state established,related accept\n  iifname \"lo\" accept\n")
	for _, n := range p.TrustedInterfaces {
		fmt.Fprintf(&b, "  iifname \"%s\" tcp dport %d accept\n", n, p.SSHPort)
	}
	for _, s := range p.TrustedCIDRs {
		x, _ := netip.ParsePrefix(s)
		family := "ip"
		if x.Addr().Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&b, "  %s saddr %s tcp dport %d accept\n", family, s, p.SSHPort)
	}
	// Drop only for the address families that have a trusted prefix (see PF above).
	has4, has6 := restrictedFamilies(p)
	if has4 {
		fmt.Fprintf(&b, "  meta nfproto ipv4 tcp dport %d drop\n", p.SSHPort)
	}
	if has6 {
		fmt.Fprintf(&b, "  meta nfproto ipv6 tcp dport %d drop\n", p.SSHPort)
	}
	b.WriteString(" }\n}\n")
	return b.String()
}

// cidrFamilies reports which address families appear in a normalized CIDR list
// (CIDR notation per RFC 4632; IPv6 per RFC 4291).
func cidrFamilies(cidrs []string) (has4, has6 bool) {
	for _, s := range cidrs {
		x, e := netip.ParsePrefix(s)
		if e != nil {
			continue
		}
		if x.Addr().Is4() {
			has4 = true
		} else {
			has6 = true
		}
	}
	return has4, has6
}
func makePlan(p profile, osID string) (plan, error) {
	p, e := normalize(p)
	if e != nil {
		return plan{}, e
	}
	notes := []string{
		"Read-only plan. Review application and administrator dependencies.",
		"SSH apply stages and validates configuration; it does not reload the daemon.",
		"Changing the SSH listener, removing broad existing firewall rules, and PF integration require separate administrator review.",
		"PasswordAuthentication does not disable keyboard-interactive authentication. Preserve MFA and verify effective Match contexts.",
		"Linux nftables application is explicit, runtime-only, and requires an out-of-band console. It does not persist across reboot unless separately integrated.",
	}
	if len(p.TrustedInterfaces) > 0 {
		via := strings.Join(p.TrustedInterfaces, ", ")
		if len(p.TrustedCIDRs) > 0 {
			via += " and the listed networks"
		}
		notes = append(notes,
			"SSH will be reachable only through "+via+". Before applying, confirm you can log in over that interface, and keep a second way in that does not depend on it: the provider's web console, or a trusted network from a fixed address.",
			"Tailscale: turn off key expiry for this server in the admin console, or the tunnel drops when the key expires and SSH goes with it.")
	} else if has4, has6 := cidrFamilies(p.TrustedCIDRs); has4 != has6 {
		if has4 {
			notes = append(notes, "Only IPv4 management prefixes were given, so SSH over IPv6 is left unrestricted by this policy. Add an IPv6 prefix to restrict it too.")
		} else {
			notes = append(notes, "Only IPv6 management prefixes were given, so SSH over IPv4 is left unrestricted by this policy. Add an IPv4 prefix to restrict it too.")
		}
	}
	return plan{p, osID, sshSettings(p), firewallPreview(p, osID), notes}, nil
}
func replaceManaged(original []byte, settings string) ([]byte, error) {
	s := string(original)
	if strings.HasPrefix(s, marker) {
		i := strings.Index(s, endMarker)
		if i < 0 {
			return nil, errors.New("incomplete managed block")
		}
		s = s[i+len(endMarker):]
	}
	if strings.Contains(s, marker) || strings.Contains(s, endMarker) {
		return nil, errors.New("unexpected managed block")
	}
	return []byte(marker + settings + endMarker + s), nil
}
func safeConsole(confirmed bool) error {
	return checkConsole(confirmed, os.Geteuid(), os.Getenv, processInfo(command), os.Getppid())
}

// checkConsole refuses mutating commands unless the operator attested to an
// out-of-band console, runs as root, and is not inside an SSH session.
// sudo clears SSH_* variables by default, so the process ancestry is checked
// as well: any sshd parent means the command came in over SSH.
func checkConsole(confirmed bool, euid int, getenv func(string) string, info procInfo, ppid int) error {
	if !confirmed {
		return errors.New("explicit --console-confirmed required; verify out-of-band console and tested administrator access first")
	}
	if euid != 0 {
		return errors.New("root privileges required")
	}
	for _, k := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"} {
		if getenv(k) != "" {
			return errors.New("changes refused inside an SSH session")
		}
	}
	found, e := sessionAncestor(info, ppid)
	if e != nil {
		return fmt.Errorf("cannot verify that this is not an SSH session, refusing: %w", e)
	}
	switch found {
	case "sshd":
		return errors.New("changes refused inside an SSH session (sshd found among parent processes)")
	case "multiplexer":
		return errors.New("changes refused inside tmux or screen, which may be attached over SSH; run directly on the console")
	}
	// An explicit attestation is still required; no local check can prove console access.
	return nil
}

// procInfo returns the parent PID and command name of a process.
type procInfo func(pid int) (ppid int, name string, err error)

// processInfo reads /proc on Linux and falls back to ps(1) elsewhere.
func processInfo(run runner) procInfo {
	if runtime.GOOS == "linux" {
		return procStat
	}
	return func(pid int) (int, string, error) {
		out, e := run("ps", "-o", "ppid=,comm=", "-p", strconv.Itoa(pid))
		if e != nil {
			return 0, "", e
		}
		f := strings.Fields(out)
		if len(f) < 2 {
			return 0, "", fmt.Errorf("unexpected ps output for pid %d", pid)
		}
		ppid, e := strconv.Atoi(f[0])
		if e != nil {
			return 0, "", e
		}
		return ppid, strings.Join(f[1:], " "), nil
	}
}

func procStat(pid int) (int, string, error) {
	b, e := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if e != nil {
		return 0, "", e
	}
	return parseProcStat(string(b))
}

// parseProcStat parses "pid (comm) state ppid ..."; comm may contain spaces and parentheses.
func parseProcStat(s string) (int, string, error) {
	lp, rp := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if lp < 0 || rp < lp {
		return 0, "", errors.New("malformed /proc stat")
	}
	f := strings.Fields(s[rp+1:])
	if len(f) < 2 {
		return 0, "", errors.New("malformed /proc stat")
	}
	ppid, e := strconv.Atoi(f[1])
	if e != nil {
		return 0, "", e
	}
	return ppid, s[lp+1 : rp], nil
}

// sessionAncestor walks up from pid and returns "sshd" or "multiplexer" if
// such a process is found, or "" once it reaches init.
func sessionAncestor(info procInfo, pid int) (string, error) {
	for i := 0; i < 128 && pid > 1; i++ {
		ppid, name, e := info(pid)
		if e != nil {
			return "", e
		}
		base := filepath.Base(name)
		switch {
		case base == "sshd" || strings.HasPrefix(base, "sshd-") || strings.HasPrefix(base, "sshd:"):
			return "sshd", nil
		case strings.HasPrefix(base, "tmux") || strings.HasPrefix(strings.ToLower(base), "screen"):
			return "multiplexer", nil
		}
		if ppid == pid {
			break
		}
		pid = ppid
	}
	return "", nil
}
func statePath() string {
	if runtime.GOOS == "freebsd" || runtime.GOOS == "openbsd" {
		return "/var/db/kalkan"
	}
	return stateDir
}
func ensureState() (string, error) {
	d := statePath()
	if e := os.MkdirAll(d, 0700); e != nil {
		return "", e
	}
	i, e := os.Lstat(d)
	if e != nil {
		return "", e
	}
	if !i.IsDir() || i.Mode().Perm() != 0700 || !ownedByRoot(i) {
		return "", errors.New("unsafe state directory")
	}
	return d, nil
}

// mutationLock serializes every privileged SSH or firewall change using the
// same root-owned state directory. Never unlink the lock file.
func mutationLock(dir string) (*os.File, error) { return openMutationLock(dir, 0) }
func openMutationLock(dir string, uid uint32) (*os.File, error) {
	fd, err := syscall.Open(filepath.Join(dir, "mutation.lock"), syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "mutation.lock")
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		f.Close()
		return nil, errors.New("unsafe mutation lock")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uid {
		f.Close()
		return nil, errors.New("unsafe mutation lock owner")
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another Kalkan mutation is in progress")
	}
	return f, nil
}
func lockMutation() (*os.File, error) {
	d, e := ensureState()
	if e != nil {
		return nil, e
	}
	return mutationLock(d)
}
func ownedByRoot(i os.FileInfo) bool {
	st, ok := i.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}
func atomicWrite(path string, b []byte, mode os.FileMode) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".kalkan-")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if e = f.Chmod(mode.Perm()); e != nil {
		return e
	}
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(tmp, path)
}
func writeNew(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	return f.Sync()
}
func stageSSH(p plan, run runner) (string, error) {
	if !supported(p.OS) {
		return "", errors.New("unsupported operating system")
	}
	if _, e := run("sshd", "-t", "-f", sshConfig); e != nil {
		return "", fmt.Errorf("existing config invalid: %w", e)
	}
	i, e := os.Lstat(sshConfig)
	if e != nil {
		return "", e
	}
	if !i.Mode().IsRegular() || !ownedByRoot(i) || i.Mode().Perm()&0022 != 0 {
		return "", errors.New("unsafe SSH config path or permissions")
	}
	old, e := os.ReadFile(sshConfig)
	if e != nil {
		return "", e
	}
	if p.Profile.QuantumReady {
		line, err := quantumSettings(run)
		if err != nil {
			return "", err
		}
		if !strings.HasSuffix(p.SSHSettings, line) {
			return "", errors.New("hybrid key exchange policy changed; generate a fresh plan")
		}
	}
	candidate, e := replaceManaged(old, p.SSHSettings)
	if e != nil {
		return "", e
	}
	if bytes.Equal(candidate, old) {
		return "unchanged", nil
	}
	// Validate a candidate next to the original so relative includes retain their normal context.
	f, e := os.CreateTemp(filepath.Dir(sshConfig), ".kalkan-check-")
	if e != nil {
		return "", e
	}
	name := f.Name()
	defer os.Remove(name)
	if _, e = f.Write(candidate); e != nil {
		f.Close()
		return "", e
	}
	if e = f.Close(); e != nil {
		return "", e
	}
	if _, e = run("sshd", "-t", "-f", name); e != nil {
		return "", e
	}
	out, e := run("sshd", "-T", "-f", name)
	if e != nil {
		return "", e
	}
	m := sshValues(out)
	for _, l := range strings.Split(strings.TrimSpace(p.SSHSettings), "\n") {
		fields := strings.Fields(l)
		k := strings.ToLower(fields[0])
		want := fields[1]
		// OpenSSH renders LoginGraceTime as numeric seconds.
		if first(m, k) != want {
			return "", fmt.Errorf("effective setting differs: %s", k)
		}
	}
	d, e := ensureState()
	if e != nil {
		return "", e
	}
	backup := filepath.Join(d, "sshd-"+time.Now().UTC().Format("20060102T150405.000000000")+".conf")
	if e = writeNew(backup, old); e != nil {
		return "", e
	}
	current, e := os.ReadFile(sshConfig)
	if e != nil || !bytes.Equal(current, old) {
		return "", errors.New("configuration changed concurrently; not applied")
	}
	if e = atomicWrite(sshConfig, candidate, i.Mode()); e != nil {
		return "", e
	}
	if _, e = run("sshd", "-t", "-f", sshConfig); e != nil {
		if re := atomicWrite(sshConfig, old, i.Mode()); re != nil {
			return backup, fmt.Errorf("validation failed and rollback failed: %v / %v", e, re)
		}
		return backup, fmt.Errorf("post-write validation failed; restored original: %w", e)
	}
	return backup, nil
}
func restoreSSH(id string, run runner) error {
	if filepath.Base(id) != id || !strings.HasPrefix(id, "sshd-") || !strings.HasSuffix(id, ".conf") {
		return errors.New("provide backup basename")
	}
	d, e := ensureState()
	if e != nil {
		return e
	}
	path := filepath.Join(d, id)
	i, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !i.Mode().IsRegular() || !ownedByRoot(i) || i.Mode().Perm() != 0600 {
		return errors.New("invalid backup")
	}
	old, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	target, e := os.Lstat(sshConfig)
	if e != nil || !target.Mode().IsRegular() || !ownedByRoot(target) || target.Mode().Perm()&0022 != 0 {
		return errors.New("invalid current SSH configuration")
	}
	current, e := os.ReadFile(sshConfig)
	if e != nil {
		return e
	}
	// Validate in the SSH configuration directory, matching normal relative include resolution.
	f, e := os.CreateTemp(filepath.Dir(sshConfig), ".kalkan-restore-")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if _, e = f.Write(old); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if _, e = run("sshd", "-t", "-f", name); e != nil {
		return e
	}
	checkpoint := filepath.Join(d, "sshd-"+time.Now().UTC().Format("20060102T150405.000000000")+".conf")
	if e = writeNew(checkpoint, current); e != nil {
		return e
	}
	if e = atomicWrite(sshConfig, old, target.Mode()); e != nil {
		return e
	}
	if _, e = run("sshd", "-t", "-f", sshConfig); e != nil {
		if re := atomicWrite(sshConfig, current, target.Mode()); re != nil {
			return fmt.Errorf("rollback validation and recovery failed: %v / %v", e, re)
		}
		return e
	}
	return nil
}

// ifaceExists reports whether a network interface is present (Linux sysfs).
var ifaceExists = func(name string) bool {
	_, e := os.Stat(filepath.Join("/sys/class/net", name))
	return e == nil
}

// kalkanTablePresent reports whether the Kalkan nftables table is loaded.
func kalkanTablePresent(run runner) (bool, error) {
	tables, e := run("nft", "list", "tables")
	if e != nil {
		return false, e
	}
	for _, l := range strings.Split(tables, "\n") {
		if strings.TrimSpace(l) == "table inet kalkan" {
			return true, nil
		}
	}
	return false, nil
}

func firewallApply(p plan, run runner, d string) error {
	if runtime.GOOS != "linux" || !supported(p.OS) {
		return errors.New("automatic runtime firewall support is Linux-only; use reviewed PF preview on BSD")
	}
	if len(p.Profile.TrustedCIDRs) == 0 && len(p.Profile.TrustedInterfaces) == 0 {
		return errors.New("at least one trusted management CIDR or interface required")
	}
	for _, n := range p.Profile.TrustedInterfaces {
		if !ifaceExists(n) {
			return fmt.Errorf("interface %s does not exist on this host; bring the VPN up and confirm you can log in over it first", n)
		}
	}
	out, e := run("sshd", "-T")
	if e != nil {
		return e
	}
	ports := sshValues(out)["port"]
	if len(ports) != 1 || ports[0] != strconv.Itoa(p.Profile.SSHPort) {
		return errors.New("SSH port differs from global effective config; review manually")
	}
	present, e := kalkanTablePresent(run)
	if e != nil {
		return e
	}
	receipt := filepath.Join(d, "firewall.sha256")
	if present {
		if _, e = os.Lstat(receipt); os.IsNotExist(e) {
			return errors.New("a Kalkan table is loaded but has no receipt; inspect it with 'nft list table inet kalkan' and remove it manually with 'nft delete table inet kalkan' if it is yours")
		}
		return errors.New("Kalkan table already exists; inspect it, then use firewall-remove before applying again")
	}
	// The table is runtime-only, so a reboot or firewall reload removes it while
	// the receipt stays behind. A receipt without a table is stale: clear it.
	if _, e = os.Lstat(receipt); e == nil {
		if e = os.Remove(receipt); e != nil {
			return fmt.Errorf("cannot clear stale firewall receipt: %w", e)
		}
		fmt.Fprintln(os.Stderr, "kalkan: cleared a stale firewall receipt; the previous table is no longer loaded (reboot or firewall reload)")
	} else if !os.IsNotExist(e) {
		return e
	}
	// Use a private immutable-by-other-users staging file and nft's atomic batch validation.
	f, e := os.CreateTemp(d, "firewall-*.nft")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if _, e = f.WriteString(p.FirewallPreview); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if _, e = run("nft", "-c", "-f", name); e != nil {
		return e
	}
	if _, e = run("nft", "-f", name); e != nil {
		return e
	}
	listing, e := run("nft", "list", "table", "inet", "kalkan")
	if e != nil {
		return fmt.Errorf("firewall applied; ownership receipt unavailable: %w", e)
	}
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(listing)))
	if e = writeNew(receipt, []byte(hash)); e != nil {
		return fmt.Errorf("firewall applied; ownership receipt not written: %w", e)
	}
	return nil
}

// firewallRemove deletes the Kalkan table only if it matches the receipt.
// If the table is already gone, it clears the leftover receipt.
func firewallRemove(run runner, d string) (string, error) {
	receipt := filepath.Join(d, "firewall.sha256")
	expected, re := os.ReadFile(receipt)
	present, e := kalkanTablePresent(run)
	if e != nil {
		return "", e
	}
	switch {
	case re != nil && !os.IsNotExist(re):
		return "", re
	case re != nil && present:
		return "", errors.New("no Kalkan firewall ownership receipt; refusing removal. Inspect with 'nft list table inet kalkan'")
	case re != nil:
		return "Nothing to remove: no Kalkan table is loaded.", nil
	case !present:
		if e = os.Remove(receipt); e != nil {
			return "", e
		}
		return "The Kalkan table was no longer loaded (reboot or firewall reload); cleared the stale receipt.", nil
	}
	listing, e := run("nft", "list", "table", "inet", "kalkan")
	if e != nil {
		return "", e
	}
	if string(expected) != fmt.Sprintf("%x", sha256.Sum256([]byte(listing))) {
		return "", errors.New("firewall differs from Kalkan receipt; refusing removal")
	}
	if _, e = run("nft", "delete", "table", "inet", "kalkan"); e != nil {
		return "", e
	}
	if e = os.Remove(receipt); e != nil {
		return "", e
	}
	return "Kalkan firewall table removed.", nil
}
func emit(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
func ask(r *bufio.Reader, q string) (string, error) {
	fmt.Fprint(os.Stderr, q)
	v, e := r.ReadString('\n')
	if e != nil {
		return "", e
	}
	return strings.TrimSpace(v), nil
}
func choose(r *bufio.Reader, q string) (bool, error) {
	s, e := ask(r, q+" [y/N]: ")
	return strings.EqualFold(s, "y") || strings.EqualFold(s, "yes"), e
}
func prompt(p profile) (profile, error) {
	r := bufio.NewReader(os.Stdin)
	var e error
	if !p.QuantumReady {
		p.QuantumReady, e = choose(r, "Require hybrid post-quantum SSH key exchange (older clients may lose access)?")
		if e != nil {
			return p, e
		}
	}
	p.DisableRoot, e = choose(r, "Disable root SSH login (only after testing named admin access)?")
	if e != nil {
		return p, e
	}
	p.DisablePasswords, e = choose(r, "Disable SSH password authentication (keep keyboard-interactive unchanged)?")
	if e != nil {
		return p, e
	}
	s, e := ask(r, "Current/intended SSH listener port ["+strconv.Itoa(p.SSHPort)+"]: ")
	if e != nil {
		return p, e
	}
	if s != "" {
		p.SSHPort, e = strconv.Atoi(s)
		if e != nil {
			return p, e
		}
	}
	s, e = ask(r, "Trusted IPv4/IPv6 management CIDRs (comma-separated, blank to skip firewall): ")
	if e != nil {
		return p, e
	}
	if s != "" {
		p.TrustedCIDRs = strings.Split(s, ",")
	}
	s, e = ask(r, "Trusted VPN interfaces such as tailscale0 or wg0 (comma-separated, blank for none): ")
	if e != nil {
		return p, e
	}
	if s != "" {
		p.TrustedInterfaces = strings.Split(s, ",")
	}
	return p, nil
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: kalkan audit|verify|plan|harden|apply|rollback|firewall-apply|firewall-remove|version")
	}
	sub := args[0]
	if sub == "version" {
		fmt.Println(version)
		return nil
	}
	osID := platform()
	f := flag.NewFlagSet(sub, flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	profileName := f.String("profile", "balanced", "balanced, strict, custom")
	input := f.String("config", "", "JSON profile file")
	console := f.Bool("console-confirmed", false, "attest tested out-of-band console and independent administrator access")
	approve := f.Bool("approve", false, "explicit approval of reviewed changes")
	backup := f.String("backup", "", "SSH backup basename")
	quantum := f.Bool("quantum-ready", false, "require hybrid post-quantum SSH key exchange (plan, harden, apply)")
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	switch sub {
	case "audit", "verify":
		return emit(audit(command, osID))
	case "rollback":
		if e := safeConsole(*console); e != nil {
			return e
		}
		if !*approve {
			return errors.New("--approve required")
		}
		lock, e := lockMutation()
		if e != nil {
			return e
		}
		defer lock.Close()
		if e := restoreSSH(*backup, command); e != nil {
			return e
		}
		fmt.Println("SSH configuration restored and syntax validated; review before manual reload.")
		return nil
	case "firewall-remove":
		if e := safeConsole(*console); e != nil {
			return e
		}
		if !*approve {
			return errors.New("--approve required")
		}
		if runtime.GOOS != "linux" {
			return errors.New("Linux only")
		}
		d, e := ensureState()
		if e != nil {
			return e
		}
		lock, e := mutationLock(d)
		if e != nil {
			return e
		}
		defer lock.Close()
		msg, e := firewallRemove(command, d)
		if e != nil {
			return e
		}
		fmt.Println(msg)
		return nil
	case "plan", "harden", "apply", "firewall-apply":
	default:
		return errors.New("unknown command")
	}
	p, e := defaults(*profileName)
	if e != nil {
		return e
	}
	if *input != "" {
		b, e := os.Open(*input)
		if e != nil {
			return e
		}
		defer b.Close()
		dec := json.NewDecoder(io.LimitReader(b, 65536))
		dec.DisallowUnknownFields()
		if e = dec.Decode(&p); e != nil {
			return e
		}
		var extra any
		if e = dec.Decode(&extra); e != io.EOF {
			return errors.New("extra JSON data")
		}
	}
	if *quantum {
		p.QuantumReady = true
	}
	if sub == "harden" {
		p, e = prompt(p)
		if e != nil {
			return e
		}
	}
	pl, e := makePlan(p, osID)
	if e != nil {
		return e
	}
	if pl.Profile.QuantumReady && sub != "firewall-apply" {
		pl, e = quantumPlan(pl, command)
		if e != nil {
			return e
		}
	} else if pl.Profile.QuantumReady {
		pl.Notes = append(pl.Notes, "Firewall-only operation; post-quantum SSH settings are not applied.")
	}
	if e = emit(pl); e != nil {
		return e
	}
	if sub == "plan" || sub == "harden" {
		return nil
	}
	if e = safeConsole(*console); e != nil {
		return e
	}
	if !*approve {
		return errors.New("--approve required after reviewing plan")
	}
	lock, e := lockMutation()
	if e != nil {
		return e
	}
	defer lock.Close()
	if sub == "firewall-apply" {
		d, e := ensureState()
		if e != nil {
			return e
		}
		return firewallApply(pl, command, d)
	}
	checkpoint, e := stageSSH(pl, command)
	if e != nil {
		return e
	}
	fmt.Fprintf(os.Stderr, "SSH stage: %s. Daemon not reloaded; verify access and reload manually.\n", checkpoint)
	return nil
}
func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "kalkan:", e)
		os.Exit(1)
	}
}
