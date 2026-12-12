// Copyright 2026 Kalkan contributors
// SPDX-License-Identifier: Apache-2.0
package main

// Read-only checks that answer "is someone already in?" before hardening:
// who has logged in over SSH recently, how much failed-login noise there is,
// and which authorized_keys files exist and changed recently.

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// sysEnv is the slice of the host that the access checks read. Tests replace it.
type sysEnv struct {
	run      runner
	readFile func(string) ([]byte, error)
	stat     func(string) (os.FileInfo, error)
	now      func() time.Time
}

func hostEnv(run runner) sysEnv {
	return sysEnv{run: run, readFile: readTail, stat: os.Stat, now: time.Now}
}

// readTail reads at most the last 16 MiB of a file, enough for recent log history.
func readTail(path string) ([]byte, error) {
	const max = 16 << 20
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if i, e := f.Stat(); e == nil && i.Size() > max {
		if _, e = f.Seek(i.Size()-max, io.SeekStart); e != nil {
			return nil, e
		}
	}
	return io.ReadAll(io.LimitReader(f, max))
}

// Authentication logs by platform, newest file only.
var authLogs = []string{"/var/log/auth.log", "/var/log/secure", "/var/log/authlog"}

const recentWindow = 7 * 24 * time.Hour

// Log lines follow BSD syslog (RFC 3164) or ISO 8601 timestamps (RFC 3339,
// as used by RFC 5424 syslog and the systemd journal). Method names such as
// publickey and password come from RFC 4252, keyboard-interactive from RFC 4256.
var (
	reAccepted = regexp.MustCompile(`Accepted (\S+) for (\S+) from (\S+) port`)
	reFailed   = regexp.MustCompile(`(?:Failed \S+ for (?:invalid user )?\S+|Invalid user \S* ?) from (\S+)`)
)

type loginStat struct {
	user, ip, method, last string
	count                  int
}

// sshLog returns the SSH lines from the first readable auth log, or from the
// systemd journal when no log file is readable. source names where it came from.
func sshLog(env sysEnv) (text, source string, ok bool) {
	for _, p := range authLogs {
		if b, e := env.readFile(p); e == nil {
			return string(b), p, true
		}
	}
	out, e := env.run("journalctl", "--no-pager", "-o", "short-iso", "--since", "7 days ago", "-t", "sshd", "-t", "sshd-session")
	if e == nil {
		return out, "the systemd journal (last 7 days)", true
	}
	return "", "", false
}

// logTime returns the timestamp text at the start of a syslog or ISO line.
func logTime(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return ""
	}
	if strings.Contains(f[0], "T") && strings.Contains(f[0], "-") {
		return f[0]
	}
	if len(f) >= 3 {
		return strings.Join(f[:3], " ")
	}
	return f[0]
}

func parseSSHLog(text string) (logins []loginStat, failed, failedIPs int) {
	byKey := map[string]*loginStat{}
	ips := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if m := reAccepted.FindStringSubmatch(line); m != nil {
			k := m[2] + "\x00" + m[3] + "\x00" + m[1]
			s := byKey[k]
			if s == nil {
				s = &loginStat{user: m[2], ip: m[3], method: m[1]}
				byKey[k] = s
			}
			s.count++
			s.last = logTime(line)
			continue
		}
		if m := reFailed.FindStringSubmatch(line); m != nil {
			failed++
			ips[m[1]] = true
		}
	}
	for _, s := range byKey {
		logins = append(logins, *s)
	}
	sort.Slice(logins, func(i, j int) bool {
		if logins[i].count != logins[j].count {
			return logins[i].count > logins[j].count
		}
		return logins[i].user+logins[i].ip < logins[j].user+logins[j].ip
	})
	return logins, failed, len(ips)
}

type keyFile struct {
	user, path string
	keys       int
	mod        time.Time
}

// keyFiles lists authorized_keys files for every account, following the
// AuthorizedKeysFile setting from sshd -T (tokens %h, %u, %U, %%).
func keyFiles(env sysEnv, akf string) ([]keyFile, error) {
	passwd, e := env.readFile("/etc/passwd")
	if e != nil {
		return nil, e
	}
	patterns := strings.Fields(akf)
	if len(patterns) == 0 || akf == "none" {
		patterns = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}
	}
	seen := map[string]bool{}
	var out []keyFile
	for _, line := range strings.Split(string(passwd), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 || strings.HasPrefix(f[0], "#") {
			continue
		}
		user, uid, home := f[0], f[2], f[5]
		for _, pat := range patterns {
			if pat == "none" {
				continue
			}
			path := strings.NewReplacer("%%", "%", "%h", home, "%u", user, "%U", uid).Replace(pat)
			if !filepath.IsAbs(path) {
				path = filepath.Join(home, path)
			}
			path = filepath.Clean(path)
			if seen[path] {
				continue
			}
			seen[path] = true
			i, e := env.stat(path)
			if e != nil || !i.Mode().IsRegular() {
				continue
			}
			b, e := env.readFile(path)
			if e != nil {
				continue
			}
			n := 0
			for _, l := range strings.Split(string(b), "\n") {
				if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
					n++
				}
			}
			out = append(out, keyFile{user: user, path: path, keys: n, mod: i.ModTime()})
		}
	}
	return out, nil
}

// accessFindings reports recent logins and SSH keys. sshT is sshd -T output, or "".
func accessFindings(env sysEnv, sshT string) []finding {
	var out []finding
	text, source, ok := sshLog(env)
	if !ok {
		out = append(out, finding{"access.logins", "high", "unknown",
			"No SSH log could be read (auth.log, secure, authlog or the systemd journal).",
			"Run the audit as root. Then check recent successful logins before hardening: a server someone is already in is not made safe by new settings."})
	} else {
		logins, failed, failedIPs := parseSSHLog(text)
		var items []string
		password := false
		for i, l := range logins {
			if strings.HasPrefix(l.method, "password") || strings.HasPrefix(l.method, "keyboard-interactive") {
				password = true
			}
			if i < 15 {
				items = append(items, fmt.Sprintf("%s from %s by %s, %d time(s), last %s", l.user, l.ip, l.method, l.count, l.last))
			}
		}
		if len(logins) > 15 {
			items = append(items, fmt.Sprintf("... and %d more", len(logins)-15))
		}
		detail := fmt.Sprintf("Successful SSH logins found in %s: %d distinct user, address and method combinations.", source, len(logins))
		if len(logins) == 0 {
			detail = "No successful SSH logins found in " + source + "."
		} else {
			detail += " " + strings.Join(items, "; ") + "."
		}
		sev := "medium"
		if password {
			sev = "high"
			detail += " Some logins used a password, which brute-force attempts can eventually guess."
		}
		out = append(out, finding{"access.logins", sev, "review", detail,
			"Confirm every address above is yours. If one is not, treat the server as compromised: do not just harden it. Rotate credentials, check authorized_keys and cron, and rebuild from a known-good image."})
		noise := fmt.Sprintf("%d failed login attempts from %d addresses in %s.", failed, failedIPs, source)
		if failed > 0 {
			noise += " Any server with SSH open to the internet sees this from automated scanners; it does not mean you were singled out."
		}
		out = append(out, finding{"access.failed", "info", "review", noise,
			"Failed attempts are background noise. What matters is that none succeed: key-only login, and SSH reachable only from your own networks or a VPN."})
	}

	akf := first(sshValues(sshT), "authorizedkeysfile")
	files, e := keyFiles(env, akf)
	if e != nil {
		out = append(out, finding{"access.keys", "high", "unknown", "Cannot read /etc/passwd to locate authorized_keys files.", "Run the audit as root."})
		return out
	}
	now := env.now()
	var items []string
	recent := 0
	for _, k := range files {
		age := now.Sub(k.mod)
		mark := ""
		if age < recentWindow {
			recent++
			mark = ", CHANGED RECENTLY"
		}
		items = append(items, fmt.Sprintf("%s: %s (%d key(s), modified %s%s)", k.user, k.path, k.keys, k.mod.UTC().Format("2006-01-02 15:04 MST"), mark))
	}
	sev := "medium"
	if recent > 0 {
		sev = "high"
	}
	detail := "No authorized_keys files found."
	if len(files) > 0 {
		detail = strconv.Itoa(len(files)) + " authorized_keys file(s): " + strings.Join(items, "; ") + "."
	}
	if recent > 0 {
		detail += fmt.Sprintf(" %d changed in the last 7 days.", recent)
	}
	if cmd := first(sshValues(sshT), "authorizedkeyscommand"); cmd != "" && cmd != "none" {
		detail += " AuthorizedKeysCommand is set, so keys may also come from " + cmd + "; those are not listed."
	}
	out = append(out, finding{"access.keys", sev, "review", detail,
		"Make sure you recognize every key, especially in files that changed recently and in root's file. Remove keys you can't account for."})
	return out
}
