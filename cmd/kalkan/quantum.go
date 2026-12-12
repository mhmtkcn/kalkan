// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"strings"
)

// RFC 10042: hybrid ML-KEM. RFC 9941: hybrid sntrup761, including
// the interoperable OpenSSH alias. Use only algorithms already enabled by sshd.
func isHybridKex(name string) bool {
	switch name {
	case "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
		"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com":
		return true
	}
	return false
}

func hybridKex(effective string) (all, hybrid []string) {
	value := first(sshValues(effective), "kexalgorithms")
	if value == "" {
		return nil, nil
	}
	for _, name := range strings.Split(value, ",") {
		if name == "" || strings.TrimSpace(name) != name {
			return nil, nil
		}
		all = append(all, name)
		if isHybridKex(name) {
			hybrid = append(hybrid, name)
		}
	}
	return all, hybrid
}

func quantumFinding(effective string) finding {
	all, hybrid := hybridKex(effective)
	f := finding{
		ID:             "ssh.post_quantum_kex",
		Severity:       "medium",
		Status:         "review",
		Recommendation: "Review host and client compatibility; use vendor-supported hybrid KEX and verify negotiation after reload.",
	}
	switch {
	case len(all) == 0:
		f.Status = "unknown"
		f.Detail = "Cannot determine configured SSH key exchange algorithms."
	case len(hybrid) == 0:
		f.Detail = "No recognized hybrid post-quantum key exchange is enabled."
	case len(hybrid) == len(all):
		f.Status = "pass"
		f.Detail = "Global on-disk SSH configuration allows only recognized hybrid key exchange: " + strings.Join(hybrid, ", ") + ". Live negotiation and authentication are not verified."
	default:
		f.Detail = "Hybrid key exchange available: " + strings.Join(hybrid, ", ") + ". Non-hybrid fallback remains possible."
	}
	return f
}

func quantumSettings(run runner) (string, error) {
	out, err := run("sshd", "-T", "-f", sshConfig)
	if err != nil {
		return "", errors.New("cannot inspect server KEX; check sshd configuration and local privileges")
	}
	_, hybrid := hybridKex(out)
	if len(hybrid) == 0 {
		return "", errors.New("no enabled recognized hybrid SSH KEX; update OpenSSH using supported vendor packages and review cryptographic policy before retrying")
	}
	// RFC 4253: the client selects the first mutually supported KEX.
	// Reordering the server list would not prevent classical fallback.
	return "KexAlgorithms " + strings.Join(hybrid, ",") + "\n", nil
}

func quantumPlan(p plan, run runner) (plan, error) {
	line, err := quantumSettings(run)
	if err != nil {
		return p, err
	}
	p.SSHSettings += line
	p.Notes = append(p.Notes,
		"Post-quantum SSH: require recognized hybrid KEX already enabled in the current configuration; clients without a common hybrid algorithm cannot connect.",
		"Test every administrator, backup and automation client on a clone before staging. Inspect service startup arguments and vendor crypto policy; verify live negotiation after manual reload.",
		"This pins the observed hybrid list; review it after vendor updates. Reapplying without quantum_ready removes the managed KEX restriction.",
		"Hybrid KEX protects session key establishment, not SSH signatures or host authentication. TLS, VPNs, PKI, stored data and other applications require separate migration.")
	return p, nil
}
