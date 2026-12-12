// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"strings"
	"testing"
)

func TestQuantumFinding(t *testing.T) {
	cases := []struct {
		effective string
		status    string
	}{
		{"", "unknown"},
		{"kexalgorithms curve25519-sha256", "review"},
		{"kexalgorithms mlkem768x25519-sha256,curve25519-sha256", "review"},
		{"kexalgorithms sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256", "pass"},
		{"kexalgorithms mlkem768nistp256-sha256,mlkem1024nistp384-sha384", "pass"},
		{"kexalgorithms fake-mlkem768x25519-sha256", "review"},
		{"kexalgorithms mlkem768x25519-sha256,", "unknown"},
	}
	for _, c := range cases {
		if got := quantumFinding(c.effective).Status; got != c.status {
			t.Errorf("%q: got %s, want %s", c.effective, got, c.status)
		}
	}
}

func TestQuantumPlan(t *testing.T) {
	p, _ := defaults("balanced")
	if p.QuantumReady {
		t.Fatal("post-quantum policy must be opt-in")
	}
	p.QuantumReady = true
	pl, err := makePlan(p, "ubuntu")
	if err != nil {
		t.Fatal(err)
	}
	mock := func(name string, args ...string) (string, error) {
		if name != "sshd" || strings.Join(args, " ") != "-T -f "+sshConfig {
			t.Fatal("must inspect effective server configuration")
		}
		return "kexalgorithms curve25519-sha256,mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n", nil
	}
	got, err := quantumPlan(pl, mock)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(got.SSHSettings, "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n") {
		t.Fatal(got.SSHSettings)
	}
	if strings.Contains(pl.SSHSettings, "KexAlgorithms") {
		t.Fatal("original plan changed")
	}
	for _, run := range []runner{
		func(string, ...string) (string, error) { return "kexalgorithms curve25519-sha256", nil },
		func(string, ...string) (string, error) { return "", errors.New("unavailable") },
	} {
		if _, err := quantumPlan(pl, run); err == nil {
			t.Fatal("must fail closed when hybrid KEX is unavailable")
		}
	}
}
