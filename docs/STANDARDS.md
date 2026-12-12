# Standards and authoritative references

These references guide implementation; they do not imply certification.
Where an IETF RFC defines the behaviour Kalkan inspects or configures, it is
cited here and next to the relevant code.

## IETF RFCs

SSH protocol (what the audit and sshd settings refer to)

- [RFC 4251](https://www.rfc-editor.org/rfc/rfc4251): SSH protocol architecture.
- [RFC 4252](https://www.rfc-editor.org/rfc/rfc4252): SSH authentication protocol: the `publickey` and `password` methods that the login audit reports.
- [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253): SSH transport layer, including key exchange negotiation.
- [RFC 4256](https://www.rfc-editor.org/rfc/rfc4256): keyboard-interactive authentication. Kalkan leaves it enabled because multi-factor login often depends on it.
- [RFC 8709](https://www.rfc-editor.org/rfc/rfc8709): Ed25519 and Ed448 public key algorithms for SSH.
- [RFC 8731](https://www.rfc-editor.org/rfc/rfc8731): `curve25519-sha256` key exchange.
- [RFC 9142](https://www.rfc-editor.org/rfc/rfc9142): key exchange method updates and recommendations for SSH.

Post-quantum SSH key exchange (audit and opt-in hybrid-only policy)

- [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042): hybrid ML-KEM key exchange for SSH, including `mlkem768x25519-sha256`.
- [RFC 9941](https://www.rfc-editor.org/rfc/rfc9941): `sntrup761x25519-sha512` hybrid key exchange and its OpenSSH alias.
- [RFC 9958](https://www.rfc-editor.org/rfc/rfc9958): post-quantum cryptography for engineers.
- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final): ML-KEM.

Addressing (management prefixes and firewall policy)

- [RFC 4632](https://www.rfc-editor.org/rfc/rfc4632): CIDR notation used for `trusted_cidrs`.
- [RFC 4291](https://www.rfc-editor.org/rfc/rfc4291): IPv6 addressing architecture.
- [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200): IPv6 specification.
- [RFC 6598](https://www.rfc-editor.org/rfc/rfc6598): the 100.64.0.0/10 shared address space that Tailscale assigns inside its tunnel. Trusting the interface is safer than trusting this range, which is also used by carrier-grade NAT.
- [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) and [RFC 3849](https://www.rfc-editor.org/rfc/rfc3849): documentation address blocks used in examples and tests (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32).

Logs and time (login audit)

- [RFC 3164](https://www.rfc-editor.org/rfc/rfc3164): BSD syslog format (`Dec 12 03:04:05 host sshd[...]`).
- [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) and [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339): structured syslog and the ISO 8601 timestamps written by the systemd journal and modern rsyslog.

The SSH RFCs specify protocol behaviour, not a complete host hardening policy.

## Other references

- OpenSSH: https://man.openbsd.org/sshd_config — authentication, Match context and listener semantics.
- FreeBSD firewall handbook: https://docs.freebsd.org/en/books/handbook/firewalls/
- OpenBSD PF: https://man.openbsd.org/pf.conf
- Linux nftables: https://netfilter.org/projects/nftables/
- NIST SP 800-123, Guide to General Server Security: https://csrc.nist.gov/pubs/sp/800/123/final
- CIS Benchmarks: https://www.cisecurity.org/cis-benchmarks — OS-specific baseline guidance; verify the applicable benchmark and version before claiming alignment.
