# Standards and authoritative references

These references guide implementation; they do not imply certification.

- OpenSSH: https://man.openbsd.org/sshd_config — authentication, Match context and listener semantics.
- FreeBSD firewall handbook: https://docs.freebsd.org/en/books/handbook/firewalls/
- OpenBSD PF: https://man.openbsd.org/pf.conf
- Linux nftables: https://netfilter.org/projects/nftables/
- [RFC 4251](https://www.rfc-editor.org/rfc/rfc4251) — SSH protocol architecture.
- [RFC 4252](https://www.rfc-editor.org/rfc/rfc4252) — SSH authentication protocol.
- [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253) — SSH transport layer.
- [RFC 4632](https://www.rfc-editor.org/rfc/rfc4632) — IPv4 CIDR terminology.
- [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200) — IPv6 protocol.
- NIST SP 800-123, Guide to General Server Security: https://csrc.nist.gov/pubs/sp/800/123/final
- CIS Benchmarks: https://www.cisecurity.org/cis-benchmarks — OS-specific baseline guidance; verify the applicable benchmark and version before claiming alignment.

The SSH RFCs specify protocol behavior, not a complete host hardening policy.
