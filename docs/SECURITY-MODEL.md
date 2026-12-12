# Security model

Kalkan is a local, defensive administration program for authorized operators.
No scanning other hosts, target discovery, external services or credential
collection. Read-only inspection uses fixed system binary directories,
argument vectors and timeouts rather than shell command interpolation.

## Safety constraints

- Audit failures are unknown, not passes. SSH global configuration is not equivalent to per-user or per-address Match evaluation.
- Preview validates numeric limits and canonicalizes CIDRs; unrestricted /0 prefixes are rejected.
- Stage only explicit configuration with backups in a private state directory.
- Candidate SSH syntax and effective global settings are checked before a write.
- Configuration is compared against the original immediately before replacement.
- Staging intentionally does not reload SSH. Out-of-band access is mandatory.
- Do not run concurrently with other configuration managers. Atomic replacement
  does not preserve arbitrary extended attributes, group ownership, ACLs or
  custom MAC labels. They must be checked manually before deployment.
- Mutating commands refuse SSH sessions detected by environment or by an sshd
  ancestor process, refuse inside terminal multiplexers, and fail closed when
  the ancestry cannot be read. None of this proves console access.
- Firewall policies restrict only the address families with a trusted prefix.
- Linux nftables changes are an isolated table, not a replacement of the ruleset.
  Other base chains and firewall reloads affect actual security behavior.
- Ownership receipts protect against deleting an unrelated or changed table.
  No automated transactional recovery across SSH and firewall commands.
- Review existing authentication, cloud/network perimeter and application
  dependencies. A passing finding is limited to its stated check.

## Validation gate

Before a stable release, test on fresh and customized VMs across all seven
target systems, including IPv6, MFA, root-only bootstrap, SELinux enforcing,
systemd socket activation, multiple SSH listeners, cloud security groups,
existing firewall rules, reboot persistence and failed configuration writes.
No live host changes are performed by the unit test suite.
