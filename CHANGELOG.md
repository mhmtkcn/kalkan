# Changelog

## Unreleased
- New: opt-in hybrid-only SSH key exchange through the wizard, JSON profile or
  `--quantum-ready`; audit distinguishes hybrid-only, mixed, absent and unknown.
  Existing crypto policy, configuration backups and manual reload remain in force.
- Docs: IETF RFC references for SSH (RFC 4251-4253, 4256, 8709, 8731, 9142),
  post-quantum SSH key exchange (RFC 10042, RFC 9941), addressing and log
  formats, in docs/STANDARDS.md, the README and code comments.
- New: `trusted_interfaces` lets SSH in only through a VPN interface such as
  `tailscale0` or `wg0`, for administrators without a fixed IP. Works on
  nftables and PF, restricts both address families, checks the interface
  exists before applying, and the plan reminds you to keep a second way in
  and to turn off Tailscale key expiry.
- New audit checks (read-only): recent successful SSH logins by user,
  address and method; failed-attempt counts with context; and every
  authorized_keys file, following AuthorizedKeysFile, with recent changes
  flagged.
- Safety: the nftables and PF policies now restrict only the address families
  that have a trusted prefix. Previously an IPv4-only list also dropped all SSH
  over IPv6, which could lock out administrators. The plan notes the open family.
- Safety: SSH sessions are detected from the process ancestry (sshd,
  sshd-session) as well as SSH_* variables, which sudo clears by default.
  Changes are also refused inside tmux or screen, and when the ancestry
  cannot be read.
- Fix: after a reboot or firewall reload removes the runtime table, a leftover
  receipt no longer blocks firewall-apply or firewall-remove; it is cleared.
- Tests for all three, including a simulated reboot.
- Repository structure: NOTICE, code of conduct, issue and pull request
  templates, CODEOWNERS, Dependabot, gofmt check in CI. Source reformatted
  with gofmt (no behaviour change).

## 0.1.0-dev
- Initial experimental source release; read-only audits, interactive plans,
  SSH staging and backups, isolated Linux nftables policy, BSD PF previews.
- JSON configuration and audit-only Ansible example.
- CI definition and unit tests; operating-system integration testing pending.
