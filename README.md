# Kalkan

[![CI](https://github.com/mhmtkcn/kalkan/actions/workflows/ci.yml/badge.svg)](https://github.com/mhmtkcn/kalkan/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.27.5+](https://img.shields.io/badge/go-1.27.5%2B-00ADD8.svg)](go.mod)
![Status: experimental](https://img.shields.io/badge/status-experimental-orange.svg)

**A cautious, interactive Unix server hardening toolkit.**

Kalkan (Turkish for *shield*) is a dependency-free Go CLI intended for
administrators of Ubuntu, Debian, RHEL, Rocky Linux, AlmaLinux, FreeBSD
and OpenBSD. Apache-2.0 licensed. Version 0.1.0-dev is an experimental
source release, not a production-certified hardening product.

> **Before production use.** Use Kalkan at your own risk. We recommend
> testing each hardening plan on a staging host that mirrors production.
> Confirm that you can still sign in and restore the previous configuration
> from the console before applying the plan to a production server.

## Build

Use the Go programming language toolchain, version 1.22 or later.

```sh
go test ./...
go build -trimpath -o kalkan ./cmd/kalkan
./kalkan version
```

## Start read-only

```sh
./kalkan audit
./kalkan harden --profile balanced
./kalkan plan --profile strict
./kalkan plan --config examples/profile.json
```

The interactive wizard asks before changing authentication assumptions and
produces a JSON plan. It doesn't change the host. The custom JSON example uses
documentation-only addresses: replace them with actual management prefixes.
Do not confuse the port in the plan with a changed SSH listener.

| Capability | Linux | FreeBSD / OpenBSD |
|---|---|---|
| Read-only effective SSH inspection | Yes | Yes |
| Profile and interactive plan | Yes | Yes |
| SSH configuration staging with backup | Implemented | Implemented |
| Host firewall inspection | nftables | PF |
| Scoped firewall preview | nftables | PF |
| Apply/remove own firewall policy | Linux nftables, runtime only | Manual integration |
| Ansible | Audit example | Audit example |

Implementation support is not validation on each OS. Cross-compiling is not
a substitute for VM tests. The tool does not detect all distribution-specific
firewall backends, socket-activated SSH listeners, container networking or
external security-group rules.

## Profiles

- **Balanced:** conservative SSH login limits, empty passwords disabled.
- **Strict:** tighter limits, proposes disabling root login and password
  authentication. It deliberately leaves keyboard-interactive authentication
  unchanged to avoid unintentionally breaking MFA. Verify administrator access first.
- **Custom:** explicit JSON settings, optional management CIDRs and optional
  trusted VPN interfaces.

## No fixed IP? Trust your VPN instead

If you don't have a static address, list your Tailscale or WireGuard
interface instead of (or as well as) management CIDRs. SSH is then allowed
only through that tunnel, over both IPv4 and IPv6:

```json
{ "name": "custom", "max_auth_tries": 3, "login_grace_seconds": 30,
  "disable_root": true, "disable_passwords": true,
  "trusted_interfaces": ["tailscale0"], "ssh_port": 22 }
```

See [examples/profile-tailscale.json](examples/profile-tailscale.json).
`firewall-apply` refuses if the interface doesn't exist. Before applying,
log in over the tunnel once, keep a second way in that doesn't depend on it
(the provider's web console, or a trusted network from a fixed address), and
for Tailscale turn off key expiry for the server, or SSH disappears when the
key expires.

## Is someone already in?

`kalkan audit` checks this before anything else matters. It lists recent
successful SSH logins by user, address and method (from `auth.log`,
`secure`, `authlog` or the systemd journal), counts failed attempts so you
can see they are ordinary background scanning, and lists every
`authorized_keys` file it can find, following `AuthorizedKeysFile`, with
files changed in the last seven days flagged. If you don't recognize an
address or a key, treat the server as compromised and rebuild it; hardening
won't remove someone who is already inside. Run the audit as root so it can
read the logs.

## Apply safely

Only use an independent console (local physical console or verified cloud
serial console) and verify a separate privileged administrator account and
recovery path. Never run apply on a production server before testing the
exact OS, SSH configuration, MAC policy and firewall environment on a clone.
The console flag is an attestation, not proof that a console exists.
Kalkan refuses to make changes when it detects an SSH session: from SSH
environment variables, or from an `sshd` process among its parents, which
still works under `sudo`. It also refuses inside tmux or screen, because
those may be attached over SSH. If it cannot read its process ancestry,
it refuses.

After reviewing a plan, an administrator can stage the SSH configuration
from the independent console:

```sh
sudo ./kalkan apply --config /path/to/reviewed-profile.json --console-confirmed --approve
```

Kalkan inserts a delimited global configuration block, preserves original
content, backs it up and checks the candidate with sshd. It intentionally
does not reload/restart SSH. Review effective settings for every relevant
Match context and reload using the OS-specific service procedure only after
verifying access. Check ownership, security labels and service state.
Use the printed backup basename to roll back, then review/reload manually.

```sh
sudo ./kalkan rollback --backup sshd-EXAMPLE.conf --console-confirmed --approve
```

Linux nftables: after reviewing the preview, explicitly apply a separate
management-port restriction. It leaves other services alone and preserves
existing tables. The existing listener must match the selected port. Existing
firewalls may deny even permitted sources, and established connections remain
permitted. Only the address families you list are restricted: with only IPv4
prefixes, SSH over IPv6 is left open and the plan says so, so you are never cut
off on a family you did not configure. The table is runtime-only; reboot,
firewall reload, or other tools may remove it. When that happens, the next
`firewall-apply` or `firewall-remove` clears the leftover receipt. Verify with
an independent console. Do not use on container hosts, routers, or unmanaged
firewall stacks without manual review. Removal requires a matching ownership
receipt.

```sh
sudo ./kalkan firewall-apply --config /path/to/reviewed-profile.json --console-confirmed --approve
sudo ./kalkan firewall-remove --console-confirmed --approve
```

BSD PF output is a fragment, not a complete firewall configuration.
Administrator integration and validation are mandatory.

## What Kalkan does not do yet

- Change the SSH listener port, host firewall persistence or cloud firewall.
- Automatically apply PF, IPFW, UFW or firewalld policy.
- Reload SSH or prove remote login works; no timed recovery watchdog yet.
- Install patches, remove accounts, manipulate SELinux policies or stop services.
- Port knocking: a private management network and strong authentication are
  preferable to relying on concealment.
- Certify compliance or calculate a misleading security percentage.

## Automation

The included Ansible playbook runs the audit without changing host state.
Plans can also be produced non-interactively using JSON configuration.
Mutating commands are deliberately independent-console operations.

See [security model](docs/SECURITY-MODEL.md), [standards and RFCs](docs/STANDARDS.md),
and [roadmap](docs/ROADMAP.md). No telemetry. No third-party Go modules.

## Post-quantum readiness (opt-in)

Kalkan audits global on-disk SSH key exchange and distinguishes hybrid-only,
mixed, missing, and unknown configurations. Select post-quantum readiness
as the first question in the interactive wizard, or use:

```sh
sudo ./kalkan plan --profile balanced --quantum-ready
sudo ./kalkan harden --profile strict --quantum-ready
sudo ./kalkan apply --config examples/profile-quantum.json --console-confirmed --approve
```

Review the exact plan before applying. The JSON setting is
`"quantum_ready": true`; retain it in subsequent profiles to keep the policy.
It requires hybrid key exchange (not just a preference) and preserves only
recognized hybrid algorithms already enabled in the server's effective
configuration. It never installs crypto libraries, overrides a disabled
algorithm, or silently falls back. If none are enabled, update vendor
packages and review local cryptographic policy before retrying. Older
clients may be unable to connect.

Supported methods are the ML-KEM hybrids in [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042)
and the sntrup761 hybrid and its OpenSSH alias in [RFC 9941](https://www.rfc-editor.org/rfc/rfc9941).
The plan pins the currently enabled hybrid list: review after vendor updates.
Kalkan uses its existing backup, validation, console and manual reload
workflow. Test all management and automation clients on a clone first;
verify actual negotiation with `ssh -v` after reload. Service startup
arguments, vendor crypto policy and the running daemon can differ from
on-disk inspection. Roll back from an independent console if necessary.

Hybrid key exchange helps protect session confidentiality against future
quantum attacks; it does not make host or user signatures quantum-resistant.
For full server migration, inventory TLS endpoints, certificates, VPNs,
application libraries, backup encryption, code signing and key management.
See [RFC 9958](https://www.rfc-editor.org/rfc/rfc9958) and
[NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
This is an experimental SSH transport control, not a server-wide certification.

## Contributing and security

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the
[code of conduct](CODE_OF_CONDUCT.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md), never in a public issue.

## License

Copyright 2026 Mehmet Akcin and Kalkan contributors. Licensed under the
[Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE).

Privileged SSH and firewall mutations share an exclusive state-directory lock. A concurrent mutation fails without changing the host; audits and plan previews remain read-only.

## Project information

Project overview: [Kalkan](https://mehmet.akcin.net/tools/kalkan/), an open-source project by [Mehmet Akcin](https://mehmet.akcin.net/).
