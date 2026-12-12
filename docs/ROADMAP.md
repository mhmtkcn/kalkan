# Roadmap

## 0.1.0-dev
Local audit, conservative SSH profile planner/staging, backup restoration,
Linux runtime nftables management restriction, PF preview, JSON and read-only
Ansible integration.

## Toward 0.2
- Real VM integration matrix for all target operating systems.
- Robust state journaling, configuration drift checks and system metadata preservation.
- Transactional port migration with independent console and rollback watchdog.
- Native firewall persistence and tested backend adapters (UFW, firewalld, PF).
- Package/security update assessment and service inventory.
- Secure log settings and privileged account review.
- Rate limiting for new SSH connections without a separate daemon; detect fail2ban and CrowdSec.
- Optional login alerts through Hekim's notification channels.
- Validate the opt-in hybrid-only SSH policy across vendor builds and live client negotiation.
- Extend post-quantum migration inventory to TLS, VPNs, PKI, signing and application dependencies.

## Toward 1.0
- Versioned policy profiles and reproducible release artifacts.
- Signed checksums and supply-chain provenance.
- Automated OS-specific test gates and documented recovery drills.
- Validated non-interactive workflows with explicit change approval.
