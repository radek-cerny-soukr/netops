# NetOps

NetOps is a self-hosted MCP server for network administrators and operators who diagnose, audit and change enrolled devices. One Docker image includes Helper, Auditor, Admin and the shared Core engine. MCP clients use Streamable HTTP exclusively over HTTPS, with TLS verification and a bearer token.

This README describes NetOps 1.0.18, including installation and upgrade from 1.0.17. [Release notes](release/notes-1.0.18.md)

NetOps 1.0.18 adds the FortiSwitch Auditor catalog, masking of credential values and redaction version 2 for configuration captures, support for Switch Engine universal hardware and physical Fabric Engine switches, and fixes from live tests. [Changelog](CHANGELOG.md)

## What NetOps does

- **Helper** runs enrolled read queries, normalizes device tables and traces endpoints. It can store snapshots and redacted configuration backups for comparison. [Helper tools](components/netops-helper/docs/tools.md)
- **Auditor** evaluates collected or imported configurations and reports findings and gaps in rule coverage. [Auditor tools](components/netops-auditor/docs/tools.md)
- **Admin** previews scoped changes and applies the approved plan. Supported workflows use a rollback safeguard, independent readback and operator undo. [Admin configuration](docs/admin-configuration.md)
- **Core** provides shared inventory, private vaults and pinned SSH/SFTP. [Architecture](docs/architecture-1.0.md#core-inventory-and-transport)
- **Security** includes audit before dispatch and a read-only container filesystem. Published releases provide a Sigstore-signed checksum list and an SBOM for each image architecture. [Security model](docs/architecture-1.0.md#security-model)

`netops selftest` reads the image, not the instance, and reports **39 Helper, 8 Auditor and 19 Admin tools** even when Admin is disabled. [Instance checks](docs/quickstart-1.0.md#9-check-the-instance-without-an-mcp-client)

## Minimum requirements

Use 64-bit Linux with Docker Engine and Compose, 2 vCPU, 2 GiB RAM and 2 GiB of free disk. Allow extra disk space for backups and audit data. Enable Docker SELinux support on Fedora. [Resource and network requirements](docs/quickstart-1.0.md#resource-limits)

The host qualification and MCP client results below apply to 1.0.17. Host qualification, MCP client acceptance and image scan results for 1.0.18 are unconfirmed.

## Supported platforms

**Host qualification for NetOps 1.0.17.** Debian 13 (amd64, arm64) · Fedora 44 Server (amd64).

<a name="tested-mcp-clients"></a>

**Tested MCP clients.** Codex CLI 0.174.0 and Claude Code 2.1.337.

| Platform | Helper | Auditor | Admin | Tested firmware |
|---|---|---|---|---|
| FortiOS | ✓ | ✓ | ✓ | FortiGate 60F 7.6.9 build3752, FortiGate 80F 8.0.3 build0253 |
| FortiSwitch | ✓ | ✓¹ | ✓² | 108E series 7.4.9 build0946, 224E-POE 8.0.2 build0107, managed through FortiLink |
| FortiADC | ✓ | ✓ | ✓ | FortiADC-KVM 7.6.7 build0676 |
| ExtremeXOS | ✓ | ✓ | ✓³ | EXOS-VM 33.6.1.14, X435/X440-G2 33.7.1.6-patch1-11 |
| Switch Engine | ✓ | ✓ | ✓ | 4220-12P-4X 33.7.1.6-patch1-32, 5320-48T-8XE 33.7.1.6-patch1-32 |
| Cisco IOS / IOS XE | ✓ | ✓ | ✓⁴ | IOSv 15.9(3)M12, IOSvL2 15.2(20200924:215240), IOL XE 17.18.2, IOL-L2 XE 17.18.2 |
| Cisco NX-OS | ✓ | ✓ | ✓ | Nexus 9000v (N9K-C9300v) 9.3(12) |
| Arista EOS | ✓ | ✓ | ✓ | cEOSLab 4.36.1F |
| Juniper Junos | ✓ | ✓ | ✓ | vJunos-switch 26.2R1.7 |
| Ruckus Unleashed | ✓ | ✓ | ✓ | R610 200.15.6.212.27 |
| Ruckus ZoneFlex standalone | ✓ | ✓ | ✓ | ZoneFlex 7055 Solo 104.0.0.0.1347 |
| Linux | ✓ | ✓ | ✓ | Ubuntu 24.04.5, Ubuntu 26.04.1, Debian 13.7, Proxmox VE 9.3.1 on Debian 13.8 |
| Fabric Engine (VOSS) | ✓ | ✓ | ✓ | Virtual 9.3.1.0, 5320-48T-8XE 9.3.3.0, 4220-12P-4X 9.3.3.0 |

¹ FortiSwitch Auditor: FortiLink collection on each switch. The 108E result leaves six required port-role rules unproven.

² FortiSwitch Admin: FortiLink port bounce on 108E 7.4.9 build0946 and 224E-POE 8.0.2 build0107. PoE cycle was measured on the 224E-POE only.

³ ExtremeXOS Admin: The 1.0.18 runs covered EXOS-VM and both patched physical models. The X435 changes were limited to one empty port.

⁴ Cisco IOS / IOS XE Admin: IOSvL2 verified empty VLAN preview, apply, independent readback and undo plus recovery of an interrupted create.

The Tested firmware column lists current builds. ✓ means that the role was tested live on every current build. Its note, if any, gives the scope of the live tests. *not verified live* means that NetOps provides the role, but at least one current build has no live evidence of it. The note names these builds and shows the available evidence as *live without a recorded build on* (the role ran against that model and the build was not recorded), *replay only on* (automated tests replay outputs captured from that build) or *no recorded evidence on*. – means that NetOps has no such role for the platform.

Historical evidence on FortiGate 60F 7.6.8 build3744, FortiGate 80F 8.0.2 build0251, 224E-POE 8.0.1 build0069, X440-G2 33.7.1.6 and Proxmox VE on Debian 13.7 is listed in [Role evidence by build](docs/verified-support.md#role-evidence-by-build).

[Roles and evidence by build](docs/verified-support.md#roles-by-platform) · [Details per function, dated evidence and limits](docs/verified-support.md).

## Quick start

Once 1.0.18 is published, download its [compose.yaml](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.18/compose.yaml) and companion assets. Verify them and configure `.env` in your installation directory. [Step-by-step quickstart](docs/quickstart-1.0.md) · [Offline installation and pre-publication kits](docs/quickstart-1.0.md#5-download-and-verify-the-release)

```sh
docker compose pull --quiet &&
docker compose run --rm netops init &&
docker compose up -d --wait &&
docker compose ps
```

Export the instance CA and bearer token, connect your MCP client and enroll devices. [Client setup](docs/quickstart-1.0.md#10-connect-an-mcp-client) · [Device enrollment](docs/quickstart-1.0.md#11-enroll-devices)

### Releases and upgrades

Restore a backup of a 1.0.17 instance into a clean 1.0.18 installation. Before the backup, finish open Admin operations with `admin recover`. Also complete any required `undo` or `recover` of snapshot-backed FortiOS changes recorded by 1.0.14 through 1.0.17, because after the upgrade both return `redaction_version_changed` for those records. An approval recognized as using an earlier redaction format returns `redaction_version_changed`. An otherwise mismatched approval hash returns `plan_changed`. Run and approve a fresh preview for each pending change after the upgrade. [Upgrade and rollback](docs/quickstart-1.0.md#upgrade-from-the-previous-release) · [Upgrade notes](release/notes-1.0.18.md#upgrade) · [Admin redaction](docs/admin-configuration.md#fortios-redaction-of-configuration-reads-1014)

After upgrading from 1.0.17 to 1.0.18, check each enrolled Admin device. Admin profile files changed, so enrollments issued by 1.0.17 that bind them no longer match. While the NetOps instance is running, use the MCP tool `admin_doctor`. Use the CLI `admin doctor` only while the instance is stopped. Re-enroll a device whose `enrollment` check fails with `admin enroll` before its next change. [Admin enrollment](docs/admin-configuration.md#enroll-the-device-and-verify-readiness)

Configuration captures now use redaction version 2. Backups, snapshots, retained reads and approved baselines written by 1.0.17 are not compared with new captures. Those of FortiOS, FortiADC and Ruckus Unleashed stay readable; on Cisco IOS, IOS XE, NX-OS and Arista EOS they are refused as a whole, and Junos records and ExtremeXOS backups of the earlier profile are not used. Take new snapshots or backups as needed, and approve a new baseline before resuming drift and baseline checks. Restart any paged read begun before the upgrade at offset 0. Auditor reports rules driven by `audit_intent` as `not-evaluated` when the intent does not request them, so evaluated counts and scores can change. [Redaction versions](docs/security/redaction-versions.md) · [Audit intent](components/netops-auditor/docs/management-policy.md#audit-intent)

## Verification and release

Use cosign to verify the netops-1.0.18-SHA256SUMS file with `netops-1.0.18-SHA256SUMS.sigstore.json`. Check the downloaded files against the verified list and retain the signed image digest. [Verification steps](docs/quickstart-1.0.md#5-download-and-verify-the-release)

**Acceptance of 1.0.18:** The results are unconfirmed. Once the release is published, verify any published installation and MCP client acceptance reports against the signed `netops-1.0.18-SHA256SUMS` list. [Release verification and acceptance](docs/testing-1.0.md#release-verification-and-acceptance)

## Documentation

- [Documentation index](docs/README.md)
- [Release history](docs/release-history.md)
- [Helper configuration](docs/helper-configuration.md)
- [Auditor configuration](components/netops-auditor/docs/configuration.md)
- [Admin configuration](docs/admin-configuration.md)
- [Troubleshooting by symptom](docs/troubleshooting-by-symptom.md)
- [Operational limits](docs/compatibility-boundaries.md#known-limitations)

## License and contributing

[MIT license](LICENSE) · Radek Černý · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

Only NetOps 1.0.x is supported. NetOps is distributed exclusively through GitHub: the source repository, GitHub Releases, and container images in GitHub Container Registry (GHCR). It is not distributed through PyPI.

## Disclaimer

[Warranty, support and liability](docs/compatibility-boundaries.md#disclaimer)

## Vendor independence

NetOps is not a product of Fortinet, Extreme Networks, Cisco, Arista, Juniper, Ruckus, the publishers of the supported Linux distributions (Ubuntu, Debian, Proxmox VE, Fedora and Raspberry Pi OS) or any other vendor whose devices or software it supports, nor of the vendors of the MCP clients and models named in this documentation. These vendors bear no responsibility for defects or errors in NetOps or for its effects on their devices, and they provide no support for it. Product and company names are trademarks of their respective owners and are used only to describe compatibility.
