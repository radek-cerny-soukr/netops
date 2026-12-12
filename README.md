# NetOps

NetOps is a self-hosted MCP server for network administrators and operators who diagnose, audit and change enrolled devices. One Docker image includes Helper, Auditor, Admin and the shared Core engine. MCP clients use Streamable HTTP exclusively over HTTPS, with TLS verification and a bearer token.

**[NetOps 1.0.22](release/notes-1.0.22.md)** adds host approval for MCP changes, encrypts credentials in the state volume and reserves gateway capacity for the owner. The [quick start](#quick-start) and [upgrade instructions](#releases-and-upgrades) below are for 1.0.22. [Changelog](CHANGELOG.md)

## What NetOps does

- **Helper** runs enrolled read queries, normalizes device tables and traces endpoints. It can store snapshots and redacted configuration backups for comparison. [Helper tools](components/netops-helper/docs/tools.md)
- **Auditor** evaluates collected or imported configurations and reports findings and gaps in rule coverage. [Auditor tools](components/netops-auditor/docs/tools.md)
- **Admin** previews scoped changes and applies the approved plan. Supported workflows use a rollback safeguard, independent readback and operator undo. [Admin configuration](docs/admin-configuration.md)
- **Core** provides shared inventory, private vaults and pinned SSH/SFTP. [Architecture](docs/architecture-1.0.md#core-inventory-and-transport)
- **Security** includes audit before dispatch and a read-only container filesystem. From 1.0.22, GitHub Actions signs the checksum list with Sigstore and attests build provenance for the listed assets and the image index. Each architecture has an SBOM. [Security model](docs/architecture-1.0.md#security-model)

`netops selftest` reads the image, not the instance, and reports **39 Helper, 8 Auditor and 19 Admin tools** even when Admin is disabled. [Instance checks](docs/quickstart-1.0.md#9-check-the-instance-without-an-mcp-client)

## Minimum requirements

Use 64-bit Linux with Docker Engine and Compose, 2 vCPU, 2 GiB RAM and 2 GiB of free disk. Allow extra disk space for backups and audit data. Enable Docker SELinux support on Fedora. [Resource and network requirements](docs/quickstart-1.0.md#resource-limits)

For each release, verify the installation and MCP client acceptance reports and architecture scans against its signed checksum list. The host and client results below apply to 1.0.21 only. Host qualification, MCP client acceptance and image scan results for 1.0.22 are unconfirmed.

## Supported platforms

**Host qualification for NetOps 1.0.21.** Debian 13 (amd64, arm64) · Fedora Linux 44 (amd64).

<a name="tested-mcp-clients"></a>

**Tested MCP clients.** Codex CLI 0.177.1 and Claude Code 2.1.341.

| Platform | Helper | Auditor | Admin | Tested firmware |
|---|---|---|---|---|
| FortiOS | ✓ | ✓ | ✓ | FortiGate 60F 7.6.9 build3752, FortiGate 80F 8.0.3 build0253 |
| FortiSwitch | ✓ | ✓¹ | ✓² | 108E series 7.4.9 build0946, 224E-POE 8.0.2 build0107, managed through FortiLink |
| FortiADC | ✓ | ✓ | ✓ | FortiADC-KVM 7.6.7 build0676 |
| Extreme Switch Engine (EXOS) | ✓ | ✓ | ✓³ | EXOS-VM 33.6.1.14, X435/X440-G2 33.7.1.6-patch1-11, 4220-12P-4X 33.7.1.6-patch1-32, 5320-48T-8XE 33.7.1.6-patch1-32 |
| Cisco IOS / IOS XE | ✓ | ✓ | ✓⁴ | IOSv 15.9(3)M12, IOSvL2 15.2(20200924:215240), IOL XE 17.18.2, IOL-L2 XE 17.18.2 |
| Cisco NX-OS | ✓ | ✓ | ✓ | Nexus 9000v (N9K-C9300v) 9.3(12) |
| Arista EOS | ✓ | ✓ | ✓ | cEOSLab 4.36.1F |
| Juniper Junos | ✓ | ✓ | ✓ | vJunos-switch 26.2R1.7 |
| Ruckus Unleashed | ✓ | ✓ | ✓ | R610 200.15.6.212.27 |
| Ruckus ZoneFlex standalone | ✓ | ✓ | ✓ | ZoneFlex 7055 Solo 104.0.0.0.1347 |
| Linux | ✓ | ✓ | ✓ | Ubuntu 24.04.5, Ubuntu 26.04.1, Debian 13.7, Proxmox VE 9.3.1 on Debian 13.8 |
| Extreme Fabric Engine (VOSS) | ✓ | ✓ | ✓ | Virtual 9.3.1.0, 5320-48T-8XE 9.3.3.0, 4220-12P-4X 9.3.3.0 |

¹ FortiSwitch Auditor: FortiLink collection on each switch. The 108E result leaves six required port-role rules unproven.

² FortiSwitch Admin: FortiLink port bounce on 108E 7.4.9 build0946 and 224E-POE 8.0.2 build0107. PoE cycle was measured on the 224E-POE only.

³ Extreme Switch Engine (EXOS) Admin: The 1.0.18 runs covered EXOS-VM, both patched X435/X440-G2 models, 4220-12P-4X and 5320-48T-8XE. The X435 changes were limited to one empty port.

⁴ Cisco IOS / IOS XE Admin: IOSvL2 verified empty VLAN preview, apply, independent readback and undo plus recovery of an interrupted create.

The Tested firmware column lists current builds. ✓ means that the role was tested live on every current build, not necessarily with the current NetOps release: the role evidence by build in the support guide names the NetOps release of each record. Its note, if any, gives the scope of the live tests. *not verified live* means that NetOps provides the role, but at least one current build has no live evidence of it. The note names these builds and shows the available evidence as *live without a recorded build on* (the role ran against that model and the build was not recorded), *replay only on* (automated tests replay outputs captured from that build) or *no recorded evidence on*. – means that NetOps has no such role for the platform.

For NetOps 1.0.19, the roles whose behaviour changed in 1.0.19 (Admin port check and `admin_gate` enforce, Helper redaction and failed-login pseudonyms, the latter only where the log read carries the failed-login user name (not on Switch Engine, IOSvL2 and cEOSLab), Auditor redaction) were tested live again on these builds: FortiOS (FortiGate 60F 7.6.9 build3752, FortiGate 80F 8.0.3 build0253); FortiSwitch (108E series 7.4.9 build0946, 224E-POE 8.0.2 build0107); Extreme Switch Engine (EXOS) (EXOS-VM 33.6.1.14, X435/X440-G2 33.7.1.6-patch1-11); Cisco IOS / IOS XE (IOSv 15.9(3)M12, IOSvL2 15.2(20200924:215240), IOL XE 17.18.2, IOL-L2 XE 17.18.2); Cisco NX-OS (Nexus 9000v (N9K-C9300v) 9.3(12)); Arista EOS (cEOSLab 4.36.1F); Juniper Junos (vJunos-switch 26.2R1.7). On the other current builds the newest live evidence is from NetOps 1.0.18.

Historical evidence on FortiGate 60F 7.6.8 build3744, FortiGate 80F 8.0.2 build0251, 224E-POE 8.0.1 build0069, X440-G2 33.7.1.6 and Proxmox VE on Debian 13.7 is listed in [Role evidence by build](docs/verified-support.md#role-evidence-by-build).

[Roles and evidence by build](docs/verified-support.md#roles-by-platform) · [Details per function, dated evidence and limits](docs/verified-support.md).

## Quick start

For 1.0.22, [download and verify the release files](docs/quickstart-1.0.md#5-download-and-verify-the-release) and configure `.env` in the installation directory. For a fresh install, create the private key directory beside the new `compose.yaml` before initialization. [Step-by-step quickstart](docs/quickstart-1.0.md)

```sh
mkdir -p -m 700 netops-key &&
docker compose pull --quiet &&
docker compose run --rm netops init &&
docker compose up -d --wait &&
docker compose ps
```

[Back up `netops-key/state.key`](docs/quickstart-1.0.md#back-up-the-state-key) separately from the volume. Encrypted state cannot be restored without it. Export the instance CA and bearer token, connect your MCP client and enroll devices. [Client setup](docs/quickstart-1.0.md#10-connect-an-mcp-client) · [Device enrollment](docs/quickstart-1.0.md#11-enroll-devices)

### Releases and upgrades

Install 1.0.22 from scratch or upgrade a 1.0.21 instance. Finish open Admin operations, restore a backup into a clean project with the new Compose file and an empty `netops-key` directory, then start 1.0.22. The first start encrypts private files. Keep the original volume for rollback. [Upgrade procedure](docs/quickstart-1.0.md#upgrade-from-the-previous-release)

Admin enrollments issued by 1.0.21 stay valid after the upgrade to 1.0.22 if the device configuration, administrator accounts, firmware, `notify` and the export status file stay the same.

For each pending MCP change, get a new preview. In the default `enforce` mode the client must wait for a person to review it and run `docker compose exec netops netops admin approve PREVIEW_ID`. Old previews lack approval. The audited `admin approval-mode off --reason "…"` restores hash-only approval. [Admin controls](docs/admin-configuration.md#approval-of-mcp-changes-by-a-person)

## Verification and release

Verify the 1.0.22 checksum list with cosign and the [Sigstore bundle](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.22/netops-1.0.22-SHA256SUMS.sigstore.json). Use the identity of `.github/workflows/release.yml` at `refs/tags/v1.0.22` and issuer `https://token.actions.githubusercontent.com`. Verify every downloaded asset against the list and use the signed image digest. Follow the [verification steps](docs/quickstart-1.0.md#5-download-and-verify-the-release) for the full identity and provenance checks. A pre-publication kit has a separate TEST bundle.

This README describes NetOps 1.0.22, including installation and upgrade from 1.0.21. Keep the 1.0.21 release files, image and original state for [rollback](docs/quickstart-1.0.md#rollback).

**Acceptance of 1.0.22:** Once the release is published, verify the installation and MCP client acceptance reports and architecture scans against the signed `netops-1.0.22-SHA256SUMS` list. [Release verification and acceptance](docs/testing-1.0.md#release-verification-and-acceptance)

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
