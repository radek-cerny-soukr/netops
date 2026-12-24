# NetOps

NetOps is a self-hosted MCP server for network administrators and operators who diagnose, audit and change enrolled devices. One Docker image includes Helper, Auditor, Admin and the shared Core engine. MCP clients use Streamable HTTP exclusively over HTTPS, with TLS verification and a bearer token.

**[NetOps 1.0.27](release/notes-1.0.27.md)** requires a clean installation. To keep your settings, export the stopped 1.0.26 instance and import into the empty target. See the [quick start](#quick-start), [upgrade instructions](#releases-and-upgrades) and [changelog](CHANGELOG.md).

## Direction of development

NetOps is moving to a modular monolith. Core and the Fortinet, Extreme, Linux and Ruckus plugins run on the new platform. Cisco, Arista and Juniper use an adapter.

Clean install required. No in-place upgrade or backward compatibility (MCP/API, config, state). [Export from the previous release. Import before first start.](docs/transfer.md)

## What NetOps does

- **Helper** runs enrolled read queries, normalizes device tables and traces endpoints. It can store snapshots and redacted configuration backups for comparison. [Helper tools](components/netops-helper/docs/tools.md)
- **Auditor** evaluates collected or imported configurations and reports findings and gaps in rule coverage. [Auditor tools](components/netops-auditor/docs/tools.md)
- **Admin** previews scoped changes and applies the approved plan. Supported workflows use a rollback safeguard, independent readback and operator undo. [Admin configuration](docs/admin-configuration.md)
- **Core** provides shared inventory, private vaults and pinned SSH/SFTP. [Architecture](docs/architecture-1.0.md#core-inventory-and-transport)
- **Security** includes audit before dispatch and a read-only container filesystem. From 1.0.22, GitHub Actions signs the checksum list with Sigstore and attests build provenance for the listed assets and the image index. Each architecture has an SBOM. [Security model](docs/architecture-1.0.md#security-model)

`netops selftest` reads the image, not the instance, and reports **39 Helper, 8 Auditor and 19 Admin tools** even when Admin is disabled. [Instance checks](docs/quickstart-1.0.md#9-check-the-instance-without-an-mcp-client)

## Minimum requirements

Use 64-bit Linux with Docker Engine and Compose, 2 vCPU, 2 GiB RAM and 2 GiB of free disk. Allow extra disk space for backups and audit data. Enable Docker SELinux support on Fedora. [Resource and network requirements](docs/quickstart-1.0.md#resource-limits)

The host and client results below cover NetOps 1.0.22. For 1.0.27, check the signed release reports.

## Supported platforms

**Host qualification for NetOps 1.0.22.** Debian 13 (amd64, arm64) · Fedora Linux 44 (amd64).

<a name="tested-mcp-clients"></a>

**Tested MCP clients.** Codex CLI 0.177.4 and Claude Code 2.1.346.

| Platform | Helper | Auditor | Admin | Tested firmware |
|---|---|---|---|---|
| FortiOS | ✓ | ✓ | ✓ | FortiGate 60F 7.6.9 build3752, FortiGate 80F 8.0.3 build0253 |
| FortiSwitch | ✓ | ✓¹ | ✓² | 108E series 7.4.9 build0946, 224E-POE 8.0.2 build0107, managed through FortiLink |
| FortiADC | ✓ | ✓ | not verified live³ | FortiADC-KVM 7.6.7 build0676, FortiADC-KVM 7.6.8 build0711 |
| Extreme Switch Engine (EXOS) | ✓ | ✓ | ✓⁴ | EXOS-VM 33.6.1.14, X435/X440-G2 33.7.1.6-patch1-11, 4220-12P-4X 33.7.1.6-patch1-32, 5320-48T-8XE 33.7.1.6-patch1-32 |
| Cisco IOS / IOS XE | ✓ | ✓ | ✓⁵ | IOSv 15.9(3)M12, IOSvL2 15.2(20200924:215240), IOL XE 17.18.2, IOL-L2 XE 17.18.2 |
| Cisco NX-OS | ✓ | ✓ | ✓ | Nexus 9000v (N9K-C9300v) 9.3(12) |
| Arista EOS | ✓ | ✓ | ✓ | cEOSLab 4.36.1F |
| Juniper Junos | ✓ | ✓ | ✓ | vJunos-switch 26.2R1.7 |
| Ruckus Unleashed | ✓ | ✓ | ✓ | R610 200.15.6.212.27 |
| Ruckus ZoneFlex standalone | ✓ | ✓ | ✓ | ZoneFlex 7055 Solo 104.0.0.0.1347 |
| Linux | ✓ | ✓ | ✓ | Ubuntu 24.04.5, Ubuntu 26.04.1, Debian 13.7, Proxmox VE 9.3.1 |
| Extreme Fabric Engine (VOSS) | ✓ | ✓ | ✓ | Virtual 9.3.1.0, 5320-48T-8XE 9.3.3.0, 4220-12P-4X 9.3.3.0 |

¹ FortiSwitch Auditor: FortiLink collection on each switch. With a complete uplink list all six port-role rules of the 108E are evaluated (2026-12-21: two pass, four report findings).

² FortiSwitch Admin: FortiLink port bounce on 108E 7.4.9 build0946 and 224E-POE 8.0.2 build0107. PoE cycle was measured on the 224E-POE only.

³ FortiADC Admin: All eleven Admin profiles have a live write, independent readback and undo on FortiADC-KVM 7.6.8 build0711 (2026-12-21 and 2026-12-22): three with 1.0.25 and eight with 1.0.26 development builds. As an exception to the legend, “not verified live” and “none” for FortiADC Admin on build0711 mean only that no historical role record through NetOps 1.0.24 is available. The NetOps 1.0.25 and 1.0.26 live measurements are listed separately in the support details. The rest of this note covers only historical role records through NetOps 1.0.24; no recorded evidence on FortiADC-KVM 7.6.8 build0711.

⁴ Extreme Switch Engine (EXOS) Admin: The 1.0.18 runs covered EXOS-VM, both patched X435/X440-G2 models, 4220-12P-4X and 5320-48T-8XE. The X435 changes were limited to one empty port.

⁵ Cisco IOS / IOS XE Admin: IOSvL2 verified empty VLAN preview, apply, independent readback and undo plus recovery of an interrupted create.

The Tested firmware column lists current builds. ✓ means that the role was tested live on every current build, not necessarily with the current NetOps release: the role evidence by build in the support guide names the NetOps release of each record. Its note, if any, gives the scope of the live tests. *not verified live* means that NetOps provides the role, but at least one current build has no live evidence of it. The note names these builds and shows the available evidence as *live without a recorded build on* (the role ran against that model and the build was not recorded), *replay only on* (automated tests replay outputs captured from that build) or *no recorded evidence on*. – means that NetOps has no such role for the platform.

For NetOps 1.0.19, the roles whose behaviour changed in 1.0.19 (Admin port check and `admin_gate` enforce, Helper redaction and failed-login pseudonyms, the latter only where the log read carries the failed-login user name (not on Switch Engine, IOSvL2 and cEOSLab), Auditor redaction) were tested live again on these builds: FortiOS (FortiGate 60F 7.6.9 build3752, FortiGate 80F 8.0.3 build0253); FortiSwitch (108E series 7.4.9 build0946, 224E-POE 8.0.2 build0107); Extreme Switch Engine (EXOS) (EXOS-VM 33.6.1.14, X435/X440-G2 33.7.1.6-patch1-11); Cisco IOS / IOS XE (IOSv 15.9(3)M12, IOSvL2 15.2(20200924:215240), IOL XE 17.18.2, IOL-L2 XE 17.18.2); Cisco NX-OS (Nexus 9000v (N9K-C9300v) 9.3(12)); Arista EOS (cEOSLab 4.36.1F); Juniper Junos (vJunos-switch 26.2R1.7). On the other current builds the newest live evidence is from NetOps 1.0.18.

Historical evidence on FortiGate 60F 7.6.8 build3744, FortiGate 80F 8.0.2 build0251, 224E-POE 8.0.1 build0069, X440-G2 33.7.1.6 and Proxmox VE (version not recorded) on Debian 13.7 is listed in [Role evidence by build](docs/verified-support.md#role-evidence-by-build).

[Roles and evidence by build](docs/verified-support.md#roles-by-platform) · [Details per function, dated evidence and limits](docs/verified-support.md).

## Quick start

For 1.0.27, [download and verify the release files](docs/quickstart-1.0.md#5-download-and-verify-the-release) and configure `.env` in the installation directory. For a fresh install, create the key directory beside `compose.yaml` first. To move a 1.0.26 instance, follow [Releases and upgrades](#releases-and-upgrades). [Step-by-step quickstart](docs/quickstart-1.0.md)

```sh
mkdir -p -m 700 netops-key &&
docker compose pull --quiet &&
docker compose run --rm netops init &&
docker compose up -d --wait &&
docker compose ps
```

[Back up `netops-key/state.key`](docs/quickstart-1.0.md#back-up-the-state-key) separately from the volume. Encrypted state cannot be restored without it. Export the instance CA and bearer token, connect your MCP client and enroll devices. [Client setup](docs/quickstart-1.0.md#10-connect-an-mcp-client) · [Device enrollment](docs/quickstart-1.0.md#11-enroll-devices)

### Releases and upgrades

NetOps 1.0.27 refuses earlier state volumes. To move a 1.0.26 instance, finish Admin operations, stop it, [release blocked devices](docs/admin-configuration.md#blocked-device-or-undelivered-notification) (export refuses them) while still on 1.0.26, then [export its settings](docs/transfer.md). Import into an empty 1.0.27 project with its own `netops-key` directory before first start. Keep the source volume for the Admin journal and local audit records, and any syslog receiver archive for its retention period. [Upgrade procedure](docs/quickstart-1.0.md#upgrade-from-the-previous-release) · [Linux and ZoneFlex steps](docs/admin-linux.md#after-the-upgrade-to-1027)

From older versions, [move to 1.0.26 first](docs/transfer.md#prepare-and-stop-the-source).

Admin enrollments do not carry over. After importing from 1.0.26 into 1.0.27, re-enroll every listed Admin device with `admin enroll`, including Fabric Engine, ZoneFlex and Linux devices. Preview and approve pending changes again.

In the default `enforce` mode, when a ready MCP preview supplies `approval.preview_id`, a person must review it and run its `approval.approve_command` on the host before applying. Undo and unblock use their own preview tickets. The audited `admin approval-mode off --reason "…"` restores hash-only approval. [Admin controls](docs/admin-configuration.md#approval-of-mcp-changes-by-a-person)

## Verification and release

Verify the 1.0.27 checksum list with cosign and the [Sigstore bundle](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.27/netops-1.0.27-SHA256SUMS.sigstore.json). Use the identity of `.github/workflows/release.yml` at `refs/tags/v1.0.27` and issuer `https://token.actions.githubusercontent.com`. Verify every downloaded asset against the list and use the signed image digest. See [verification](docs/quickstart-1.0.md#5-download-and-verify-the-release) for full identity and provenance checks. A pre-publication kit has a separate TEST bundle.

This README describes NetOps 1.0.27, including transfer from 1.0.26. Keep the 1.0.26 release files, image and volume for [rollback](docs/quickstart-1.0.md#rollback).

**Acceptance of 1.0.27:** After publication, verify the installation and MCP client acceptance reports, image scan results and vulnerability assessments against the signed `netops-1.0.27-SHA256SUMS` list. [Release verification and acceptance](docs/testing-1.0.md#release-verification-and-acceptance)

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
