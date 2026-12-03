# NetOps

NetOps is a self-hosted MCP server for network diagnostics, audits and changes on enrolled devices. MCP clients connect over **HTTPS** with a bearer token and TLS verification.

This README describes NetOps 1.0.16, including installation and upgrade instructions.

## What's new in 1.0.16

NetOps 1.0.16 adds Extreme Networks Fabric Engine support and extends Helper reads, Admin operations and Auditor coverage. [Release notes](release/notes-1.0.16.md) · [Changelog](CHANGELOG.md)

## Roles

- **Helper** diagnoses enrolled devices with fixed queries, normalized tables and endpoint location. [Helper configuration](docs/helper-configuration.md#helper-capability-overview)
- **Admin** previews and applies bounded changes with independent readback and safeguards. [Admin configuration](docs/admin-configuration.md)
- **Auditor** evaluates configurations and serves stored findings with per-rule coverage: FortiOS, FortiADC and ExtremeXOS; from 1.0.13 also Cisco IOS/IOS XE, NX-OS, Arista EOS and Juniper Junos. Live FortiADC collection can check certificate expiry through pinned management HTTPS. [Auditor workflows](docs/quickstart-1.0.md#auditor-operator-workflows)
- **Core** provides shared inventory, private vaults and pinned SSH/SFTP. [Architecture](docs/architecture-1.0.md#core-inventory-and-transport)

In NetOps 1.0.16, `netops selftest` lists **39 Helper, 8 Auditor and 19 Admin tools**. Requests are audited before dispatch. [Security model](docs/architecture-1.0.md#security-model)

Helper can select interfaces and VLANs from redacted Cisco configurations and read a bounded SNMPv3 subtree. [Helper tool reference](components/netops-helper/docs/tools.md)

## Helper tools added in 1.0.14

- `network_overview` selects enrolled targets by named inventory group and reports names with no matching enrollment.
- `history_capture` saves bounded, normalized snapshots. `history_changes` reports changes, counter trends and missing samples. `client_inventory` relates stored MAC and Wi-Fi presence to IP addresses and names.
- `topology` presents links when both endpoints provide reciprocal port evidence. It reads authorized snapshots or bounded live sources.
- `config_backup` retains redacted device configuration archives. `config_drift` compares stored backups and reports the available Admin audit coverage for the comparison.
- Normalized reads include ExtremeXOS OSPF, OSPFv3 and IPv4 BGP peers and FortiOS DHCP leases. FortiLink reads expose CST and enrolled trunk membership with coverage limits. [Helper tool reference](components/netops-helper/docs/tools.md)

## Minimum requirements

64-bit Linux, Docker Engine with Compose, **2 vCPU, 2 GiB RAM and 2 GiB free disk**. Allow space for backups and audit. [Resource and network requirements](docs/quickstart-1.0.md#resource-limits)

## Supported platforms

| Host | Architecture |
|---|---|
| Ubuntu 24.04.5 / 26.04.1 LTS | amd64 |
| Debian 13 | amd64, arm64 |
| Fedora 44 with SELinux enforcing | amd64, arm64 |
| Raspberry Pi OS 64-bit | arm64 |

[Verified platform support](docs/verified-support.md) covers Docker modes, hardware and SELinux setup.

## Quick start

1. Download [compose.yaml](https://github.com/radek-cerny-soukr/netops/releases/download/v1.0.16/compose.yaml) and the other files listed in the quickstart. Verify the signature with `netops-1.0.16-SHA256SUMS.sigstore.json` and check the files against netops-1.0.16-SHA256SUMS before installing.
2. Keep the release image digest, configure the bind address and DNS name, then initialize and start with Compose.
3. Export the instance CA and bearer token, connect a client and enroll devices.

For offline installation, open [GitHub Releases](https://github.com/radek-cerny-soukr/netops/releases), select the desired version and transfer the assets listed under **Files handed to you** in [quickstart step 5](docs/quickstart-1.0.md#5-download-and-verify-the-release).

For a release candidate, obtain the pre-publication test kit from the release maintainer. Follow the kit's `TESTING-KIT.md` ([source instructions](release/TESTING-KIT.md)) and **Pre-publication test kits** in [quickstart step 5](docs/quickstart-1.0.md#5-download-and-verify-the-release).

[Step-by-step quickstart](docs/quickstart-1.0.md)

#### Tested MCP clients

**NetOps 1.0.16:** The signed acceptance reports for Codex CLI and Claude Code are covered by `netops-1.0.16-SHA256SUMS`.

The signed checksum list of the [GitHub release v1.0.15](https://github.com/radek-cerny-soukr/netops/releases/tag/v1.0.15) covers the client and blind installation reports. The blind installations passed all eight checks on Debian 13 (amd64 and arm64) and Fedora 44 Server (amd64, SELinux enforcing), with rootful Docker Engine 29.10.1 and Compose 5.8.1.

**Tested for NetOps 1.0.15 (2026-12-01)**. Codex CLI 0.172.0 and Claude Code 2.1.333 used the release candidate image on Debian 13.7 with Docker Engine 29.10.1 and Compose 5.8.1.

| Client | Version | Platform | Result |
|---|---|---|---|
| Codex CLI | 0.172.0 | Linux (Debian 13.7, amd64) | PASS 99/99 |
| Claude Code | 2.1.333 | Linux (Debian 13.7, amd64) | PASS 99/99 |

The client reports for NetOps 1.0.14 are covered by the signed checksum list of the [GitHub release v1.0.14](https://github.com/radek-cerny-soukr/netops/releases/tag/v1.0.14).

**Tested for NetOps 1.0.14 (2026-11-29)**: Codex CLI 0.172.0 and Claude Code 2.1.332, on a release candidate image, before the maintainer signed the release checksum list:

| Client | Version | Platform | Result |
|---|---|---|---|
| Codex CLI | 0.172.0 | Linux (Debian 13 VM, amd64) | PASS 99/99 |
| Claude Code | 2.1.332 | Linux (Debian 13 VM, amd64) | PASS 99/99 |

**Tested for NetOps 1.0.13 (2026-11-24)**: Codex CLI 0.172.0 and Claude Code 2.1.331, on the release candidate image, before the maintainer signed the release checksum list; the same image was published as the 1.0.13 image (index digest `sha256:d604f31c6d40df77ee6bc546209113f841cc75c1ed4466ec2e73721f2f546a20`). The client reports are among the acceptance reports (`acceptance-*.json`) covered by the signed checksum list of the [GitHub release v1.0.13](https://github.com/radek-cerny-soukr/netops/releases/tag/v1.0.13); see the [release notes](release/notes-1.0.13.md#post-release-update-2026-11-24):

| Client | Version | Platform | Result |
|---|---|---|---|
| Codex CLI | 0.172.0 | Linux (Debian 13 VM, amd64) | PASS 99/99 |
| Claude Code | 2.1.331 | Linux (Debian 13 VM, amd64) | PASS 99/99 |

Codex CLI 0.171.0 and Claude Code 2.1.330 passed the client acceptance of the NetOps 1.0.12 image on Linux (Debian 13 VM); the result is recorded in the [release notes](release/notes-1.0.12.md#acceptance).

## Releases and upgrades

Restore a backup of a 1.0.15 instance into a clean 1.0.16 installation. After upgrading from 1.0.15 to 1.0.16, re-enroll every enrolled device outside EOS before its next Admin change. Matching EOS enrollments can carry over temporarily. Before the backup, finish open Admin operations with `admin recover`. Take a fresh preview for each change after the upgrade. [Upgrade and rollback](docs/quickstart-1.0.md#upgrade-from-the-previous-release) · [Admin enrollment](docs/admin-configuration.md#enroll-the-device-and-verify-readiness)

## Verification and release

**Acceptance of 1.0.16:** [release notes](release/notes-1.0.16.md) and [signature and qualification](docs/testing-1.0.md#release-verification-and-acceptance).

## Documentation

[Documentation index](docs/README.md) · [Release history](docs/release-history.md) · [Security policy](SECURITY.md)

For FortiOS, see [operational reads](components/netops-helper/docs/tools.md#fortios-operational-reads) and [scoped configuration captures](docs/helper-configuration.md#optional-configuration-captures).

## Known limitations

[Operational limits](docs/compatibility-boundaries.md#known-limitations)

## Supported releases and distribution

Only NetOps 1.0.x is supported. NetOps is distributed exclusively through GitHub: the source repository, GitHub Releases, and container images in GitHub Container Registry (GHCR). It is not distributed through PyPI.

## License

[MIT license](LICENSE) · Radek Černý

## Disclaimer

[Warranty, support and vendor independence](docs/compatibility-boundaries.md#disclaimer)

## Supported devices and firmware

| Platform | Documented builds |
|---|---|
| FortiOS | FortiGate 60F: 7.6.8 build3744. FortiGate 80F: 8.0.2 build0251 |
| FortiSwitch | 108E series and 224E-POE, managed through FortiLink |
| FortiADC | FortiADC-KVM 7.6.7 build0676 |
| ExtremeXOS | EXOS-VM 33.6.1.14, X435/X440-G2 33.7.1.6-patch1-11 |
| Cisco IOS / IOS XE | IOSv 15.9(3)M12, IOSvL2 15.2(20200924), IOL XE and IOL-L2 XE 17.18.2 |
| Cisco NX-OS | Nexus 9000v (N9K-C9300v) 9.3(12) |
| Arista EOS | cEOSLab 4.36.1F |
| Juniper Junos | vJunos-switch 26.2R1.7 |
| Ruckus Unleashed | R610 200.15.6.212.27 |
| Linux | Ubuntu 24.04.5, Debian 13.7, Proxmox VE on Debian 13.7 |

From NetOps 1.0.14, Admin does not refuse a firmware or a function outside this list and shows no qualification notice in preview, `doctor` or notifications; it runs the change with the same checks, safeguard, postcheck and undo. Using it outside the verified scope is your responsibility. [Verified scope and limits](docs/verified-support.md#verified-scope-and-responsibility-in-netops-1014)

Live verification of NetOps 1.0.16 on 2026-12-01: development builds exercised Helper reads on a physical FortiGate 80F running FortiOS 8.0.2 build0251 in active-passive HA with managed FortiSwitch units. [Measured operations and limits](docs/verified-support.md#fortios-bounds)

NetOps 1.0.15 carries forward the device verification of NetOps 1.0.14. [Verified platform support](docs/verified-support.md)

Live verification of NetOps 1.0.14 on 2026-11-28: development builds, in runs on 2026-11-27 and 2026-11-28, measured Admin changesets on FortiOS 7.6.8 build3744 (FortiGate 60F with a FortiSwitch 108E series switch), ExtremeXOS, Cisco IOS XE, Arista EOS and Juniper Junos; port bounce on managed FortiSwitch ports through FortiOS 7.6.8 build3744 (FortiGate 60F) and FortiOS 8.0.2 build0251 (FortiGate 80F) and on ExtremeXOS, Cisco IOS (IOSvL2), Cisco IOS XE, NX-OS, Arista EOS and Juniper Junos; and confirmed PoE cycles on a FortiSwitch 224E-POE through FortiOS 8.0.2 build0251 and on ExtremeXOS X440G2-12p-10G4 and X435-8P-4S. [Results and limits](docs/verified-support.md#live-acceptance-of-admin-in-netops-1014)

Live verification of NetOps 1.0.13 on 2026-11-23: development builds measured the new Admin tables on FortiOS 7.6.8 build3744 (FortiGate 60F). [Measured operations and limits](docs/verified-support.md#admin-profiles-awaiting-live-verification)

Live verification of NetOps 1.0.12 on 2026-11-21: selected development-build checks included FortiOS 7.6.8 build3744 and FortiOS 8.0.2 build0251, and standalone FortiADC 7.6.7 build0676. [Exact scope and firmware limits](docs/verified-support.md#live-verification-of-netops-1012)

For the 1.0.14 Auditor, the physical ExtremeXOS SSH end-of-output check covers X435-8P-4S and X440G2-12p-10G4. EXOS-VM has its own verified format. Other models return `unknown-end-format` and rules that depend on defaults from unproven modules stay `not-evaluated`. [Auditor collection scope](docs/verified-support.md#exos-bounds)

NetOps 1.0.16 adds opt-in Auditor checks for ExtremeXOS covering differences from the selected saved configuration, configured PoE state and load-sharing membership. [ExtremeXOS audit intent](components/netops-auditor/docs/exos.md)

NetOps 1.0.16 adds Extreme Networks Fabric Engine (VOSS) as `fabric_engine`. The Helper catalog covers interfaces, VLAN and MAC tables, LLDP, routing, LAG and Fabric Connect reads. A Fabric Engine LLDP entry distinguishes supported and enabled capabilities. Its legend uses uppercase `R` for repeater and lowercase `r` for router. The new platform evidence comes from virtual Fabric Engine 9.3.1.0. Physical validation on 9.3.3.0 remains open. [Fabric Engine support](docs/verified-support.md#fabric-engine) [Admin workflows](docs/admin-configuration.md#fabric-engine)

### Coverage by vendor and operating system

**✓** the command's output was captured live from that OS with a read-only account unless the note states another role, and the tests parse that output · **docs** the output layout comes from the vendor documentation only, because the measured device had nothing to show (feature not configured, empty table, or command missing on the virtual image) · **unit** shared-parser or synthetic test coverage · **–** not provided. Unless a cell or its lettered note names a later date, live captures used development builds of the 1.0.7 source on 2026-11-08 and 2026-11-09, and the Linux row comes from the 1.0.8 checks described below the table; virtual images do not establish hardware behavior (PoE, optics, stacking, forwarding), and no hardware Cisco, Arista or Juniper device was tested. A check mark records a dated capture or live acceptance result, not the current lab configuration; the endpoint column has the narrower scope in note ⁵. **replay** means offline replay of live captures; **transit** means a transit hop in a completed live endpoint search; **ARP** means captured IPv4 router/firewall input, without an end-to-end endpoint result. Measurement quality limits are in note ⁷.

Normalized tables (`switch_read`) and endpoint location:

| OS (profile) | Verified live on | Interfaces | VLAN | Port VLAN | MAC | ARP | LLDP | Routes | OSPF | BGP | `aggregate` | LAG | STP | Errors / flaps | IP interfaces | `locate_endpoint` |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ExtremeXOS (`extreme_exos`) | X435-8P-4S and three X440G2-12p-10G4 with 33.7.1.6-patch1-11; EXOS-VM 33.6.1.14 | ✓ | ✓ | ✓ physical acceptance; replay of earlier captures⁸ | ✓ | ✓ IPv4, with populated IPv6 on EXOS-VM | ✓ | ✓ | ✓ OSPF and OSPFv3 on EXOS-VM; X435/X440-G2 unverifiedᶜ | ✓ IPv4 on EXOS-VM; X435/X440-G2 unverifiedᶜ | ✓ X435/X440G2 (2026-11-13); ✓ EXOS-VM empty (2026-11-09)⁴⁶ | ✓ X435/X440G2 (2026-11-13); EXOS-VM replay⁴⁶ | ✓ domain `s0`ᶜ | replay CRC/TX | ✓ | live located: 13 physical end hosts on X440G2 by MAC; 11 also by IP (24/24 executed searches matched CLI; two IP searches not run because no ARP mapping was available) and an end host on EXOS-VM port 2, VLAN 10, 2026-11-11⁵ |
| Cisco IOS (`cisco_ios`) | IOSv 15.9(3)M12 (router), IOSvL2 15.2(20200924) (switch) | ✓ | ✓ | live access and trunk on IOSvL2⁸ | ✓ | ✓ | ✓ | ✓ | ✓ | live Established IPv4 on IOSv; IOSvL2 unit | – | live active LACP on IOSvL2⁶ | ✓ | live counters on IOSv and IOSvL2, nonzero normalized totals replay only | ✓ | live MAC and IPv4 locate on the IOSvL2 access port⁵ |
| Cisco IOS XE (`cisco_xe`) | IOL XE 17.18.2 (router), IOL-L2 XE 17.18.2 (switch) | live on both IOL XE images⁹ | live on IOL-L2 XE; router unit only | live access and trunk on IOL-L2 XE; router unit only⁸ | live whole-table on IOL-L2 XE; scoped replayᵇ | live on IOL XE | live on IOL XE | live on IOL XE | live on IOL XE | live Established IPv4 on IOL XE¹ | – | live active LACP on IOL-L2 XE, router unit only⁶ | replay, IOL-L2 XEᵇ | live counters on both IOL XE images; nonzero RX on IOL XE | live on IOL XE | live router ARP and IOL-L2 XE transit to an enrolled router interface⁵ |
| Cisco NX-OS (`cisco_nxos`) | Nexus 9000v (N9K-C9300v), NX-OS 9.3(12) | ✓ | ✓ | replay on Nexus 9000v⁸ | ✓ | ✓ | live management and data-port neighbors² | ✓ | ✓ | ✓¹ | – | ✓⁶ | ✓ | live nonzero RX/TX errors, zero CRC and discards in sample | ✓ | live MAC and IPv4 locate on an enrolled access port⁵ |
| Arista EOS (`arista_eos`) | cEOS 4.36.1F | ✓ | ✓ | replay on cEOSLab⁸ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ IPv4, 2026-11-27 | – | ✓⁶ | ✓ | ✓ errors; discards prior replay | ✓ | live transit, 2026-11-11⁵ |
| Junos ELS, EX/QFX (`juniper_junos_els`) | vJunos-switch 26.2R1.7 | ✓ | ✓ | replay on vJunos-switch⁸ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ IPv4, 2026-11-27 | – | docs⁶ | ✓⁶ | ✓ extensive | ✓ | live located: end host on ge-0/0/1, VLAN 20 untagged, 2026-11-11⁵ |
| Junos non-ELS and other platforms (`juniper_junos`) | Not verified live on non-ELS devicesᵈ | unit, shared parser³ | replay on vendor examplesᵈ | –ᵈ | replay on vendor examplesᵈ | unit, shared parser³ | unit, shared parser³ | replay on ELS switch³ | replay on ELS switch³ | docs | – | docs⁶ | replay on vendor examplesᵈ | replay on ELS switch | unit, shared parser³ | ARP³⁵ |
| FortiOS (`fortinet`) | FortiGate 80F, FortiOS 8.0.2 build0251; FortiGate 60F, FortiOS 7.6.8 build3744 (captures of 2026-11-18)ᵃ | ✓ link/speed/duplex | ✓ interface configuration on 80F; 60F replay | ✓ local hardware switch, no VLAN set, 2026-11-18ᵃ | empty local bridge on both, 2026-11-27ᵃ | ✓ | ✓ local summary | ✓ IPv4 on 80F; 60F replay | empty on both (2026-11-27), populated layout from docsᵃ | ✓ 80F: three iBGP peers; 60F: empty table, 2026-11-18ᵃ | – | ✓ FortiLink aggregate, 2026-11-18ᵃ | ✓ One forwarding port on 60F, three down ports on 80F (2026-11-27)ᵃ | ✓ one enrolled interface, 2026-11-18ᵃ | ✓⁹ | ARP / own interface, 2026-11-10⁵ |
| FortiSwitch 224E-POE managed by a FortiGate | FortiGate 80F, FortiOS 8.0.2 build0251; switch firmware 8.0.1 recorded on 2026-11-07, not captured in the 2026-11-10 run | ✓ link/speed | ✓ interface configuration on FortiGate | ✓ configuration | ✓ | – | ✓ (summary, no management IP) | – | – | – | – | – | – | ✓ errors/drops | – | live located: AP port3, VLAN 100 untagged, 2026-11-10⁵ |
| Linux (`linux`) | Ubuntu 24.04.5; Debian 13.7 cloud; Proxmox VE on Debian 13.7 (CLI captures, 2026-11-13) | ✓ Ubuntu: links, MAC; MTU of one enrolled interface; Debian/Proxmox replay | – | – | ✓ Ubuntu: bridge FDB (static entries); Proxmox replay; Debian: bridge command unavailable | ✓ Ubuntu: neighbors, ARP and ND; Debian/Proxmox replay | – | ✓ Ubuntu: IPv4; Debian/Proxmox replay | – | – | – | – | – | – | ✓ Ubuntu: with MAC and default gateway; Debian/Proxmox replay | Ubuntu replay of neighbor and bridge FDB captures; synthetic dynamic FDB: `unverified` (`incomplete`) |

**Read qualification (2026-11-27).**

| Platform / build | Operational overview | State history | Configuration | Topology | Client inventory |
|---|---|---|---|---|---|
| FortiADC-KVM 7.6.7 build0676 | Live and replay, read-only profile with partial coverage | Live call stored no snapshots: `unsupported_platform` or `source_limit` for the requested kinds | Live interface section and replay; encrypted backup retained live with limited visibility | Live and stored view each returned one node and no edges; no normalized LLDP source | Store-only, zero clients with partial coverage; LLDP and LAG sources unsupported |
| Ubuntu 24.04 / Linux 6.8.0-147-generic | Live, five reads with partial coverage | Live and replay, two links, one IPv4 neighbor and two routes; partial FDB with three permanent multicast entries | No adapter | Live and replay, one node; no Linux LLDP table and no advertisements reached the guest with lldpd enabled | Live and replay, one neighbor with unknown attachment; no learned client-port FDB entry |
| Ruckus R610 (Unleashed) 200.15.6.212.27 | Live and replay, two Ethernet ports and one AP with partial coverage | Live and replay, twelve Wi-Fi stations; no normalized interface or LLDP history source | Live and replay, account-visible snapshot and retained backup with limited visibility | Live, one node; no mesh member in CLI | Live and replay, twelve stations matching the independent CLI count |

**Additional EXOS acceptance (2026-11-13).** The read-only EXOS acceptance of source `ad4ff3c` (2026-11-13), carried forward by the final 1.0.8 acceptance, compared eleven `switch_read` tables on one X435-8P-4S and three X440G2-12p-10G4, all 33.7.1.6-patch1-11: 44/44 independent table comparisons and 8/8 IP/MAC endpoint searches passed. LAG and aggregate were empty on two switches and populated on two X440G2 (sharing group 13, members 13–16, active 13 and 15). This adds live `port_vlan` evidence to the earlier replays; it does not qualify Admin writes, PoE, DOM or active MLAG.

**Historical FortiSwitch table and endpoint qualification.** The FortiSwitch measurements in this matrix cover two 224E-POE managed through the FortiGate above. The 29 port-state/error rows and 28 configured VLAN rows are the captured scope of these switches. MCLAG ICL, trunk and consistency were measured on one pair in one topology (2026-11-07, build 1.0.6); other peer counts, stacks and standalone FortiSwitch operation are unqualified. The dated 2026-11-10 endpoint evidence is one FortiAP on port3; the later 1.0.8 development-build reads (source 96ea561, 2026-11-12) located two hosts by IP and MAC on EXOS edge ports against fresh CLI. Neither result qualifies endpoint location behind a FortiSwitch trunk or in MCLAG.

1.0.8 additions (development builds before the release candidate, read-only accounts): `table="cdp_neighbor"` (CDP neighbours of Cisco IOS, IOS XE and NX-OS from the opt-in `cdp_neighbors` query) returned the correct local and remote port, neighbour name and management IP for the CDP output of IOS (two images), IOS XE and NX-OS lab images (4, 4, 3 and 3 neighbours, compared with the CLI). The five Linux tables above matched independent CLI reads on the Ubuntu host (3, 6, 4, 17 and 13 rows), and six further checks of the per-address default gateway also passed; that build read `ip_interface` from `ip address show`, and the released `ip -brief address` form is covered by the CLI captures of 2026-11-13. The forwarding database of that host held only static entries; in the tests a bridge port from a synthetic dynamic FDB row is returned as `unverified` with the result `incomplete`, never as a located edge. Linux has no VLAN, LLDP, OSPF, BGP, LAG or STP table and no IPv6 routes. FortiOS routes with recursive BGP next hops and summary/Null routes, the route code legends of FortiOS 7.6 and 8.0 and VLAN interfaces with a nested `config ipv6` node are parsed from the stored CLI captures of a FortiGate 60F (FortiOS 7.6.8; 13 routes, 9 VLAN interfaces) and an 80F (FortiOS 8.0.2; 32 routes, 7 VLAN interfaces) with no unparsed line; this is replay, not a new live run, and the 80F VLAN capture is reconstructed from its independent `get system interface` output.

Fortinet verification on 2026-11-10: acceptance of candidate source `51840b1`
returned FortiSwitch MAC, LLDP, 29 port-state/error rows and 28 configured
port-VLAN rows per switch. The AP was live `located` on port3, VLAN 100
untagged, with link up and 1000 Mb/s, in eight reads (about 45 s); the second
switch was transit over the ICL. VLAN membership is `source: configuration`,
not forwarding evidence. FortiSwitch firmware was not captured in that run; the separate 2026-11-07 measurement records 8.0.1 on both 224E-POE units.
The local interface, VLAN and LLDP tables were verified through live MCP on
2026-11-11: 11 physical interfaces, eight VLAN interfaces and two LLDP neighbors,
compared with independent CLI reads on the same 80F/build. The enrolled local
`internal` bridge read succeeded but was empty; populated local FDB layouts
remain unparsed. Without an enabled and enrolled bridge, local `mac_entry` is
`not_applicable` (clients: ARP/FortiSwitch). Local LLDP has no management
IP/capabilities. Managed FortiSwitch `interface_errors` reads errors and drops
only, so its CRC and flap fields stay null. The FortiGate-local
`interface_errors` table, added in 1.0.12, reads RX/TX errors, CRC (`rxc`) and
discards of one enrolled interface (`diagnose netlink interface list
<interface>`, note ᵃ); its flap fields (`last_flap`, `link_flaps`,
`carrier_transitions`) stay null.

⁸ `port_vlan` is tested by offline replay of read-only captures: IOSvL2 15.2(20200924), Nexus 9000v (N9K-C9300v) 9.3(12), cEOS 4.36.1F, vJunos-switch 26.2R1.7, EXOS-VM 33.6.1.14, X435-8P-4S 33.7.1.6 (booted secondary image) and X440G2 33.7.1.6. The 2026-11-09 PTY captures add EXOS `show vlan detail`; transport echo, prompt and pager artefacts were removed before anonymization. NX-OS and Junos success uses the existing captures of the exact catalogue commands (`show interface trunk`, `show ethernet-switching interface | no-more`); the new plural-command refusals are negative fixtures. IOL XE 17.18.2 is a router image that refuses the switching commands. On 2026-11-27 both IOL-L2 XE 17.18.2 and IOSvL2 returned access and trunk membership in live reads. CLI captures show tagged VLAN 20 on IOL-L2 XE Ethernet3/3 and tagged VLANs 10 and 20 on IOSvL2 GigabitEthernet0/1 and GigabitEthernet0/2. The allowed lists excluded native VLAN 1 on those trunks. Membership describes allowed VLANs, independently of forwarding or link state.


`interface_errors` evidence added on 2026-11-09: live captures replayed in
`test_port_errors.py` verify cEOS 4.36.1F (16 error-counter rows), EXOS-VM
33.6.1.14 and physical X435-8P-4S / X440G2-12p-10G4 33.7.1.6 (CRC and TX Errors),
and vJunos-switch 26.2R1.7 (extensive errors/drops, CRC/Align, Last flapped,
Carrier transitions). Common Junos replays the same switch output; no Junos
router was measured. Earlier stored canonical NX-OS 9.3(12) and EOS 4.36.1F discard captures
are also replayed; they are distinct from the supplied captures. On 2026-11-10,
new read-only `show interfaces` captures from IOSv 15.9(3)M12 (7 interfaces),
IOSvL2 15.2(20200924) (7) and IOL XE 17.18.2 (19) verify offline replay of the
authorized whole-port fallback, including RX/CRC/TX and queue/total output
drops. Refused or empty counter-table sources remain negative fixtures; the
authorized fallback was also verified through live MCP on IOSv, IOSvL2 and
IOL XE on 2026-11-11. An MTU mismatch in a later run on 2026-11-27 yielded one input error on IOL XE, confirmed by the CLI and Helper. IOSv reported three giant frames in the typed SSH read. The IOSv normalized error and discard totals matched the zero CLI totals. The NX-OS 9.3(12) supplied capture refused the plural
command. On 2026-11-27 the catalogue's singular `show interface counters errors` returned counters for 64 interfaces, with nonzero RX errors on nine and nonzero TX errors on seven.
The replay matched all 64 rows. FCS-Err maps to `crc`, Rcv-Err to `rx_errors`, Xmit-Err to `tx_errors`, and InDiscards/OutDiscards to `discards_in`/`discards_out`. The capture reported zero CRC and discard counts on all 64 ports.
The new cEOS 4.36.1F LLDP capture verifies all nine neighbors, including seven
with day-old discovery/change ages, with complete parser coverage. EXOS direct
routes replay with `next_hop: null` and their VLAN interface, while static
routes keep their gateway. These parser replays do not establish support for
other firmware or hardware; device configuration was unchanged.


¹ Earlier SSH captures on 2026-11-09 recorded IOL XE Active and NX-OS Idle under temporary lab configuration (real fixtures). In the later MCP run, 14:10–14:20 UTC that day, NX-OS BGP was disabled (`show feature`; summary returned `unsupported`). IOSv, IOSvL2, IOL XE (without a CLI comparison), cEOS and vJunos returned inactive BGP (`not_applicable`); vJunos also reported a missing BGP licence. That run did not verify an established session with prefix counts. The 2026-11-27 IOSv and IOL XE read-only comparisons verified established IPv4 peers with two and three received prefixes, respectively. The 2026-11-27 EOS and Junos ELS cells also record established IPv4 peers. ² On 2026-11-27 Nexus 9000v (N9K-C9300v) returned a data-port LLDP neighbor on an IOL-L2 XE peer, in both whole-device and interface-scoped reads, alongside the management neighbor. ³ The common Junos commands were captured earlier on vJunos-switch only; `juniper_junos` was not separately enrolled in the later MCP run. MX, SRX and PTX are not measured. In the 1.0.7 switch/router measurements described here, populated IPv6 ND layouts were documentation-only and the later MCP run verified no populated returned ND record. The later Ubuntu 24.04.5 Linux capture includes a populated IPv6 neighbour and is replayed by the tests; this does not establish a live IPv6 endpoint-location result on a dynamic Linux bridge port.

⁴ EXOS provides `table="aggregate"` using `show lacp` (`name`, `member_count`) and `table="lag"` using the explicitly enrolled `lag_summary` query (`show sharing`; `name`, `protocol`, `status`, `members`). The empty EXOS-VM case replays the empty output of the physical X435 with the EXOS-VM identity; a later EXOS-VM 33.6.1.14 `show sharing` capture of 2026-11-20 with one LACP group and one active member is replayed through `switch_read` by the intent checks, with a generic ExtremeXOS identity instead of the EXOS-VM identity, so it verifies the parser and not the EXOS-VM identity. A populated physical X440G2 33.7.1.6 sharing group with members was captured on 2026-11-10 and is replayed by the engine tests. Populated LACP aggregates were also captured on physical EXOS switches on 2026-11-08.

⁵ Live acceptance on 2026-11-11 located GNS3 end hosts behind IOSvL2 Gi0/3 (VLAN 10), NX-OS Ethernet1/2 (VLAN 20), EXOS-VM port 2 (VLAN 10) and vJunos ge-0/0/1 (VLAN 20), each by IP and MAC in two rounds across all seven enrolled targets, and 13 physical end hosts on ExtremeXOS X440G2 switches by MAC; 11 also by IP. All 24 executed searches matched the CLI forwarding table; two IP searches were not run because no ARP mapping was available. cEOS was observed as transit in a completed live search; IOSv and IOL XE were included as router ARP readers. No access-host result on these router images is claimed. Endpoint parsers are also tested on real captures. The physical NAS case was live located behind X440G2; the enrolled inter-switch link is transit. FortiLink acceptance on candidate source `51840b1` located the AP on port3, VLAN 100 untagged (`edge_behind_ap`, eight reads), and the second switch MAC as `own_interface_of_target` (three reads). An enrolled device's own address is not an access-host result. No live result behind a phone is claimed; the `edge_behind_phone` role is covered by offline replay of a physical X440G2 capture. Common Junos was not separately enrolled. On 2026-11-27 a learned IOL-L2 XE MAC matched its VLAN and access port in the live endpoint tool. The search reported incomplete coverage of the edge beyond the selected switch and had no usable ARP mapping in the IP-only run. Later the same day, both MAC and IPv4 lookups completed for hosts on enrolled IOSvL2 and NX-OS access ports, with IPv4 ARP correlated to the switch FDB. IOL-L2 XE also returned complete transit evidence for the MAC and IPv4 address of an enrolled router interface.

⁶ Earlier IOS/EOS/NX-OS LAG captures remain dated evidence. In the later MCP run, LAG was empty on IOSvL2, NX-OS and cEOS, refused (`permission_denied`) on IOSv and IOL XE, and LACP was not running on vJunos; EXOS-VM `aggregate` was empty. No populated LAG/aggregate table was verified on any of the seven OS in that 2026-11-09 run; this does not negate the later physical EXOS sharing capture. The 2026-11-10 acceptance also exercised OSPF/LAG; exact per-OS populated row counts are unavailable, so no additional per-OS positive LAG claim is made here. On 2026-11-27 IOSvL2 and IOL-L2 XE both returned an active Layer 2 LACP channel with two bundled links. vJunos RSTP port output was captured earlier on 2026-11-09 with temporary configuration; in the later run STP was disabled (`Spanning-tree is not enabled at global level.`, `not_applicable`).

⁷ Measurement quality: sequential reads are not an atomic snapshot (cEOS FDB changed from 10 to 7 rows); IOL XE reports normalized `model=null`; identity responses based only on `ssh_read version` carry warnings because the restricted inventory did not enable the additional identity queries; IOSvL2 is an experimental image and cEOS an engineering build. These limits bound the evidence above.

⁹ `ip_interface` (IPv4 address, prefix length, SVI VLAN, state) was added on 2026-11-09 and is parsed from the anonymised live outputs of `show ip interface brief` with `show ip route` (IOS, IOS XE, NX-OS), `show ip interface brief` (EOS), `show ipconfig` with `show vlan` (EXOS), `show interfaces terse` (Junos) and `get system interface` (FortiGate 80F, FortiOS 8.0.2 build0251, read-only account, 2026-11-09); FortiOS gives no link state, so `oper_status` stays null there. On the IOL XE router image the `interface` table comes from `show ip interface brief` (name, status, protocol) when the target declares `device_types: ["router"]` without `switch`; the IOSv router uses the same rule.

ᵃ FortiGate-local tables of 1.0.12 (`switch_read` without `managed_switch`): read-only CLI captures of 2026-11-18 from a FortiGate 60F (FortiOS 7.6.8 build3744, without BGP or OSPF) and a FortiGate 80F HA primary (FortiOS 8.0.2 build0251) are replayed by the tests. `bgp_peer` returned three established iBGP peers with prefix counts on the 80F (IPv4 and IPv6 summaries) and an empty table on the 60F. `ospf_neighbor` was empty on both, so the populated layout comes from the vendor documentation. `lag` and `interface_errors` read one enrolled aggregate or interface (`interface` is required): the FortiLink aggregate with its members on both, and zero error, drop and CRC counters of `wan1`; nonzero counters are a mutation of the real capture. `stp_port` (`get system stp list`) and `port_vlan` (`show system virtual-switch` with `get system interface`) cover the local hardware switch only: its ports were down and no VLAN was set on it, so an active STP port and a VLAN of a virtual switch come from the vendor documentation. Ports of a managed FortiSwitch are in the next row. The development build from source 4093a8c3 matched both CLI reads on 2026-11-27. The 60F had one designated forwarding port and four down ports. The 80F had three down ports. Both OSPF neighbor and local bridge FDB reads were empty, so populated results remain unverified live.

ᵇ IOS XE switch image: IOL-L2 XE 17.18.2 outputs captured on 2026-11-19 (MAC table scoped by address, port and VLAN, privileged EXEC) and on 2026-11-20 (`show spanning-tree`, read-only account) are replayed by the tests, the scoped `mac_entry` reads through `switch_read` and the spanning-tree output through the same `stp_tree` parser in the port triage. On 2026-11-27, an unscoped read through Helper returned the IOL-L2 XE forwarding table. A fresh read-only CLI capture replay matched all 17 entries by MAC, port and VLAN. A later read verified an active LACP channel with two bundled members on the switch.

ᶜ ExtremeXOS `stp_port` reads `show stpd s0 ports` (the default domain `s0`; another enrolled domain through `stp_domain_ports`). Captures of 2026-11-08 and 2026-11-09 (X440G2-12p-10G4 33.7.1.6, EXOS-VM 33.6.1.14) and the 1.0.12 port captures of physical 33.7.1.6-patch1-11 switches and EXOS-VM 33.6.1.14, replayed through `switch_read`, include forwarding and disabled ports. Starting with 1.0.14, `ospf_neighbor` uses `ospf_neighbors` for IPv4 and `ospfv3_neighbors` for `address_family: ipv6`. `bgp_peer` uses `bgp_summary` for IPv4 peer addresses. On 2026-11-25, an administrator account captured full adjacencies for both OSPF versions and established IPv4 BGP peers on EXOS-VM 33.6.1.14. Tests replay those captures through `switch_read`. X435 and X440-G2 remain unverified for these routing tables. The normalized reads use the CLI session routing context. The measured states were OSPF Full and BGP Established and Idle. Other accepted states and AS number forms are covered by parser tests. OSPFv3 has no neighbor count footer in the observed format. The BGP table reports the IPv4 address family and the count of excluded IPv6 peers when present.

ᵈ Common Junos VLAN, MAC and STP queries require explicit model-matched enrollment. Vendor examples cover selected EX4200 and MX layouts. The complete EX MAC path and SRX240 have synthetic coverage. Port VLAN is available through the ELS profile.

IOS / IOS XE IPv4 route lookups use the authorized whole routing table as a fallback when the direct lookup is empty.

**Fabric Engine Admin qualification.** Virtual 9.3.1.0 evidence is recorded for individual Admin dispatch workflows, separate startup save and both restore workflows. See the Fabric Engine section in Verified support for scope and limits.

**FortiADC Admin qualification.** FortiADC-KVM 7.6.7 build0676 evidence is recorded for live Admin writes with independent readback and their return for the DNS, NTP, syslog, static route, interface, SNMPv3 user, health check, pool and virtual-server rollout profiles on a standalone virtual instance. Physical FortiADC has no live Admin verification.

**Fabric Engine Helper and Auditor.** Virtual 9.3.1.0 evidence covers Helper identity and IS-IS adjacency reads and Auditor SSH collection and evaluation.

**Auditor SSH and certificate evidence.** The recorded scope includes EXOS collection with a restricted account and, through a temporary adapter, with a second account permitted to read the configuration, restricted and delegated FortiOS collection, and the FortiADC HTTPS certificate projection used for rule replay.

**FortiADC CLI evidence.** Standalone FortiADC-KVM 7.6.7 build0676 captures cover source-selected diagnostics, IPv6 neighbors, administrator terminals, an empty traffic-group detail response and refused interface description and scheduler commands.

**Virtual Cisco, EOS, EXOS and Junos reads.** Native captures record the measured filesystem privilege results, local authentication fallback with an unavailable RADIUS server and fixed or standalone chassis responses.

**FortiOS and Junos Admin evidence.** The FortiOS clock-step measurement covers the native scheduler response. Virtual Junos Admin evidence covers a confirmed standalone reboot and a RADIUS target create and undo.

**Fortinet and ExtremeXOS operational evidence.** The FortiOS captures establish the scope of CLI and REST reads and a confirmed managed-switch PoE cycle. ExtremeXOS native maintenance captures and replay cover the boot reads and reboot dialog.

**Operational qualifications**

| Platform and firmware | Helper tool | NetOps source | Date | Evidence | Scope and limits |
|---|---|---|---|---|---|
| FortiGate 60F 7.6.8 build3744, FortiSwitch 108E series 7.4.9 build0946 | `history_capture` | `4093a8c3` | 2026-11-27 | live | Stored 11 FortiGate interface rows, 5 ARP rows, 1 local LLDP row and 14 detected devices. The managed switch supplied 11 port, 5 MAC and 2 LLDP rows. The scoped DHCP list was empty. |
| FortiGate 80F 8.0.2 build0251, FortiSwitch 224E-POE 8.0.1 build0069 | `history_capture` | `4093a8c3` | 2026-11-27 | live | Stored 11 FortiGate interface rows, 24 ARP rows, 2 local LLDP rows and 23 detected devices. Both managed switches supplied 29 port rows each and populated MAC and LLDP tables. DHCP capture was incomplete in this run. |
| FortiGate 80F 8.0.2 build0251 | `history_capture` (`dhcp_leases`) | `3b1b2992` | 2026-11-27 | live, replay | A scoped live capture stored one lease, matching the independent CLI count. Replay covers the wider Hostname and VCI columns. |
| FortiGate 60F 7.6.8 build3744, FortiGate 80F 8.0.2 build0251 | `config_backup` | `6a845b68` | 2026-11-27 | live | The Helper retained a private backup and read it back on each controller. Both were incomplete with account-rights-not-verified. Scope is limited to the FortiGate controllers. |
| FortiGate 60F 7.6.8 build3744, FortiSwitch 108E series 7.4.9 build0946 | `topology` | `4093a8c3` | 2026-11-27 | live | Live and stored-snapshot graphs each returned two nodes and three one-sided observations. The live graph reached its read budget. |
| FortiGate 80F 8.0.2 build0251, FortiSwitch 224E-POE 8.0.1 build0069 | `topology` | `4093a8c3` | 2026-11-27 | live | The live graph returned three nodes and fourteen edges, two confirmed. The snapshot graph returned fifteen edges. The live graph reached its read budget. FortiAP did not have a qualified topology node in this run. |
| FortiGate 60F 7.6.8 build3744, FortiSwitch 108E series 7.4.9 build0946 | `client_inventory` | `4093a8c3` | 2026-11-27 | live | The stored FortiGate and managed-switch snapshots produced 18 client records with partial source coverage. |
| FortiGate 80F 8.0.2 build0251, FortiSwitch 224E-POE 8.0.1 build0069 | `client_inventory` | `4093a8c3` | 2026-11-27 | live | The stored FortiGate and managed-switch snapshots produced 43 client records with partial source coverage. The Wi-Fi snapshot was collected in a separate call. |
| FortiGate 80F 8.0.2 build0251, FortiAP 231K 8.0.1 build0085 | `history_capture` | `4093a8c3` | 2026-11-27 | live | The pinned controller REST endpoint returned three Wi-Fi clients and all three were stored. |
| FortiGate 80F 8.0.2 build0251, FortiAP 231K 8.0.1 build0085 | `wifi_clients` | `4093a8c3` | 2026-11-27 | live | Three records matched a separate pinned controller REST GET. |
| FortiGate 80F 8.0.2 build0251, FortiAP 231K 8.0.1 build0085 | `ssh_read` (`wifi_ap_status`) | `3b1b2992` | 2026-11-27 | live | The live controller and independent CLI reads counted three APs: one connected and two disconnected. The parser reported 20 unparsed lines. |
| FortiGate 80F 8.0.2 build0251, FortiAP 231K 8.0.1 build0085 | `ssh_read` (`wifi_ap_status`) | `75283314` | 2026-11-27 | replay | Offline retest of the controller capture returned the same three APs with zero unparsed lines. |
| cEOSLab 4.36.1F-48405728.4361F | `network_overview` | `2d944e94f027eabfa8974102b6332c5ab051a61f` | 2026-11-27 | live | Version and interface reads succeeded. cEOS lacks physical environmental and PoE measurements. License evidence is unavailable. |
| cEOSLab 4.36.1F-48405728.4361F | `history_capture` | `2d944e94f027eabfa8974102b6332c5ab051a61f` | 2026-11-27 | live | Interface, MAC, IPv4 ARP, LLDP and LAG captured. IPv6 neighbor table empty. Port VLAN hit the composite read budget, and DHCP binding has no source on this platform. |
| cEOSLab 4.36.1F-48405728.4361F | `config_backup` | `2d944e94f027eabfa8974102b6332c5ab051a61f` | 2026-11-27 | live | Live read-only account requires privileged mode for the running configuration. No backup was retained. |
| cEOSLab 4.36.1F-48405728.4361F | `topology` | `2d944e94f027eabfa8974102b6332c5ab051a61f` | 2026-11-27 | live | Live and snapshot modes each reported 13 LLDP links to unresolved neighbors, matching the CLI count. The VLAN and redundancy evidence is incomplete. |
| cEOSLab 4.36.1F-48405728.4361F | `client_inventory` | `2d944e94f027eabfa8974102b6332c5ab051a61f` | 2026-11-27 | live | Nine distinct client MACs match the CLI FDB and ARP union, including two ARP-only observations. DHCP binding is unavailable. |
| cEOSLab 4.36.1F-48405728.4361F | `switch_read` / `bgp_peer` | `829a24076c8f4d9357a0b58073200dfa1277af39` | 2026-11-27 | live, replay | Before peering was configured, the default VRF reported BGP disabled. The read and history capture confirmed zero peers. |
| cEOSLab 4.36.1F-48405728.4361F | `history_capture` | `a5cf6efc4f19f8d5f384dae68df6fce99053a8f2` | 2026-11-27 | live | Targeted IPv4 BGP snapshot completed with one peer record. |
| cEOSLab 4.36.1F-48405728.4361F | `config_backup` | `e37b243940e1b6c9cb746887de0c7c26bd163944` | 2026-11-27 | live | Dedicated configuration-read account. Private archive retained and reopened. The adapter still reports overall configuration visibility as incomplete. |
| vJunos-switch 26.2R1.7 | `network_overview` | `2d944e94f027eabfa8974102b6332c5ab051a61f` | 2026-11-27 | live | Version and interface reads succeeded. No virtual-chassis subsystem or environmental readings. PoE and licenses were outside the enrolled read scope. |
| vJunos-switch 26.2R1.7 | `history_capture` | `2d944e94f027eabfa8974102b6332c5ab051a61f` | 2026-11-27 | live | Interface, MAC with VLAN join, IPv4 ARP, LLDP and port VLAN captured. LACP is not running. IPv6 neighbor and DHCP binding have no history source in this profile. |
| vJunos-switch 26.2R1.7 | `config_backup` | `2d944e94f027eabfa8974102b6332c5ab051a61f` | 2026-11-27 | live | No backup was retained under the read-only account. The configuration visibility check found eight access-denied lines. |
| vJunos-switch 26.2R1.7 | `topology` | `2d944e94f027eabfa8974102b6332c5ab051a61f` | 2026-11-27 | live | Live and snapshot modes each reported one LLDP link to an unresolved neighbor, matching the CLI count. LACP is not running, and virtual-chassis evidence is unavailable. |
| vJunos-switch 26.2R1.7 | `client_inventory` | `2d944e94f027eabfa8974102b6332c5ab051a61f` | 2026-11-27 | live | Nine distinct client MACs match the CLI FDB and ARP union, including two ARP-only observations. Ten FDB rows contain seven distinct MACs. LACP link classification is incomplete. |
| vJunos-switch 26.2R1.7 | `switch_read` / `bgp_peer` | `829a24076c8f4d9357a0b58073200dfa1277af39` | 2026-11-27 | live, replay | Before peering was configured, the CLI reported BGP was not running and its license was missing. The read and history capture confirmed zero peers. |
| vJunos-switch 26.2R1.7 | `history_capture` | `a5cf6efc4f19f8d5f384dae68df6fce99053a8f2` | 2026-11-27 | live | Targeted IPv4 BGP snapshot completed with one peer record. |
| vJunos-switch 26.2R1.7 | `config_backup` | `e37b243940e1b6c9cb746887de0c7c26bd163944` | 2026-11-27 | live | Dedicated configuration-read account. Private archive retained and reopened. The adapter still reports overall configuration visibility as incomplete. |
| cEOSLab 4.36.1F-48405728.4361F, vJunos-switch 26.2R1.7 | `topology` | `feb01d591dfef40ec5ad06a5c65043c342eb79c6` | 2026-11-27 | live | Joint selection returned 14 one-sided observations and 12 unresolved neighbors. Each switch advertised the other by name. The Junos numeric LLDP Port ID lacks a verified mapping to its interface name, so the graph did not confirm a link. |

Catalogue, triage, Wi-Fi, Auditor and Admin details are in the [support guide](docs/verified-support.md#helper-coverage-by-os-netops-108).
