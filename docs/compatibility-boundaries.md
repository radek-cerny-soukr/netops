# Compatibility boundaries

NetOps 1.0.13 applies nine compatibility boundaries.

## Catalogue and parser coverage

1. **Catalogue scope.** Each entry defines a bounded operation. Enrollment controls which targets, commands and parameters are available.
2. **Parser and schema inputs.** Fixtures establish the specific input shapes they exercise. Exact schema bindings retain their model and firmware requirements.

## Synthetic and software-image coverage

3. **Synthetic evidence.** A fake transport or a synthetic fixture exercises the case it was built for. Replay uses an earlier device capture.
4. **Software images.** A virtual image can establish protocol and configuration behavior. Physical forwarding, ASICs, PoE, optics and convergence require their own measurements.

## Read and change boundaries

5. **Account privilege.** Device permissions control visibility and writes. An administrator-bounded collector or role still has the privilege of its enrolled device account.
6. **Change proof.** Admin checks the approved plan, takes a lock and journals the operation. Configuration changes require prediction, readback and proof of return where applicable. Scoped operational clears are irreversible.

## Deployment verification

7. **Timing and recovery.** Safeguard timers follow the device's semantics. Host monotonic time bounds elapsed time within one boot. Incomplete evidence leaves the outcome unverified.
8. **Deployment verification.** Qualify the model, operation, credential permissions, egress scope and safeguard in the environment where they will be used. Unsupported or unspecified paths remain unsupported or unspecified.

## Firmware support warnings

<a id="firmware-support-status"></a>Starting in NetOps 1.0.17, a live result reports `firmware_untested` in `warnings[].code` when the observed firmware is outside the [verified list](verified-support.md). It reports `firmware_version_unknown` when a read of firmware identity yields no usable version. The identity can come from an identity command, a configuration header or a REST response that carries version fields. Each result includes at most one firmware warning per target. Admin preview and remote doctor include these warnings when applicable. Cached reads, offline audits and local doctor have no firmware warnings, and NetOps does not open a new connection to read firmware. Linux hosts have no firmware version and carry no firmware warning. Admin reports their OS release in `firmware_support` and in the top-level `firmware` field of enrollment and remote doctor.

The warning names the `model` when the identity read gives one. Extreme Switch Engine (EXOS) `show version` names no model; from 1.0.18 the Switch Engine warning takes it from `System Type` of `show switch` when the same result read that command (every Admin operation, Helper `version`, `switch` and `config_read`, Auditor collection). Other Helper catalogue reads of Switch Engine read only `show version` and keep `model: null`. The `firmware_support` of a Switch Engine Admin preview and of the MCP reply of its confirmed apply or undo names the same model; the plan and its `plan_sha256` do not contain it. A refused Switch Engine preview (for example `clear_no_entry`, `exos_link_scope` or `port_protected`) has `firmware_support` too when it read the model before the refusal: the support of the requested table (of the clear operation for a clear) with that model. A refusal before the switch was read has no `firmware_support`.

9. **Untested versions.** Helper operations that report `firmware_support` can continue on an identified device with status `untested`. NetOps 1.0.14 through 1.0.18 also ran Admin profiles and functions without a live verification and reported profile qualification via `firmware_support`. From 1.0.19, `admin_gate` `enforce` (the default) refuses a gated Admin operation whose `firmware_support` is `unknown`, or `untested` without an operator acceptance of the exact observed build, with `firmware_not_verified`; in `warn` it runs as before ([Security modes](security/security-modes.md)); the verified scope is documented in [verified support](verified-support.md#verified-scope-and-responsibility-in-netops-1014) and using Admin outside it is the responsibility of the user. Permissions, safety checks and technical refusals still apply. If the required identity cannot be read, the operation can still be refused. The FortiADC Auditor evaluates a FortiADC model, version or build outside the tested identity like the tested one, and no finding reports the identity (NetOps 1.0.14 removed the informational rule `fortiadc.scope.untested-version` of 1.0.12 and 1.0.13); missing identity metadata or another product is reported by `fortiadc.scope.unsupported-version` and prevents evaluation of the other rules. See [verified support](verified-support.md#live-verification-of-netops-1012). Firmware warnings are advisory and appear in the tool result outside Admin plans and their approval hashes.

## Approved limitations of 1.0.5

These historical measurements use the NetOps 1.0.5 rule catalogue and release path.

- **Switch Engine `$(` in an inverse command (Admin).** Switch Engine 33.7.1.6-patch1-11 on X440-G2 rewrites `$(x)` to `$x` when the UPM safeguard runs, with or without a backslash, so escaping does not stop it. Admin therefore refuses on Switch Engine every plan whose inverse command contains `$(` before the first write. Measured on that X440-G2 build: `$5`, `$x`, `${x}` and parentheses were restored literally, direct CLI writes keep `$(` literally.
- **FortiOS administrator rules under a read-only collector (Auditor).** On FortiOS a read-only account sees only itself in `system admin`. `fortios.mgmt.default-admin-account` and `fortios.mgmt.admin-no-trusthost` therefore stay `not-evaluated` with `admin-visibility-unproven` and `auditor run` ends with exit code 3; the complete evaluation needs a collector account with the `super_admin` profile (see [Account model](account-model.md)). Measured by `tests/test_rule_sections.py` (`test_an_admin_list_without_a_super_admin_is_not_evaluated`, `test_a_run_over_a_read_only_view_is_incomplete`), which run the rules on a snapshot without a `super_admin` administrator.
- **FortiADC Auditor coverage.** The FortiADC catalog has eight configuration rules and one live certificate expiry rule. Certificate validity is available through the pinned management HTTPS API, as measured on virtual FortiADC-KVM 7.6.7 build 0676. Physical appliance coverage is unverified. [FortiADC certificate rule](../components/netops-auditor/docs/tools.md#fortiadc-snapshots)
- **FortiADC configuration measurements.** NetOps 1.0.12 and 1.0.13 had a ninth, informational rule `fortiadc.scope.untested-version`; NetOps 1.0.14 removed it, so a FortiADC model, version or build outside the tested identity (FortiADC-KVM 7.6.7 build 0676) is evaluated like the tested one and no finding reports it. The measurements below ran before that rule existed and refer to the same 8 rules. On the measured FortiADC-KVM 7.6.7 build0676, `show` evaluated 2 of 8 rules and left `visibility:access-profile-unverified` actionable gaps, so exits 3. The measured `full` export evaluated 6 of 8: `fortiadc.tls.factory-certificate` stays `factory-provenance-unproven`, an inherent gap that no export can close, and `fortiadc.mgmt.plaintext-admin-access` has `visibility:networking`, which follows from the access profile of the collector account. Every visibility gap is actionable, so on the measured device `auditor run` exits 3 until the collector has the `read` right for `networking` (and for the other areas); with a complete read-only profile only the factory certificate remains and the run exits 0 (covered by `tests/v1/test_fortiadc_profile_coverage.py`, which uses the helper fixture with `read` on all areas and a synthetic snapshot). Both reports retain `evaluation_complete: false` and list gaps in `coverage`, so zero findings does not establish complete coverage. Other required gaps, including identity and export visibility, exit 3. The original rule statuses were measured on 1 November 2026; exit behavior follows their classification. On 9 November 2026 the export with defaults of the same device read by a system administrator (`is-system-admin yes`, enrolled as `admin-bounded`) evaluated 7 of 8 rules: the only gap was the inherent `factory-provenance-unproven` and `auditor run` exited 0 in JSON, SARIF and text; the `show` export of that account exited 3 with `default-undocumented` gaps. The joined pages of both exports had exactly the declared size and SHA-256 (220,487 and 16,576 bytes).
- **Upgrade audit record.** (a) After an interrupted converting start the record carries the time of the completing start, not of the conversion. (b) A stop between writing the record and removing `gateway/upgrade-pending.json` can produce a duplicate record with `"resumed": true`. (c) With syslog audit the record exists only at the receiver, not in `audit export`. Case (a) is covered by `test_interrupted_converting_start_is_recorded_by_next_start` (`tests/v1/test_upgrade_previous_release.py`: the converting start is killed before its record, the next start writes it with `"resumed": true`). Case (b) follows from the documented order of operations (record first, removal of the file after it) and is not covered by a test. Case (c) follows from `audit export` holding only records not yet delivered. Details in the [quickstart](quickstart-1.0.md).

## FortiADC compatibility in 1.0.16

- **Diagnostic coverage.** Source-selected ping and traceroute, IPv6 Neighbor Discovery and administrator SSH terminals were verified on standalone FortiADC-KVM 7.6.7 build 0676. Physical appliances remain unverified. The administrator-session read covers SSH terminals. [Helper measurements](../components/netops-helper/docs/vendor-cli-references/fortinet-fortiadc.md#operational-reads-in-1016)
- **Traffic-group floating IPs.** `get system traffic-group-status detail` returned empty on standalone FortiADC-KVM 7.6.7 build 0676. Helper's detail parser uses the vendor example for populated results. A live Active-Active-VRRP pair requires two licensed nodes. Verification covers the virtual standalone lab and fixtures. Physical verification is pending. [FortiADC traffic-group reference](https://docs.fortinet.com/document/fortiadc/7.6.7/cli-reference/593476/get-system-traffic-group-status)

- **Interface descriptions.** FortiADC-KVM 7.6.7 build 0676 rejects `set alias` and `set description` in `config system interface` with CLI error `-284`. The Admin profile manages interface status and access services. Physical verification is pending. [FortiADC Admin profiles](admin-configuration.md#health-checks-pool-rollout-and-management-configuration)

- **On-device timed rollback.** Standalone FortiADC-KVM 7.6.7 build 0676 refused the six automation and scheduler reads tested for timed rollback. Admin can compensate during the operation or through recovery when the management path is available. An on-device timer remains unverified. [FortiADC timed rollback measurements](verified-support.md#adc-c16)
- **Hardware sensors.** FortiADC-KVM provides no physical-appliance sensor evidence. Temperature, fan and power-supply readings require a physical FortiADC model with those sensors. Physical sensor coverage remains unverified.

## Known limitations

- 1.0 starts from a clean installation; it does not upgrade or migrate 0.x installations or data.
- NetOps runs as one instance in one container (`compose.yaml` defines the single service `netops`). There is no high-availability or clustering mode and no state shared between instances, and there is no graphical user interface: access is through MCP clients and the operator commands.
- On FortiOS the Auditor collects with a `super_admin` administrator, which can also write; restrict it with `trusthost`. A read-only profile hides other accounts' entries without saying so. See [account model](account-model.md#auditor).
- Each role reads its device credentials only from its own private vault, a single JSON document (see [Core vault](../components/netops-core/docs/vault.md)); the same device login can be enrolled in several roles, and NetOps does not compare them ([account model](account-model.md)).
- The roles are isolated as processes and files inside one container, not against the host administrator or the container runtime.
- Authenticated requests over 64 KiB or with uncertain framing can wait up to 10 seconds for their group (owner or delegated callers) before the slot check. A timeout or lack of an eligible slot returns HTTP 503 `server_busy`. The read token and Auditor delegations share eight of 16 operation slots. At the 256-connection limit even an owner may be unable to connect. See [Gateway limits](architecture-1.0.md#gateway-limits).
- The request body has a 60-second receipt deadline and a 10-second idle limit. Since 1.0.3 the gateway has a separate 60-second deadline for the whole buffered, audited MCP response send sequence, not for each chunk. This does not bound execution time or prove that the client application read the response. During body delivery a receive watcher also detects ASGI disconnect events. An observed disconnect, timeout, cancellation, receive-channel or send-channel failure attempts an interruption record when the audit is writable, and the operation slot is released. A small buffered send or a close after the monitored phase may go unobserved; inspect `audit pending` before repeating an operation. See the [1.0.3 response-delivery notes](../release/notes-1.0.3.md#response-delivery).
- An incomplete local audit write blocks further operations until `netops audit recover` runs while the instance is stopped. A full syslog queue blocks new operations, and an interrupted send can deliver records to the receiver more than once.
- Syslog records remain bounded at 8 MiB and use numbered 1024-byte parts with a persistent record ID and whole SHA256. Messages are at most 1618 bytes including their header. Configure a dedicated receiver archive filtered by RFC5424 APP-NAME `netops`, preserving exact MSG+LF, before the first start. Offline `audit reassemble --record-id` freezes the first complete SHA-valid set in archive order: later conflicts or invalid rows preserve its bytes and produce typed warnings/exit 3; earlier validation or input-read errors give exit 2 without record output. Keep older 1.0 full-record archives separately. Native default-limit storage checks verified rsyslog 8.2504 and 8.2512 with gtls and ossl and syslog-ng 4.12 on arm64 and amd64, each receiver running in a container.
- There is no supported provisioning path for the schema registry/library files of Helper `schema_read`, the extra input files of Auditor `--suppressions`, `merge-sarif` and `schema-check`, or file-based Admin offline and schema workflows.
- `ftp_list` is refused before any device contact, and no configuration enables it. Its engine checks the requested path against the target's `sftp_roots` only lexically, as a canonical absolute path equal to a root or below it; unlike `sftp_stat`, it does not let the server resolve the path, so a symbolic link below a root that leads out of it would not be refused.
- Helper `extender_firmware` and `extender_modem_status` with modem ID 1 were measured live on two FortiExtender 101F 8.0.1 build058 through a FortiGate 80F 8.0.3 build0253 (from NetOps 1.0.21); other FortiExtender models, the second modem of a dual-modem unit and other FortiOS builds have automated coverage only. Catalyst 9800, SRX diagnostics and the physical PoE or DOM cases identified in the support matrix have automated coverage only. FortiGate optics are not part of 1.0.13. The matrix lists the measured hardware and software-image scope.
- FortiOS optical and sensor reads have no live positive result for a populated SFP module. `switch_module_dom` and `local_transceivers` were verified live only on empty slots (FortiSwitch 224E-POE 8.0.1, FortiGate 80F 8.0.2); the module temperature and optical power are covered by vendor-format replays. `switch_poe_unit_temperature` has no live positive unit temperature: the positive value is covered only by a replay of a vendor-format output of a 108E-POE, the live 224E-POE does not print the line, and its board sensors come from `fortiswitch_overview`. `wifi_client_signal` was verified live only for a station that was not associated. The learned MAC addresses per port of the FortiGate hardware switch have no qualified CLI source on the 60F (7.6.8) or 80F (8.0.2): the kernel bridge table of the hardware switch is empty, and the NPU diagnostics list ports without a forwarding table. Helper therefore offers no such read.
- The process-profile acceptance check samples at a nominal 50 ms interval and can miss short-lived processes; see the [1.0.1 release notes](../release/notes-1.0.1.md) for the exact attribution rule.

## Disclaimer

NetOps is open-source software provided **"as is", without warranty of any kind**, as stated in the [MIT license](../LICENSE). You use it entirely **at your own risk**. The author currently has no plans to offer a commercial NetOps product or paid support. The MIT license permits commercial use, forks and redistribution.

- **No liability.** The [MIT license](../LICENSE) disclaims liability for the software's authors or copyright holders for claims, damages or other liability arising from the software or its use, including changes that the Admin role makes to network devices.
- **No obligation to support or fix.** There is no service-level agreement and no commitment to provide support, answer questions, fix defects or security issues, publish updates or keep the project maintained. Any fix or release is voluntary and may never happen.
- **Your responsibility.** Before any production use, you are responsible for evaluating NetOps in your environment, verifying device accounts and permissions, keeping configuration backups, testing changes, and following your organization's policies and applicable law.
- **Not a vendor product.** NetOps is not a product of Fortinet, Extreme Networks, Cisco, Arista, Juniper, Ruckus or any other vendor whose devices or software it supports, nor of the vendors of the MCP clients and models named in this documentation. These vendors bear no responsibility for defects or errors in NetOps or for its effects on their devices, and they provide no support for it. Product and company names are trademarks of their respective owners and are used only to describe compatibility.
- **No certification.** Published tests, qualification results and supported-platform lists describe their documented scope and observations. They are not a guarantee, certification or fitness-for-purpose statement for your deployment.
- **Forks and redistributions.** Anyone may fork or redistribute NetOps under the MIT license, including commercially. Such versions are not provided, endorsed or supported by the author, and they create no obligation on the author's part toward their users.


### Switch hardware-specific observations

Helper replays selected vendor formats for Switch Engine stack, EOS modular supervisor,
and Junos redundancy reads. For Junos non-ELS tables, coverage varies by source.
Vendor samples cover EX4200 VLANs, MX bridge-domain and MAC rows, and selected
STP rows. SRX240 and the complete EX MAC path have synthetic coverage. The
published EX MAC excerpt exercises incomplete coverage. Physical verification
is pending. See the [Helper source and enrollment requirements](../components/netops-helper/docs/tools.md#non-els-junos-switch-tables).

Zyxel GS1900 V2.80 offers only MD5 and SHA authentication for SNMPv3 users.
Helper requires SHA-256 authentication with AES privacy and has no fallback to
weaker authentication. This firmware is unsupported for Helper SNMPv3 reads,
including port, PVID/VLAN, MAC, LLDP, and PoE observations.
See the [GS1900 V2.80 user guide](https://download.zyxel.com/GS1900-48/user_guide/GS1900-48_V2.80_Ed1.pdf#page=227).

### Virtual Cisco Admin measurements

- IOSvL2 in GNS3 kept the one-minute configuration revert timer active and
  the probe description present for five minutes after the write. A manual
  return restored the starting configuration. Admin requires evidence of
  automatic return to enroll the device. When it verifies a forced return,
  it reports `revert_timer_forced` and blocks subsequent writes.
- On the routed IOL XE 17.18.2 image, the tested Ethernet interface rejected
  user-settable link MTU. It accepted a scoped `ip mtu` setting and restored
  the original value after the probe. The routed link profile's `mtu` field
  controls link MTU.
- The routed IOL XE 17.18.2 image rejects the IOS XE `monitor capture` query.
  Embedded Packet Capture requires hardware or an image that provides the CLI.
- IOSv 15.9(3)M12 has a 90-second enrollment verification reserve after the
  programmed timer duration. This covers the measured delay of reading the
  restored configuration and checking that the timer is absent.

<a name="extreme-networks-fabric-engine"></a>

## Extreme Fabric Engine (VOSS)

Virtual 9.3.1.0 qualification covers a guarded change and restore for one
standalone VLAN, independent verification, timer cancellation, separate
startup save and loading a staged configuration at virtual cold start.
Live Admin dispatch also covers sysName, SPBM LSDB traps and global IS-IS.
Local accounts and SNMPv3 users are outside the configuration archive and
hashes. Both unsaved entries remained listed after timer expiry and reboot.
Admin compensates account failures by removing the scoped entry and verifying
its absence. Paired vIST and SMLT qualification covers the virtual control
plane and uses a memberless MLT for SMLT.
On a physical 5320-48T-8XE and a physical 4220-12P-4X with 9.3.3.0 the
guarded change, save, undo and timer cancellation of one isolated VLAN ran live. Other physical models,
SMLT forwarding and failover with member ports and a dual-homed client, and
automatic rollback of configuration changes after timer expiry remain
unverified. In one measured timer expiry the switch stayed
unreachable over SSH until a separate cold start. Auxiliary files have separate
recovery procedures.
[Fabric Engine qualification](verified-support.md#fabric-engine)
