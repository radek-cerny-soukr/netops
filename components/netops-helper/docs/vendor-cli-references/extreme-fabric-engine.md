# Extreme Fabric Engine (VOSS) CLI references

<a name="extreme-networks-fabric-engine"></a>

Verification date: 2026-12-02.

## Accepted reads

The catalogue profile is `fabric_engine`. The client accepts `voss` as an alias. Enroll the target's full SSH host public key and its fingerprint. Helper opens a pinned interactive ACLI session, verifies `SysDescr` before `enable`, and uses the enrolled account for the entire read. A fixed per-command filter or pager keystrokes leave the device's paging settings intact.

Some switches accept an SSH key only with an `ssh-rsa` (SHA-1) signature and otherwise refuse the login. A 7720-32C with 9.4.1.0 needed `legacy_ssh: "rsa-sha1"` for that device.

Use a `read-only` enrollment for operational reads. The Helper checks the local role in the current account's CLI view. When that account cannot read the boot flag, the result records the unknown security mode. Enhanced Secure Mode is limited to identity. An `admin-bounded` enrollment with `role_boundary: catalogue` permits scoped privileged reads, including those for boot choices, NTP and SSH state. It requires `config_access: [read]` for `snapshot` and `snapshot_vlan`. Snapshot access also requires a verified classic mode and a local `rw` or `rwa` role. See the [query catalogue](../query-catalog.md) for the available names and typed selectors.

Use `ssh_read` for the CLI views and configuration snapshots. Snapshot JSON Lines give the line number, command family, context path and arguments for typed records. Helper masks [secret values](../../../../docs/security/secret-classes.md) before parsing. In `standard` mode, `snapshot` and `snapshot_vlan` include comments and unparsed lines and report `normalized.coverage.redaction_version` as 2. In the default `strict` mode, Helper keeps only allowed records, can mask paths and arguments, and returns an empty `normalized.coverage` object.

The switch prints the sections `... APPLY CONFIGURATIONS` after the closing `end` of its configuration. Helper, Auditor and Admin read the redistribution commands there, such as `isis apply redistribute direct`, as part of the configuration. Any other command after `end` makes the configuration incomplete.

Use `switch_read` for normalized records and coverage. A selected VRF is checked against the printed VRF section. Remote fabric entries carry tunnel or B-MAC evidence. Converged links, remote C-MAC forwarding, virtual-IST peer state and physical sensor behavior require their own evidence.

In `standard` mode, masked SNMP and operational reads through `ssh_read` report `redaction_version` 2 in their coverage. Helper masks the SNMP community column, the v1/v2c security name of a notification target, SNMPv3 keys, password hashes and secret values in logged commands. The `strict` view can withhold additional text and coverage.

An empty operational table can be accepted when its recognized headings and required counts establish that there are no entries. Certain object queries also accept an explicit absence message for the selected object. A blank ACLI reply returns `incomplete` except for `optics_detail`, which returns `empty` for blank or timestamp-only replies. The virtual switch returned only an execution timestamp for this query when no module details were available. For `optics_basic`, `optics_temperature` and `optics_voltage`, a timestamp-only reply returns `unparsed` with incomplete coverage. Recognized table headings with no data rows and consistent counts yield `empty` with complete coverage. The [query catalog](../query-catalog.md#fabric_engine) records the evidence required for each empty result.

## Diagnostics

`triage_health`, `triage_port` and `triage_routing` read their queries in one ACLI session; see [Extreme triage](../tools.md#extreme-triage) for the queries, findings and limits. A read-only account cannot read the boot flags. The three diagnostics then list `security_mode_unverified` in `warnings`, name the security mode in `vantage.does_not_see` and keep the verdict. A switch in Enhanced Secure Mode or an account with another role is refused before the queries.

## Excluded operations

Helper excludes writes, arbitrary commands and raw configuration exports. Snapshot queries use the selected disclosure mode.

## Deferred verification and limits

On virtual 9.3.1.0 (FEGNS3.9.3.1.0.GA), Helper verified identity and IS-IS adjacency through the read-only account. Direct ACLI captures cover role checks and populated and empty virtual tables for replay. In 1.0.18, Helper ran all 97 catalogue queries live on physical 5320-48T-8XE and 4220-12P-4X with 9.3.3.0, including the PoE status of the twelve PoE ports of the 4220 (PoE is not applicable on the 5320); no live record covers transceiver DOM values. The eight health, port error and PoE queries added in 1.0.28 were captured through a read-only account on 9.3.3.0 (5320-48T-8XE and 4220-12P-4X) and are covered by replay tests. The three diagnostics ran live on virtual 9.3.1.0 on 2026-12-25, including the route to a loopback address that the other node announced through IS-IS, and on 9.3.3.0 (5320-48T-8XE and 4220-12P-4X). A route with a next hop was not verified live on 9.3.3.0. The documentation-derived fixtures are marked as such in the test provenance.

## Vendor documentation

- [Display Auto-sense configuration](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommon_displayautosenseconfiguration_clitask.shtml)
- [View BGP summary](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommonviewingasummaryof_bgpconfigurations.shtml)
- [View boot configuration file choices](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/changing_the_primary_or_secondary_boot_configuration_files.shtml)
- [Display boot flag status](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommondisplayingthebootconfigflagsstatus.shtml)
- [Display C-VLAN I-SID and forwarding information](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/displaying_c_vlan_i_sid_information.shtml)
- [View IP/VRF routing information](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommonviewingroutesinformationcli.shtml)
- [Display switched UNI service IDs](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommon_displaying_c_vlan_and_switched_uni_i_sid_information.shtml)
- [View LACP configuration and state](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/viewing_lacp_configuration_information.shtml)
- [Display learned LLDP neighbors](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommon_displayinglearnedlldpneighbors_cli.shtml)
- [View logs](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/viewing_logs.shtml)
- [View MLT port members](https://documentation.extremenetworks.com/VOSS%20v9.2%20User%20Guide/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/viewing_mlt_port_members.shtml)
- [View NTP statistics](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommonntpv4viewstatisticscli.shtml)
- [View DDI port information](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/viewing_ddi_port_information.shtml)
- [View OSPF neighbors](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/viewingospfneighborinformation.shtml)
- [Display PoE port status](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommondisplaypoeportstatus.shtml)
- [View port auto-negotiation fields](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/configuringautonegotiationadvertisementscli.shtml)
- [Use ACLI diagnostics and running configuration](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/using_cli_for_troubleshooting.shtml)
- [Fabric Engine login and access roles](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/system_logon.shtml)
- [SNMP host and configuration reference](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/configuring_an_snmp_host.shtml)
- [Read software release](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/verifying_the_software_release.shtml)
- [Display global SPBM parameters](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/displaying_global_spbm_parameters.shtml)
- [Display the Multicast FIB](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/displaying_the_ip_multicast_fib.shtml)
- [Verify Fabric Engine version](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/verifying_the_updates.shtml)
- [Read syslog host settings](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/configure_a_unix_system_log_and_syslog_host.shtml)
- [Display local user accounts](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommondisplayingmultipleuseraccountscli.shtml)
- [Virtual Inter-Switch Trunk](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommonvirtualinterswitchtrunkconcept_virtualist.shtml)
- [View VLAN port member status](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/viewing_vlan_port_member_status.shtml)
- [Display KHI performance information](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/displaying_khi_performance_information.shtml)
- [Display Fabric KHI resource scaling](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommon_displaykhiresourcescaling.shtml)
- [Display power supply status](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/displaypowerstatus_cli.shtml)
- [View fan information](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/viewfaninfo_cli.shtml)
- [Display global PoE configuration](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommondisplaypoemainconfiguration.shtml)
- [Display PoE port power measurement](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommondisplayingportpowermeasurement.shtml)
