Development notes for NetOps 1.0.16. Device and firmware qualification applies to the specific operations recorded in [verified support](../docs/verified-support.md).

## Changes in 1.0.16

- Helper extends operational reads and diagnostics on Cisco, Arista EOS, Junos, ExtremeXOS, FortiOS and FortiADC. `config_read` accepts scoped Cisco interface and VLAN selectors. `snmp_walk` reads supported IF-MIB and LLDP-MIB subtrees through an enrolled SNMPv3 authPriv endpoint. [Helper tools](../components/netops-helper/docs/tools.md)
- Admin adds scoped Cisco port, identity, routing, forwarding and maintenance operations. IOS XE supports reversible SNMP view and group changes with operational readback. Direct SNMP user key updates and group moves are refused. [Cisco Admin profiles](../docs/admin-configuration.md#cisco-access-port-authentication-management-and-snmpv3)
- Admin extends EOS identity, access, forwarding and timed restore, and adds scoped maintenance and configuration operations for FortiOS, FortiADC, ExtremeXOS, Junos and Ruckus Unleashed. `admin_submit` preserves an accepted request ID so clients can poll `admin_status` after disconnecting. [Admin configuration](../docs/admin-configuration.md)
- Auditor separates delegated access to stored results from permission to collect new FortiOS or Fabric Engine results. It records unavailable reads as evidence gaps and checks FortiADC certificate expiry through pinned management HTTPS. [Auditor tools](../components/netops-auditor/docs/tools.md)

### Extreme Networks Fabric Engine

- Helper adds 97 pinned ACLI query keys, including system identity, VLAN, forwarding and routing tables, and Fabric Connect adjacency. It also provides a redacted configuration snapshot. [Helper query catalog](../components/netops-helper/docs/query-catalog.md#fabric_engine)
- Auditor collects configuration through pinned ACLI and loads 24 rules covering management, security, services and Fabric Connect. Rules without the required evidence are reported as evaluation gaps. [Fabric Engine support](../docs/verified-support.md#fabric-engine)
- Admin adds enrollment, readiness, encrypted running and startup backups, guarded restore for a standalone VLAN, and a separately approved startup save. Guarded writes cover isolated VLAN creation and removal, sysName, SPBM LSDB traps and global IS-IS. Read-only local accounts and SHA/AES SNMPv3 users use explicit compensating removal. The reset safeguard does not remove these entries. Admin removes them through the explicit inverse or compensation. [Admin profiles](../docs/admin-configuration.md#fabric-engine)
- Paired vIST and SMLT plans use one approval hash, a reset safeguard on both peers, independent readback and paired undo. Qualification on virtual 9.3.1.0 observed vIST creation, peer IP changes and undo, and SMLT on a memberless MLT, with the vIST over a transit path through a third switch because it stayed `Down` over the direct inter-peer MLT. The vIST later fell to `Down` with unchanged configuration; Admin then refused the SMLT undo and the recorded inverse was applied manually through ACLI. In one measured timer expiry SSH remained unavailable after the timer expired and after a hypervisor reload, and the switch became reachable only after a separate cold start that loaded the unchanged startup configuration. Automatic rollback of configuration changes after timer expiry, SMLT forwarding and failover with member ports and a dual-homed client, and physical 9.3.3.0 remain unverified. [Fabric Engine qualification](../docs/verified-support.md#fabric-engine)

See the [changelog](../CHANGELOG.md#1016---2026-12-03) and the [MCP API declaration](acceptance/api-changes-1.0.15-1.0.16.json).

## Upgrade

After upgrading from 1.0.15 to 1.0.16, re-enroll each device outside EOS before its next Admin change. Matching EOS enrollments can carry over temporarily with role drift checks. Finish any open Admin operations before backing up the instance. Take a fresh preview for each change after the upgrade. [Admin enrollment](../docs/admin-configuration.md#enroll-the-device-and-verify-readiness)

## Known limitations

Cisco and EOS virtual qualification covers the measured platform and firmware combinations. Physical forwarding, hardware-only features and unmeasured maintenance paths have their own limits. [Compatibility boundaries](../docs/compatibility-boundaries.md)

Fabric Engine qualification covers virtual 9.3.1.0 only. Physical 9.3.3.0 has no live verification. Before letting a reset timer expire, keep an independent console and power control available. [Fabric Engine qualification](../docs/verified-support.md#fabric-engine)
