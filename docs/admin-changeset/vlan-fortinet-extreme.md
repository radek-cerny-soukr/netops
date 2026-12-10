# Isolated VLAN across FortiGate, FortiSwitch and Extreme Switch Engine (EXOS)

<a name="isolated-vlan-across-fortigate-fortiswitch-and-extremexos"></a>

A development build of NetOps 1.0.14 verified this isolated VLAN recipe and its return on a FortiGate-60F with FortiOS 7.6.8 build3744, a FortiSwitch 108E series switch and an X435-8P-4S with Switch Engine 33.7.1.6-patch1-11. See the [live acceptance](../verified-support.md#live-acceptance-of-admin-in-netops-1014).

Use a reserved segment on a lab FortiGate, a FortiLink-managed access switch and a Switch Engine switch. Phase F is an ordinary FortiOS profile batch, which needs the CLI-script safeguard: FortiOS 8.0.1 and later refuse it with `action_unsupported`. The recipe has two changesets and five ordinary approvals. It uses an isolated hypervisor client to check the final state.

## Before the first write

1. Identify both ends of the FortiSwitch-to-Switch Engine link and the Switch Engine-to-hypervisor link. Match them to the pinned inventory and confirm standalone L2 ports, separate FortiLink carriage and absence of aggregation, ISL and MLAG membership. Reserve the switches, hypervisor and cabling for the entire run and return.
2. Open new write and independent read sessions to the switches and hypervisor over management paths outside the changed segment. Confirm FortiLink and managed switch health from FortiGate and verify a recovery login over the same independent management path. Repeat after activating the FortiSwitch port, after each phase and before and after each return.
3. Inventory every VM, including powered-off VMs, and all VMkernel interfaces. Verify that the client switch has one lab uplink and zero VMkernel interfaces and that no other VM uses the test port groups. Create the dedicated tagged client port group and use a client with a single NIC. Set both startup and current connection to false. Record the independent physical disconnect point for the client branch.
4. Inspect both ends with the independent account. Use `show ports <client-port>,<uplink-port> vlan`, `show vlan` and `show elrp` on Switch Engine, and scoped `show switch-controller managed-switch <serial>`, `diagnose switch-controller switch-info trunk status <serial>` and FortiLink VLAN interface reads on FortiGate. Record the baseline and check the selected VLAN ID and name are free across the applicable tables on both sides, including the managed switch. Check free DHCP server ID, its range ID, address name and policy ID before previewing those objects. Treat an existing matching object as a collision.
5. Verify the chosen account and state directory, then run `admin_doctor` on both targets. Rotate an account only when separately approved, the credential store is writable and the Admin state directory has no account baseline for the switch. With a read-only store, prove the existing login and expected account baseline.
6. Record normalized active configuration hashes locally. Exclude only the documented volatile headers, store the hashes and keep any differences filtered for credentials. Confirm the Switch Engine prompt has no unsaved marker.

Each gate requires affirmative evidence. Stop before preview or before write, identify the affected step and object, and record the reason. Use the Admin reason code when available. An unreadable or missing effective state is `state_unreadable`. A protected or infrastructural port is `port_protected`. A VLAN collision is `vlan_in_use`. A missing FortiLink VLAN for a port update is `fortiswitch_vlan_invalid`. External reservation, cabling and management evidence is checked by the operator at the phase boundary.

## Apply

Use fresh IDs of the form `<scenario>-<YYYYMMDDHHMM>-<n>`. For each ordinary operation use `admin_preview`, obtain approval and pass its `plan_sha256` to `admin_apply`. For each changeset use the separate preview and apply described in the Admin changesets guide. A failed, unverified, blocked, unsaved or notification-pending result stops the recipe.

| Phase | Approved request | Required state after the phase |
| --- | --- | --- |
| Activate | `switch-controller managed-switch/ports` update `<serial>:<port>`, set `status up` and name the exact port key as `endpoint_impact` for the return from the active state | FortiSwitch port up, native VLAN and original allowed and untagged lists unchanged, inclusive allowed mode disabled. Read LLDP and require a single non-infrastructure port row. Preview a port description change with explicit endpoint impact as a read-only probe. |
| A1 | Changeset A, FortiGate `system interface` create `<segment>` in root, `interface <fortilink>`, selected `vlanid`, static `ip <gateway-and-mask>` and `allowaccess ping` | Only FortiGate holds the VLAN. |
| A2 | Changeset A, Extreme Switch Engine (EXOS) `vlan` create `<segment>`, with `tag <vid>` and `tagged-ports ["<uplink-port>"]` | Switch Engine uplink has only the new tagged VLAN. Client port retains just the untagged isolation VLAN and its ELRP. |
| D1 | `system dhcp server` create `<dhcp-id>` with `status disable`, `interface <segment>`, `default-gateway <gateway>` and `netmask <mask>` | Disabled server, no ranges. |
| D2 | `system dhcp server/ip-range` create `<dhcp-id>:<range-id>` with `start-ip` and `end-ip` | One range, server disabled. |
| D3 | Update the server to `status enable`, with `endpoint_impact <dhcp-id>` | One range, server enabled. |
| F | Ordinary `batch`. Create the `firewall address` subnet object, then create the enabled deny policy with `endpoint_impact <policy-id>`, matching the segment and its subnet to the approved egress, all destination addresses, all services and schedule `always`, logging all traffic. | Verified policy identity and position. |
| B1 | Changeset B, update `switch-controller managed-switch/ports` key `<serial>:<port>`, set complete `allowed-vlans` to the original list plus `<segment>`. Set `endpoint_impact` to the same port key. | FortiSwitch carries the new VLAN tagged. Native, existing lists and inclusive allowed mode are unchanged. The VLAN resolves to the chosen VID on the same FortiLink in root. |
| B2 | Changeset B, Switch Engine `vlan` update `<segment>` with `tagged-ports ["<client-port>","<uplink-port>"]` | Client port retains its isolation VLAN untagged with ELRP, plus the new tag. Uplink remains tagged only. |

Before activation the FortiSwitch port must be down, the Switch Engine uplink must have no VLAN and the client port must carry only the isolation VLAN untagged. Keep the client disconnected through activation, A, D1–D3, F and B. Require all of A to be clean before D1, each ordinary operation to be clean before the next one and A plus D1–D3 and F to be clean before B. Compare both ends with the corresponding phase state before approving each dependent phase. Reject a plan or inverse that resets either Switch Engine port to the default VLAN or alters its untagged membership.

Before B1 and again before connecting the client, review effective forward and local-in rules in root, including order, zones, routes to every relevant egress and other FortiGate addresses. Prove that the segment can use only DHCP and ping to the gateway and that IPv6 is disabled on it. Stop on incomplete proof. After B2, attach the client temporarily. Check the expected lease, gateway ping, negative pings to the management address and the approved egress gateway, and absence of corresponding sessions with `diagnose sys session list`. Disconnect the client and confirm the NIC state.

## Return

After STOP, record the last verified state and disconnect the client. Before any return obtain positive hypervisor evidence that the client NIC is disconnected. If necessary, isolate the client branch at the recorded physical disconnect point under operator direction. A separately approved manual FortiSwitch shutdown invalidates any old preview. Re-read both sides and check which inverses still apply.

On operator instruction, approve one shared undo for B, then ordinary undo for F, D3, D2 and D1, then one shared undo for A, then ordinary undo for activation. Shared undo uses `changeset_undo_sha256` and ordinary undo uses `plan_sha256`. Require `reverted` for changeset undo and clean `confirmed` for ordinary undo. Inspect `manual_steps`, management access and both-side readback before proceeding. In a partial run, skip only phases whose lack of writes or completed return is evidenced.

Confirm the original port membership and ELRP, FortiSwitch port down, absent VLAN and dependent objects, unchanged normalized configuration hashes, each Switch Engine `configuration_saved` step, and a prompt without the unsaved marker. Return only the hypervisor resources created or changed by this run and re-inventory all VMs, VMkernel interfaces and uplinks.
