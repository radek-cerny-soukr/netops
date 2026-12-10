# Tagged VLAN on four isolated trunks: Extreme Switch Engine (EXOS), IOS XE, EOS and Junos

<a name="tagged-vlan-on-four-isolated-trunks-extremexos-ios-xe-eos-and-junos"></a>

A development build of NetOps 1.0.14 verified this four-switch tagged-VLAN changeset and its reverse-order undo on EXOS-VM 33.6.1.14, IOL-L2 XE 17.18.2, cEOSLab 4.36.1F and vJunos-switch 26.2R1.7. See the [live acceptance](../verified-support.md#live-acceptance-of-admin-in-netops-1014).

One changeset adds one new tagged VLAN to one prepared, isolated trunk port on each of four lab switches. Each step adds only the new tag. The native VLAN, PVID, mode and existing members stay unchanged. The changeset has four steps and one shared return.

## Before the first write

1. Use only ports reserved for this recipe. Confirm from the lab topology and from each device that the port has no peer, the link is down, and the port is a standalone L2 port, not part of LAG, AE, port-channel, MLAG, ISC or peer link. Open a new management session to each switch over a path outside these ports and VLANs. Reserve all four switches and their cabling for the run and its return.
2. Read the whole local VLAN table on each switch. The selected VID and name must be free. An existing object with the same VID or name, including an identical one, is a collision. A reserved or unsupported VID, a missing port or an effective state that differs from the baseline table stops the recipe.
3. Read the effective trunk state. Accept only an explicit membership of the expected existing VLAN. `all`, other VLAN IDs and inherited membership stop the recipe. Record the native VLAN, its tagging and any untagged membership.
4. Run `admin_doctor` for every switch. Record the normalization sources of the active configuration hashes before the first preview.

Admin refuses before any write when it detects one of these cases. A used VID or name is `vlan_in_use`. A protected port is `port_protected`. A port carrying the management VLAN is `port_management_vlan`. An active port without the endpoint impact is `endpoint_impact_required`. A trunk state that changed after approval is `plan_changed`. An unreadable switch is `state_unreadable` or the platform read code. External identity, reservation and management evidence is checked by the operator.

| Step | Platform | Baseline of the port | Request (lists are complete) |
| --- | --- | --- | --- |
| 1 | Extreme Switch Engine (EXOS) | Only the existing VLAN tagged, no untagged VLAN | `vlan` create `<name>`: `tag <vid>`, `tagged-ports ["<port>"]` |
| 2 | IOS XE, VTP Transparent | Static dot1q trunk, explicit allowed `<existing>`, native 1 | `batch`: `vlan` create `<vid>` with `name <name>`, then `vlan-membership` update `<port>` with `allowed-vlans "<existing>,<vid>"` and `endpoint_impact <port>` |
| 3 | EOS | Static trunk, explicit allowed `<existing>`, native 1 | `batch`: `vlan` create `<vid>` with `name <name>`, then `vlan-membership` update `<port>` with `allowed-vlans "<existing>,<vid>"` and `endpoint_impact <port>` |
| 4 | Junos | Trunk unit with only the explicit member `<existing-name>`, no native and no voice VLAN | `batch`: `vlan` create `<vid>` with `name <name>`, then `vlan-membership` update `<port>` with `trunk-vlans ["<existing-name>","<name>"]` |

## Apply

Use a new ID of the form `<scenario>-<YYYYMMDDHHMM>-<n>`. Preview the changeset, review the predicted state of every step and approve `changeset_sha256`. Apply with that hash. Each batch creates the VLAN before it extends the membership.

After apply, compare the predicted state with the configuration readback on every switch. Normalize the documented port alias, VLAN name to VID mapping and list order, including IOS XE and EOS ranges. Only the new tagged VLAN may be added. Record the save result of every step separately from the active configuration hashes. On Switch Engine, also confirm a prompt without the unsaved marker.

A result other than a clean `confirmed` stops the run. Record the stopped step, its operation ID and reason code, and write nothing more without an instruction.

## Return

On instruction, open the undo preview for the same ID and approve `changeset_undo_sha256`. The return runs in reverse order. Inside each batch it first restores the member list and then deletes the VLAN. Require `reverted`. A refused preview, `manual_steps`, an incomplete return or lost management stops the return until the documented resolution, a new check of all switches and a new approved preview.

Confirm the original membership and native VLAN on every port, the absent VLAN and unchanged normalized configuration hashes. Check the recorded save of each return step on the platforms with a separate save step; on Junos the commit is the saved configuration and no separate save is recorded, so verify the completed commit and its readback.
