# Admin changesets

A changeset runs two to eight ordinary Admin profile requests in the specified order, with one step per pinned device. A step can be a single profile request or an eligible profile batch. Each device uses its own safeguard, independent readback, journal and notification.

A changeset is sequential. The first step without a clean `confirmed` result stops the run. Earlier steps stay applied until an operator requests their return and approves its preview. Check the result, `stopped_at`, `stop_reason`, `next_action` and each step's operation ID before proceeding.

## Before a live changeset

Prepare these points before the first preview. Each one stops a live run when it is missing.

- **One instance and one state directory.** Record the running build, the Admin configuration (`CONFIG`), the state directory and the account of the Admin process, and check that the CLI and any MCP client address that instance. Back up the state directory with `secret-tag.key` and `secret-tag.founded` (restore both together) and `changesets/`. `secret-tag.key` is 32 raw bytes of mode 0600 owned by the Admin account. Do not change the instance or the state directory between preview, apply and return: another state directory lacks the enrollments, saved previews and journals of the run.
- **A valid enrollment for every step device.** `admin doctor` does not replace enrollment. Before the run, enroll each device in the same instance (`netops-admin enroll --config CONFIG --device DEVICE --probe PROBE`), with a free probe of its platform, for example an unused IPv4 subnet on FortiOS or an unused VLAN tag on ExtremeXOS, and with a working notification receiver. Require `"enrollment": "valid"` and then `"ready": true` from `admin doctor`; a step on a device without a valid enrollment is refused with `enrollment_required`. Plan the time for the on-device safeguard to return the probe.
- **Vault and accounts.** The vault of the instance holds the write and the separate check account of every step device; requests and documents name vault references, never the values. Check from the same instance with `admin doctor` that both accounts log in over the pinned host key. A manual login of the operator does not show that NetOps loads the account.
- **A map of steps.** For every step, record the device name in `CONFIG`, its pinned identity, platform and build, and the changed port with its peer. A changeset holds 2 to 8 steps, one per pinned device; a FortiGate-managed FortiSwitch port is changed by the step of its FortiGate. A step with `firmware_support: untested` is planned like any other step (from NetOps 1.0.14 without a warning): decide before the run who may approve it.
- **Reserved values.** Reserve the VLAN ID and every object name in all tables the steps touch: a free VLAN ID is not enough, because an existing object with the same name or content also collides (`vlan_in_use`). Record the baseline of every changed port: administrative and link state, tagged and untagged membership, native VLAN, and whether the port is protected, aggregated or carries a management VLAN. Use the same document for apply as for the approved preview.
- **A window for the return as well.** Reserve the devices and the time for enrollment, every approval, the readback, the return and the handling of a stop until the return is verified. Check the return capacity again before apply and before undo, and avoid other changes on the participating devices during the window. Choose the CLI or MCP for the run; an MCP return needs `mcp_undo` (see the MCP approval tickets below).
- **Stop states.** A stop is not a return: confirmed earlier steps stay applied. Record the operation IDs, `stopped_at`, `stop_reason`, `next_action` and the last verified device state, and never apply again blindly. `next_action` is a text that names the way out. In the undo preview and the undo result, each `manual_steps` entry has a `code` and its `next_action`: `operation_unfinished` (run `admin recover` on the device, then preview again), `notification_pending` (inspect the notification delivery and run `admin notify-retry`), `device_blocked` (verify the state manually or with `admin_unblock_preview`, then follow the operator unblock procedure), `changeset_step_foreign` (inspect the foreign operation with `admin_status` and reconcile the device manually) and `state_unreadable` (verify the device configuration manually before any return). A result `unknown` is not a complete return. After any manual intervention, read the devices again and approve a new preview before the next write.
- **Measurable cleanup.** For every step, keep the baseline, the state after apply and the state after the return from the same source, together with the saved configuration where the platform saves it. At the end, check that the created objects are absent and that the ports have their baseline again.

## Preview and apply

The CLI takes a UTF-8 JSON file of up to 64 KiB with `changeset_id`, `reason`, `user_request` and `steps`. Choose a new ID of 5 to 60 letters, digits, dots, underscores or hyphens. Every step supplies `device`, `table`, `op`, `key`, `changes` and, where needed, `endpoint_impact`. Admin assigns `ID:NN` as the request ID.

1. Run `netops-admin changeset preview FILE --config CONFIG` or call `admin_changeset_preview`. Review the predicted changes, order, firmware support and return capacity. A ready preview means every step has a concrete inverse plan.
2. After approval, run `netops-admin changeset apply FILE --config CONFIG --expect-changeset-sha256 HASH` with the same document, or call `admin_changeset_apply` with `expected_changeset_sha256`. Admin checks each step again against its approved plan before writing it.
3. Read `netops-admin changeset status ID --steps --config CONFIG` or call `admin_status` with `changeset_id`. Use `netops-admin changeset list --config CONFIG` to find IDs.

Standalone saves, clears, one-shot actions, schema operations and secret object operations are outside the changeset contract. The preview also checks that each step can be returned through ordinary Admin undo. The budget report includes capacity for both passes. Other operations may consume that capacity before apply or undo.

## Return applied steps

Run `netops-admin changeset undo ID --reason REASON --preview --config CONFIG` and review the return plans in reverse order and any `manual_steps`. Approve the digest with `netops-admin changeset undo ID --reason REASON --expect-changeset-undo-sha256 HASH --config CONFIG`. The MCP equivalent is `admin_changeset_undo_preview` followed by `admin_changeset_undo` with `expected_changeset_undo_sha256` when `mcp_undo` is enabled.

MCP approval tickets last up to ten minutes. A new preview, an apply or undo attempt, a server restart or a journal change on a participating device can invalidate the ticket. The operator CLI uses the saved preview and approval digest.

If the changeset process ended while the record was running, open the undo preview with `--interrupted`. Follow the instructions in `manual_steps` to recover unfinished device operations or inspect steps whose ownership or outcome is unverified. A return with unresolved steps reports `unknown` after it returns the verified selection.

Include `changesets/` when backing up the Admin state directory.
