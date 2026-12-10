# Security modes

NetOps 1.0.19 has one security mode, `admin_gate`. The instance default is `enforce`. A device exception takes precedence over the instance setting. An MCP request can tighten either setting for that request.

## Firmware and port checks

- `enforce` refuses gated operations with `firmware_not_verified` when their firmware support is `untested` or `unknown`. An operator can accept an exact observed build for an operation reporting `untested`, including when the operation has no tested versions. A build that Admin cannot identify cannot be accepted for the request.
- The firmware gate covers profile changes, batches, schema changes, one-shot actions, scoped clears and maintenance, including the Fabric Engine pair preview and apply. A firmware refusal at preview has `result: refused` and no `plan_sha256`. Apply checks firmware again before the first write. The plan hash binds the effective mode and the gate basis. If the mode changes between preview and apply, run a new preview and approve its hash. Apply can return `plan_changed` (`ruckus_maintenance_plan_changed` for Ruckus maintenance), or refuse at the firmware gate first if the new mode blocks the operation.
- Port bounce and PoE cycle also check discovery neighbors, port state and the management path in `enforce`. This check runs at preview and again before the first write, including on an operator-accepted build. See [the port check](../admin-configuration.md#port-check-before-a-one-shot-action-admin_gate-enforce-1019).
- `warn` keeps the 1.0.18 behavior, including the existing firmware warnings, endpoint criteria and any required `endpoint_impact` consent.
- Undo, recover, unblock, save, backup, enroll and doctor bypass the firmware gate. Doctor reports the decision for each table and for operations with their own firmware support. A restore bypasses the gate only when Admin can establish that the backup belongs to the same device and its build matches the running build exactly. The firmware gate applies to other restores, and platform-specific restore safeguards still apply. On Switch Engine, Admin records a restore point after `exos-save` or the automatic save of a confirmed change. The exception matches the file digest, device entry, System MAC, System Type and running build.

## Operator commands

Run `netops mode` with the image's default container user. These commands require operator access. Both `set` and `accept-firmware` require a reason for the audit.

```sh
docker compose exec netops netops mode show
docker compose exec netops netops mode set --admin-gate warn --reason "Maintain the current operating policy"
docker compose exec netops netops mode set --device NAME --admin-gate warn --reason "Allow changes on this device"
docker compose exec netops netops mode set --device NAME --clear --reason "Restore the instance setting"
```

Use `--admin-gate enforce` to set the instance or device back to enforcement. Clearing a device exception restores inheritance from the instance setting. `mode show` reports effective modes, exceptions, accepted builds, configuration warnings and `config_sha256`.

To accept firmware, supply its exact build string as reported by Admin and its Admin platform identifier. Repeat `--device` for several devices or explicitly use `--all-devices` for the whole platform. When the firmware changes, the acceptance stops applying because the reported build no longer matches.

```sh
docker compose exec netops netops mode accept-firmware --platform PLATFORM --firmware "BUILD" --device NAME --reason "Accept the observed build"
docker compose exec netops netops mode accept-firmware --platform PLATFORM --firmware "BUILD" --device NAME --revoke --reason "Withdraw the build acceptance"
```

With `--revoke`, `--device` removes the named devices from matching device-specific entries, and `--all-devices` removes the matching platform-wide entry. Omitting both selectors with `--revoke` removes every acceptance for the platform and build.

NetOps keeps the mode settings in the private `security-modes.json` state file. Changes go to the append-only `security-modes.audit.jsonl`, including manual file changes detected on a subsequent read. Use the CLI to record the operator's reason. The instance backup and restore retain both files.

## MCP requests and responses

For MCP Streamable HTTP over HTTPS, send `X-NetOps-Admin-Gate: enforce` to tighten the mode for the request. The optional `admin_gate` argument also accepts `enforce` on `admin_preview`, `admin_apply`, `admin_schema_preview` and `admin_schema_apply`, and in the `arguments` of `admin_submit` for those tools. Other header or argument values return JSON-RPC `-32602`.

Every MCP `tools/call` response reports `security_modes` with `admin_gate` and `admin_gate_source`. The source can be `default`, `config`, `device`, `header` or `request`. An unusable mode file also reports `config_error` and falls back to enforcement. Look for the field in structured results and their JSON text, in a separate JSON text block for text-only results, or in `error.data` for JSON-RPC errors. See the [MCP API change declaration](../../release/acceptance/api-changes-1.0.18-1.0.19.json).
