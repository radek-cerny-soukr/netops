# Security modes

NetOps has two security modes. `admin_gate` (since 1.0.19) decides whether Admin changes on unverified firmware are refused; the instance default is `enforce`. `disclosure` (since 1.0.20) decides how much device text Helper and Auditor return to the MCP client; the instance default is `strict`. A device exception takes precedence over the instance setting. An MCP request can tighten either setting for that request.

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

Use `--admin-gate enforce` to set the instance or device back to enforcement. Clearing a device exception with `--clear` removes all its settings and restores inheritance from the instance setting. `mode show` reports effective modes, exceptions, accepted builds, the disclosure and strict coverage of each inventory device, configuration warnings and `config_sha256`.

To accept firmware, supply its exact build string as reported by Admin and its Admin platform identifier. Repeat `--device` for several devices or explicitly use `--all-devices` for the whole platform. When the firmware changes, the acceptance stops applying because the reported build no longer matches. An unknown platform identifier is refused with the list of valid ones. Acceptances already stored under another name stay in the file and can be withdrawn with `--revoke`.

```sh
docker compose exec netops netops mode accept-firmware --platform PLATFORM --firmware "BUILD" --device NAME --reason "Accept the observed build"
docker compose exec netops netops mode accept-firmware --platform PLATFORM --firmware "BUILD" --device NAME --revoke --reason "Withdraw the build acceptance"
```

With `--revoke`, `--device` removes the named devices from matching device-specific entries, and `--all-devices` removes the matching platform-wide entry. Omitting both selectors with `--revoke` removes every acceptance for the platform and build.

NetOps keeps the mode settings in the private `security-modes.json` state file. Changes go to the append-only `security-modes.audit.jsonl`, including manual file changes detected on a subsequent read. Use the CLI to record the operator's reason. The instance backup and restore retain both files.

## Disclosure

`strict` projects the answers with the 1.0.17 allowlists as the basis: configuration reads, `ssh_read` queries that are not verified state tables, other reads that quote device text, and Auditor evidence carry per-platform markers instead of unverified lines and values. It limits what goes to the MCP client; it does not encrypt or change how data are stored. `standard` returns the current standard-redacted view without the strict projection: it keeps the wider disclosure level of 1.0.19 and includes the redaction corrections and response fields of this release. NetOps writes new records with the standard redaction in both modes, so the mode can usually be changed without a new capture. The exception is a Cisco `interface` or `vlan` section: when its strict view is missing (the section was captured in `standard`, also by 1.0.19) or has been released, a strict read fails with `configuration strict view expired; take a new capture at offset 0`; take a new capture. See [Disclosure modes](disclosure-modes.md).

```sh
docker compose exec netops netops mode set --disclosure standard --reason "Keep the 1.0.19 disclosure"
docker compose exec netops netops mode set --device NAME --disclosure standard --reason "No strict allowlist for this device"
docker compose exec netops netops mode set --device NAME --disclosure strict --reason "Keep this device strict"
docker compose exec netops netops mode set --clear-axis disclosure --reason "Return to the default"
docker compose exec netops netops mode set --device NAME --clear-axis disclosure --reason "Return to the instance setting"
```

`--clear-axis disclosure` removes only the `disclosure` setting of the instance or, with `--device`, of one device; the `admin_gate` setting of the same scope stays. A device entry without another setting is removed. Every `mode set` needs `--reason`.

## MCP requests and responses

For MCP Streamable HTTP over HTTPS, send `X-NetOps-Admin-Gate: enforce` to tighten the mode for the request. The optional `admin_gate` argument also accepts `enforce` on `admin_preview`, `admin_apply`, `admin_schema_preview` and `admin_schema_apply`, and in the `arguments` of `admin_submit` for those tools. Other header or argument values return JSON-RPC `-32602`.

Send `X-NetOps-Disclosure: strict`, or the optional argument `disclosure: "strict"` of the Helper and Auditor read tools, to read in `strict` also from a device that the operator set to `standard`. Only `strict` is accepted; `standard` or another value returns JSON-RPC `-32602` with a pointer to `netops mode set`, because only the operator can relax the mode.

Every MCP `tools/call` response reports `security_modes` with `admin_gate`, `admin_gate_source`, `disclosure` and `disclosure_source`. The `admin_gate` source can be `default`, `config`, `device`, `header` or `request`; the `disclosure` source can be `default`, `config`, `device`, `header` or `request`. `request` identifies a tightening by the `disclosure` argument when the disclosure header was absent. An unusable mode file also reports `config_error` and falls back to the strictest values, `enforce` and `strict`. Look for the field in structured results and their JSON text, in a separate JSON text block for text-only results, or in `error.data` for JSON-RPC errors. Projected Helper and Auditor answers also carry `strict_layer` and `strict_coverage`, described in [Disclosure modes](disclosure-modes.md#response-fields). See the MCP API change declarations for [1.0.19](../../release/acceptance/api-changes-1.0.18-1.0.19.json) and [1.0.20](../../release/acceptance/api-changes-1.0.19-1.0.20.json).

## Return to 1.0.19

NetOps 1.0.19 refuses state that 1.0.20 has started on, so an upgraded state volume cannot be downgraded. For a rollback, restart the preserved 1.0.19 project with its original state volume, as described in the quickstart [Rollback](../quickstart-1.0.md#rollback).

NetOps 1.0.19 does not know the `disclosure` key. It refuses a `security-modes.json` that holds it, at the instance level or in a device entry, and then ignores the whole file: `admin_gate: warn`, device exceptions and accepted builds are lost and Admin runs in `enforce` with `config_error`. `mode show` warns about such a file. Clearing every `disclosure` setting (the instance value and each device override) makes the modes file readable by 1.0.19; it does not roll back an upgraded state volume. Clear an explicit instance value (`disclosure_source: config`) and each stored device override:

```sh
docker compose exec netops netops mode show
docker compose exec netops netops mode set --clear-axis disclosure --reason "Return to the default"
docker compose exec netops netops mode set --device NAME --clear-axis disclosure --reason "Return to the instance setting"
```

After clearing, `mode show` reports `disclosure: strict` with `disclosure_source: default`, no device `disclosure` keys and no warning about NetOps 1.0.19.

A backup taken in `strict` leaves a small `<snapshot_id>.disclosure` file beside its record; the returned `snapshot_id` already starts with `cfg_`. The backup record itself keeps the 1.0.19 format.
