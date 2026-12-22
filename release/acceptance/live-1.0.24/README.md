# Serial Gateway acceptance for 1.0.24

Run once after the candidate passes CI. The normal device fixture still uses the original
`device_read.py` arguments. The separate invocation below performs a real change and undo.

```sh
python3 -B release/acceptance/device_read.py live-1.0.24 \
  --config "$PRIVATE/input.json" --output "$PRIVATE/run"
```

Use a new output directory outside the checkout. Prepare the following private JSON
with the release and candidate index digests, the candidate source commit, certificate
paths and token file paths. Use the same enrolled aliases and security modes in both
versions. The two serials come from the approved inventory, so the release can run
first without an extra device read. Replace every placeholder.

```json
{
  "candidate_commit": "<40 lowercase hex digits>",
  "standalone": "<single device alias>",
  "pair": "<primary alias>",
  "serials": ["<first 101F serial>", "<second 101F serial>"],
  "1.0.23": {
    "image": "<repository>@sha256:<release index digest hex>",
    "url": "https://release.example.invalid/mcp",
    "ca": "<release CA file>",
    "token_file": "<release instance token file>",
    "auditor_token_file": "<release delegate token file>"
  },
  "1.0.24": {
    "image": "<repository>@sha256:<candidate index digest hex>",
    "url": "https://candidate.example.invalid/mcp",
    "ca": "<candidate CA file>",
    "token_file": "<candidate instance token file>",
    "auditor_token_file": "<candidate delegate token file>"
  }
}
```

If the pair is reachable through a separate Gateway, add an `ha` object containing
`url`, `ca` and `token_file` to each version. Use the same pinned image for that version
on both routes. Have both images locally available. The tool verifies Gateway versions
and resolves the physical interface parser and Core support for the observed identities
in network-disabled containers. The Gateway returns parsed rows without the parser name.

## Steps and checks

1. On each version read `system_status` and `switch_read(table="interface")` for the
   standalone FortiGate-60F 7.6.9 build3752 and the primary FortiGate-80F 8.0.3
   build0253. Enable `physical_interfaces` and verify standard console output during
   enrollment. Require complete parsed rows, parser `physical` and tested Core support.
   Read `ha_status` on the pair and require healthy active-passive HA with two members in sync.
2. On the candidate, `extender_list` must return precisely the two distinct inventory
   serials. On each version use `extender_firmware` in sorted serial order. Verify the
   101F model code, firmware image, model match and controller support.
3. Use a delegated Auditor token with collection rights on the standalone device.
   Compare the committed `audit_collect` receipt, including evaluation completeness,
   all rule outcomes and visibility gaps. Restricted accounts may have identical gaps.
   The private protocol labels audit evaluation as complete or partial. Each text response must match the structured JSON result.
4. Use the same Admin request for a new unreferenced firewall address with subnet
   `192.0.2.248/30`. Verify this documentation range is suitable for the target.
   Require ready plans and matching plan digests. The release ends here.
5. On the candidate, ensure host approval is enforced, MCP undo is enabled and
   Helper allows full-redaction `config_read` for `firewall address`. Review the
   pending preview on the Admin host. Approve only that preview and enter
   `approved` at the prompt. After confirmed apply, verify the filtered object and
   its subnet. Review the inverse for the same object and enter `undo` to authorize
   deletion. The undo preview and prompt also run after a readback failure.
   If restoration is unverified, check the Admin journal before any retry.

## Parity and evidence

`scenario.py` defines the expected order, checks and normalization. Compare canonical
JSON using SHA-256. Keep field presence, order of arrays, identities, error and drop
counts, link and sync state, support, plan digest and firmware values.

For `system_status`, replace system time, cluster uptime and cluster state change
time with `*`. A FortiGuard update can occur between reads. Replace the version
and timestamp together on lines such as `Virus-DB: 93.08409(2026-12-05 09:24)`.
Keep each database name, its position and the firmware branch point. A missing
database line still fails parity.

For `ha_status`, replace cluster uptime, update ages, usage and traffic volumes.
Ignore derived byte lengths and content hashes for both text reads. Elsewhere,
replace only interface capture time, extender CPU, memory and temperature,
collection run ID and the per-preview ID including its command suffix.

A failed or missing step stops acceptance. The private `protocol.json` contains step
results and fingerprints. Check the sequence, zero differences, matching common
digests, confirmed restoration and the SHA-256 of the exact protocol bytes independently.
After undo, check that `restoration` is `readback_confirmed`. A `service_confirmed` result
means the service reported success but the independent read did not verify removal.
Only `acceptance-live-scenario.json` goes to the collector on success. Keep the
configuration, protocol and interactive session private.

## Offline fixture provenance

The synthetic transport in `../tests/test_live_scenario_1024.py` derives status and HA
line forms from the sanitized FortiSwitch controller captures in the Auditor tests.
Interface rows and extender fields follow the Helper tests `test_fortigate_tables.py`
and `test_fortiextender_firmware.py`. Collection and Admin replies follow the delegated
collection receipt in Auditor `cli.py`, Admin `execute.py`, `approval.py` and
`mcp_server.py`. Names, serials, counters and identifiers are synthetic. Test runs
replace HTTPS and container execution and write to temporary directories.
