# NetOps 1.0.24

Review the [upgrade steps](#upgrade) before installing 1.0.24. Each release during the transition to a modular monolith requires a clean installation. To move your settings, export from a stopped NetOps 1.0.23 instance and import into an empty 1.0.24 instance before its first start.

## Security

- Admin includes the observed FortiGate model in the approval hash for FortiOS profile changes, including batches and undo. A different model on the same firmware build can no longer use the original approval. Generate a new preview for each pending FortiOS change.
- In strict mode, if Helper hides a two- or three-character user name in an event body, it also hides that name when a finding from a derived tool such as `wifi_triage` quotes it as a whole word. This includes all-numeric names. In `wifi_triage`, the hypothesis reports a previous access point failure without quoting the failure text.
- Error messages omit raw device output and configuration values. Helper preserves JSON strings that end in an empty token assignment.
- Helper masks everything after the scheme in `Authorization` and `Proxy-Authorization` headers. It masks entire `Cookie` and `Set-Cookie` values except for trailing standard `Set-Cookie` attributes. This also hides public parameters such as `realm` and `nonce`, along with cookie names.
- Helper masks passwords in embedded FortiOS backup and restore commands. It also masks malformed JSON with invalid escapes and preserves numbers, booleans and null after a masked Bearer value.
- In the network overview, Helper marks a device row as `unparsed` if an adapter reports a missing entry with an unexpected key or a value of the wrong type. This prevents arbitrary adapter values from appearing unmasked.
- Admin verification reports types and, for strings and collections, lengths in `differences` without exposing mismatched values. Auditor identifies an unexpected configuration input by type in completeness errors.

## Admin

- When a VLAN tag change on ExtremeXOS would affect a protected port, Admin returns `port_protected`.
- For a FortiOS SNMP community deletion, Admin checks endpoint impact using the existing community.

## Helper

- Enable `extender_list` in the FortiGate read query catalog to list configured FortiExtender serial numbers for `extender_firmware`. The query takes no parameters. See [Helper tools](https://github.com/radek-cerny-soukr/netops/blob/v1.0.24/components/netops-helper/docs/tools.md).
- If FortiOS snapshots differ in section, firmware or capture profile, `config_diff` returns `config_snapshot_incomparable`. Select two compatible snapshots.
- `client_inventory` gives a timestamp format hint for an invalid `as_of`. The network overview reports failed FortiADC commands in SSH sequences and gives the correct refusal reason even when SSH reports success.

## Auditor

SARIF device filters now cover platform aliases when writing and merging reports, including omission of the FortiADC snapshot digest. Auditor reports plugin failures in rule engine calls as check errors.

## Release verification

- Signing requires an amd64 transfer from the pinned previous release and an API change declaration for the release pair. See [Release verification and acceptance](https://github.com/radek-cerny-soukr/netops/blob/v1.0.24/docs/testing-1.0.md#release-verification-and-acceptance).
- If an exited health process still appears as a zombie in the final inventory, the collector repeats the inventory within the snapshot budget. The sample fails if the process is still unreaped when the budget expires.

## Upgrade

NetOps 1.0.24 refuses earlier state volumes and directs you to export from 1.0.23. Follow the [transfer procedure](https://github.com/radek-cerny-soukr/netops/blob/v1.0.24/docs/transfer.md).

- Finish open changes, resolve safeguards and blocks, then stop NetOps 1.0.23 and export its settings.
- Import into the empty 1.0.24 installation before starting it. After the first start, re-enroll each listed Admin device before making changes.
- Keep the source volume for its Admin journal and local audit records. If you use syslog, retain the receiver archive as well.
