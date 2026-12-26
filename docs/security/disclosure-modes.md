# Disclosure modes: strict and standard

NetOps 1.0.20 adds the security mode `disclosure`. It decides how much device text the MCP client, and so the language model behind it, receives from Helper and Auditor reads. The values are `strict` (the default) and `standard` (the disclosure of 1.0.19). Admin is not projected; see [Admin](#admin).

- `standard` returns the text of the standard redaction without the strict projection: device output with the values of the [secret classes](secret-classes.md) masked. It keeps the wider disclosure level of 1.0.19 and includes the redaction corrections and response fields of this release. In Helper output, `<REDACTED>` marks a value removed by Helper and `[REDACTED]` can mark one removed by the product rules, for example after a Unicode space following `secret`.
- `strict` projects the standard text with the allowlists of NetOps 1.0.17 as the basis. Lines, values and sections that the allowlist does not verify become markers. Some reads are projected partially: a configuration query keeps what the grammar of its platform verifies, and a log keeps record headers and the messages of selected events. Reads that quote no verified state (`opaque`) are masked whole.

1.0.17 is the basis of the projection, not an upper bound on what `strict` shows and not a promise of the same output: `802.1-tlvs` and `802.3-tlvs` are visible although 1.0.17 hid them (see [FortiOS and FortiADC](#fortios-and-fortiadc)), and markers can differ from those of 1.0.17.

`strict` limits what goes to the MCP client and its language model. It does not encrypt anything and does not change how data are protected on disk. Its output is not anonymised either: `facts` reads keep network identifiers such as addresses, host names, interfaces and VLANs, and some free descriptions (interface, LLDP and BGP neighbour descriptions).

The mode is set like `admin_gate`: for the instance, per device, and only tightened by the MCP client. See [Security modes](security-modes.md#disclosure).

## Storage and projection

NetOps writes new records with the standard redaction in both modes: retained reads, backups, baselines, history captures and the Auditor store. Changing the mode never rewrites stored records. Records written by an earlier release keep the masking of that release (see below), and a backup taken in `strict` also has a small metadata file.

`strict` is a deterministic projection of the standard text, applied when NetOps builds the answer for the client. It only replaces or leaves out device content; it adds no device content (only markers and the response fields below) and unmasks nothing, so the device text of the strict view is always a subset of the standard view. A line that the allowlist keeps but that carries a placeholder of the standard redaction, such as `snmp-server community <REDACTED> RO`, is hidden whole, as 1.0.17 hid a line with a secret. The FortiOS and FortiADC field tables are the exception: a masked secret value stays masked in place.

- The projection runs over the whole standard text. Restart paging at offset 0 after a mode change: the projected text can have different offsets and an independent content digest, and strict filtered configuration reads use a mode-specific filter digest. Strict views of configuration reads share the 512 MiB configuration budget with the captures: when the budget is exhausted, the least recently used strict views are released first and computed again on the next strict read. A strict view of a Cisco `interface` or `vlan` section can only be computed when the section is captured in `strict`. If the strict view is missing (the section was captured in `standard`, also by 1.0.19) or has been released, the read fails with `configuration strict view expired; take a new capture at offset 0`; repeat the capture.
- In `strict`, `config_diff` and `config_drift` project both sides before comparing them and omit hidden-record changes. `config_diff` can select an approved baseline with `base_snapshot="baseline"`. Baseline approval checks the hash of the delivered view and records that hash, mode and strict layer in a `.disclosure` file beside the baseline record, which keeps the 1.0.19 format. `config_drift` compares stored backups. A live Junos candidate or rollback comparison that the Junos comparison rules project keeps the signs of masked lines and counts changes in the projected diff; when the rules refuse it, the answer can return unsigned markers without counts, with `comparison_complete: false`.
- A backup taken in `strict` writes the small file `<snapshot_id>.disclosure` beside the record (the returned `snapshot_id` already starts with `cfg_`) with `disclosure_at_capture` and `strict_layer_at_capture`. The backup record itself keeps the 1.0.19 format. This does not make an upgraded state volume readable by 1.0.19 (see [Return to 1.0.19](security-modes.md#return-to-1019)). A backup without the file was taken in `standard`.
- Strict projection and comparison apply only to records that Helper can load. Helper 1.0.23 rejects FortiOS and FortiADC configuration records from 1.0.17 and 1.0.18 and Cisco and Arista records of redaction version 1 before projection (see [Redaction versions](redaction-versions.md#rules), rule 1). A readable 1.0.17 record, such as a Ruckus Unleashed record, already carries version 1 markers. The projection treats recognized markers as hidden lines and hides a whole line if it contains a placeholder. The markers can differ from those of a new strict view. Readable records from 1.0.18 onward carry the standard redaction of their release and are projected like new reads.

## Response fields

Every MCP `tools/call` answer reports the effective mode in `security_modes` (`disclosure` and `disclosure_source`). A projected Helper or Auditor answer also carries:

| Field | Meaning |
|---|---|
| `strict_layer` | `strict-allowlist-1:<12 hex>`, the SHA-256 prefix of the marker registry and the allowlist tables the view was computed with. A tool without device text reports `no-device-text`; Admin reports `null`. It is not a redaction version of the standard text. |
| `strict_coverage` | `allowlist`, `facts`, `log`, `opaque`, `none` or `unclassified` (see below). |
| `strict_refused` | Present when the allowlist refused the whole stream (for example a configuration read without its closing `end`). Every line is then a marker; the standard text stays stored, so a refusal is not an error and paging works. |

Coverage values:

- `allowlist`: the 1.0.17 allowlist of the platform projected the text;
- `facts`: the read is a verified state table; the text is that of the standard view (for `ssh_read`, `normalized` is limited to values present in the delivered page);
- `log`: log record headers stay, message bodies only for listed network state events;
- `opaque`: every line or value is a marker;
- `none`: no allowlist exists for this platform and read, so every line is a marker;
- `unclassified`: the query or field has no visibility class and is hidden whole.

If the effective mode is `strict` and the answer of a registered read tool carries no `strict_layer`, the gateway withholds the result and returns the error `disclosure_not_applied` instead. Error results of a tool pass unchanged.

## Markers

The strict view uses the marker strings below, taken from the 1.0.17 allowlists. A record stored by 1.0.17 carries the markers its release wrote; the projection treats the markers it knows as hidden lines (see [Storage and projection](#storage-and-projection)).

| Platform | Marker |
|---|---|
| Cisco IOS, IOS XE | `<UNVERIFIED:cisco-ios-opaque-line>` |
| Cisco NX-OS | `<UNVERIFIED:cisco-nxos-opaque-line>` |
| Arista EOS | `<UNVERIFIED:arista-eos-opaque-line>` |
| Switch Engine | `<UNVERIFIED:exos-opaque-line>` |
| Junos | `<UNVERIFIED:juniper-junos-opaque-line>` |
| FortiOS, FortiADC | `<UNVERIFIED:unclassified-field>`, `<UNVERIFIED:unsupported-format>`, `edit <UNVERIFIED:unclassified-field>` |
| Ruckus Unleashed | `[section withheld] <section name>` |
| Fabric Engine | the argument `"[redacted]"` in a projected record |

The visibility classes add `<UNVERIFIED:opaque-line>` for a hidden line of a read without an allowlist and `<UNVERIFIED:log-body>` for a hidden log message.

## Configuration reads by platform

`config_read` (including reads of retained captures and backups), `config_diff` of stored snapshots and `config_drift` use the 1.0.17 allowlist of the platform:

| Platform | Strict view |
|---|---|
| Cisco IOS, IOS XE | Globally only `version` and `hostname`; in an interface `description`, IPv4 and IPv6 addresses, `shutdown`, `switchport` mode, access VLAN and allowed VLANs; in a VLAN its `name`. An unknown global statement hides its whole stanza; a banner, macro, crypto or key block is hidden to its end. An indented banner or macro header, a `menu` and a configuration without its `end` refuse the stream. |
| Cisco NX-OS | Structure by indentation (two spaces). Hostname, interfaces with addressing, switchport, port channel, MTU, speed and duplex, VLANs with names, VRF contexts and static routes, OSPF and BGP router identity, networks and neighbours with their AS, `feature` and spanning tree. A kept statement with a secret keyword or token (`password`, `secret`, `key`, `auth`, `md5`, `sha` …) or a password hash is hidden, also in a `description`. The first line must be `!Command: show running-config`, otherwise the stream is refused. |
| Arista EOS | As NX-OS with three-space indentation, plus typed ACLs, prefix lists, route maps with their match and set lines, management SSH, console and API settings, name servers and the interface ACL and OSPF bindings. A configuration without its closing `end` is refused. |
| Switch Engine | Only verified sentences: SSH and Telnet enable state, VLAN creation, tags, port membership and addresses, IP forwarding, port enable state and port speed, duplex and frame size. A stream without one verified sentence is refused. |
| Junos | `display set` lines of the sections `interfaces`, `vlans`, `routing-options`, `protocols`, `firewall`, `policy-options`, `routing-instances`, `chassis` and the other network sections; under `system` only host and domain names, time zone, name servers, NTP, services, syslog, ARP and processes, and `system login user <name> uid|class|full-name`. `root-authentication`, user authentication, SNMP, security, access and groups stay hidden, and the same secret keyword rule as NX-OS applies. |
| FortiOS, FortiADC | Value by value with the field tables (see [FortiOS and FortiADC](#fortios-and-fortiadc)). |
| Ruckus Unleashed | The 17 top-level sections Device IP Address, Country Code, Identity, NTP, Log, Bonjour Service, Telnet Server, FTP Server, IPv4 Management Interface, Management ACL, L2/MAC ACL, AAA, DHCP servers for DHCP relay agent, Static Route, SNMP Agent, SNMP Trap and SNMPV3 Agent, and the `Protocol Mode=` line; every other section becomes one `[section withheld] <name>` line. A section heading that carries a secret value or control characters is withheld together with its block, line by line, so the heading is not repeated. The state `Dynamic PSK = Enabled|Disabled` stays visible. Applies to `config_read` and to `ssh_read` `config_settings`. |
| Fabric Engine | Use `ssh_read` with [`snapshot` or `snapshot_vlan`](#fabric-engine). Helper does not accept Fabric Engine for `config_read` or `config_diff`. In `netops mode show`, `none` for `config_read` means there is no grammar for that read. |
| ZoneFlex, Linux | No allowlist: every line is `<UNVERIFIED:opaque-line>` and `strict_coverage` is `none`. |

`netops mode show` lists the coverage of every readable inventory entry, and `admin_doctor(device=NAME)` reports it for one configured Admin target; both print the command for a device exception where it is `none`. See [Doctor and mode show](#doctor-and-mode-show).

### FortiOS and FortiADC

The field tables are those of 1.0.17 for FortiOS 7.6.8, FortiOS 8.0.2 and FortiADC 7.6.7:

- a field outside the public fields of its configuration context: the value becomes `<UNVERIFIED:unclassified-field>`;
- a field of a free or embedded format: `<UNVERIFIED:unsupported-format>` (an empty value stays); an embedded FortiOS script stays visible only when every line of it is a configuration line kept unchanged or a read that 1.0.17 accepted in a script;
- an `edit` name in a section without public names: `edit <UNVERIFIED:unclassified-field>`;
- a value that is only a placeholder of the standard redaction stays in place; a secret field with any other value is hidden;
- in a FortiOS backup the free-form labels (`alias`, `comment`, `comments`, `description`, `contact-info` and the SNMP and wireless location) are hidden with `<UNVERIFIED:unclassified-field>`; an ordinary read keeps them.

FortiOS validates the model, version and build of the firmware the read names and selects the table of the tested version, else the nearest table of the same major and minor version, else the nearest lower version, else the nearest version, so another well-formed version uses a fallback table. A FortiOS read without a firmware identity, or with a model, version or build that is not well formed, is refused, so every line is a marker. FortiADC uses one table for the recognised product family, without a check of version and build: a FortiADC read is refused only when it has no firmware identity (model, version and build) or its model names no FortiADC product. Firmware far from the tested versions can show many `<UNVERIFIED:unclassified-field>` values.

Two deliberate differences from 1.0.17:

- `802.1-tlvs` and `802.3-tlvs` of `switch-controller lldp-profile` are visible. The 1.0.17 tables listed a field `802` that does not exist, so these values were hidden by mistake.
- `activation-code` of `user fortitoken` stays masked. 1.0.17 listed it as a public field; the standard redaction masks it since 1.0.19, and `strict` does not unmask it.

### Fabric Engine

The standard configuration snapshot of Fabric Engine (`ssh_read` `snapshot` and `snapshot_vlan`) is one JSON record per configuration line. The strict view keeps what the 1.0.17 projection published:

- a typed record whose command, also after `no` or `default`, belongs to one of the 110 public command families (the 109 of 1.0.17 and `ip-source-address`) stays, and so do the designated management commands in their management context;
- its path keeps port, numeric and fixed context keys; VRF, route-map, logical IS-IS, port-selector, application and OVSDB names become `[redacted]`;
- typed arguments (VLAN creation and members, numeric values, duplex, interface addresses) stay; a quoted VLAN name becomes `[redacted]` and any other argument list becomes `["[redacted]"]`;
- every other record (`unparsed` and `comment` lines, commands outside the families, other contexts) is left out.

The projected page can therefore have fewer lines than the standard view.

## Visibility classes of ssh_read

Every catalogue query of `ssh_read` declares a visibility class:

| Class | Strict view |
|---|---|
| `facts` | The standard text of the page, with the structured fields; `normalized` is limited to values present in the delivered page. A boolean field stays only when the page prints its value; for the ZoneFlex query `management_access` the statement of the service on the same page counts. Used for verified state tables: interfaces, routes, ARP, MAC and neighbour tables, LLDP and CDP neighbours, VLANs, spanning tree, BGP and OSPF summaries, counters, versions and inventory. Interface descriptions, LLDP system descriptions and BGP neighbour descriptions stay visible; secret values are masked by the standard redaction. |
| `config` | The configuration allowlist of the platform. The Ruckus Unleashed `config_settings` and the Fabric Engine `snapshot` and `snapshot_vlan` reads have a 1.0.17 allowlist; another configuration read that the platform allowlist cannot verify as a configuration is refused, so every line is a marker. |
| `log` | Log reads of Cisco IOS, IOS XE, NX-OS, Arista EOS, Junos, Switch Engine and FortiOS keep the header of every record (time, severity, facility and mnemonic or log ID, source). The message stays only for listed network state events: link and line protocol, routing adjacency, spanning tree, duplicate address and MLAG or vPC state. Other messages become `<UNVERIFIED:log-body>` and lines that are no log records are masked. Logs of other platforms and logging configuration summaries are `opaque`. |
| `opaque` | Every line becomes `<UNVERIFIED:opaque-line>`. Used for probe, session and crypto reads, free text, account names, user identities and every query not yet verified as `facts`. |

Outside `facts` a strict answer keeps only the result metadata: the structured fields are left out and `normalized` carries no sources or records. A query without a valid class is hidden whole with `strict_coverage: "unclassified"`. Queries are moved to `facts` only after their fixtures show no secret-class hit and no free text beyond the descriptions above.

## Other Helper tools

Each Helper tool declares how its output is projected in `strict`:

| Handling | Tools |
|---|---|
| By the class of the query or recipe | `ssh_read`, `switch_read` (the standard result only when every source query is `facts`; otherwise the read metadata), `fortios_diagnostics` (ping, traceroute, nslookup, speedtest and session recipes keep their result, `logs` is projected as `log`, other recipes are masked) |
| By the class of the stored kind | `history_capture`, `history_changes`: rows are stored in standard; a strict change report keeps the changes of `facts` queries and masks keys and values of other sources |
| `config` | `config_read`, `config_backup` (archive outcome with the snapshot ID), `config_diff`, `config_drift` |
| `facts` | `dns_probe`, `tcp_probe`, `icmp_probe`, `tls_probe`, `sftp_stat`, `ftp_list`, `firewall_policy_hits`, `fortiswitch_overview`, `wifi_clients`, `wifi_aps_live`, `wifi_rogue`, `topology`, `locate_endpoint`, `client_inventory`; the last three keep the standard structured view for `facts` sources and mask designated text fields such as interface descriptions when a cited source is not `facts` or has no class |
| `opaque` | `schema_read` (with its own pages), `snmp_get` and `snmp_walk` (the OIDs stay, every value is `<UNVERIFIED:opaque-line>`) |
| Derived | `triage_*`, `network_overview`, `wifi_triage`, `vpc_compare` |
| No device text | `helper_status`, `read_query_catalog` (`strict_layer: "no-device-text"` when the instance-wide mode is `strict`) |

Derived tools compute their verdicts, findings, states and counts from the standard reads, so these are the same in both modes. Quoted excerpts follow the class of their source query: a `facts` read keeps them, log excerpts follow the log grammar of the platform, and other reads give `<UNVERIFIED:opaque-line>`. An excerpt without a named query is retained only when it matches a line of a `facts` read. A network identifier (an interface, port, VLAN, VRF, VDOM, prefix, address or virtual server) stays only when a visible read or the caller shows it as a whole token; a text line stays only when each of its words is a whole token of a visible read; device values nested in a text of the Helper follow their own field. `wifi_triage` replaces log messages with `<UNVERIFIED:log-body>` and quoted failure texts and WLAN descriptions with `<UNVERIFIED:opaque-line>`; `vpc_compare` masks the local and peer values of the consistency parameters.

A tool without a projection returns only its outcome (`ok`, `status`, errors) with `strict_coverage: "none"` in `strict`.

## Auditor

The Auditor store keeps the standard evidence. Verdicts, states, counts and fingerprints are computed from it and are the same in both modes. In `strict`, `list_findings`, `finding_detail` and the findings view of `schema_report` project the evidence of each finding field by field. `compare` returns a comparison of findings without evidence, and `audit_collect` returns collection metadata. The projection:

- parsed setting values (for Linux, the parsed pairs of known settings such as the effective `sshd` options) are `facts` and stay;
- FortiOS and FortiADC configuration values go through the same field tables as Helper;
- other configuration excerpts go through the allowlist of their platform; Ruckus evidence stays for the 17 sections above, and evidence of another section becomes `[section withheld] <name>`;
- free device text, such as raw Linux file content or FortiSwitch port descriptions, becomes `<UNVERIFIED:opaque-line>`;
- a field without a declared class is hidden with `strict_coverage: "unclassified"`.

Rule, severity, state, section, line and fingerprint identify the verdict and are not projected. The reference-finding views (dangling references in `compare`, reference findings in `schema_report`) also project displayed object keys that embed the configuration value. `audit_status`, `list_rules`, `rule_detail` and `findings_summary` return no device text. Runs and snapshots stored by 1.0.19 stay readable, carry the masking of their release and are projected the same way. An MCP collection records the effective disclosure as `disclosure_at_capture`, defaulting to `strict`; a call without a mode, such as one to the stand-alone stdio server, is answered in `strict`. Offline collections and imported snapshots record `standard` as capture metadata.

## Admin

Admin previews, plans and results use no allowlist: they show the standard redaction and report `strict_layer: null`. The approval hash `plan_sha256` binds the effective `disclosure` of the target together with `admin_gate`, so a change of the mode between preview and apply returns `plan_changed`.

## Doctor and mode show

`netops mode show` lists the readable Helper, Auditor and Admin inventory entries with their effective `disclosure`, its source and the strict coverage; it uses the configured Admin firmware when available. `admin_doctor(device=NAME)` checks one configured Admin target and can use its observed firmware. A device in `strict` whose coverage is `none` (ZoneFlex, Linux, or a FortiOS or FortiADC firmware identity that the projection rejects) is reported with the command for a device exception. A FortiOS or FortiADC device without a known firmware identity reports `unknown`; each read then determines its coverage from the firmware identity it names. An accepted identity reports `allowlist`. Fabric Engine reports its coverage per read (`strict_coverage_by_read`, `config_read` `none`):

```sh
docker compose exec netops netops mode set --device NAME --disclosure standard --reason "No strict allowlist for this device"
```

`mode show` also warns about a device exception whose name is in no inventory, and about a file that NetOps 1.0.19 cannot load. See [Security modes](security-modes.md#return-to-1019).

## Further reading

- [Security modes](security-modes.md): setting the mode, the audit and the MCP header and argument.
- [Secret classes](secret-classes.md): what the standard redaction masks in both modes.
- [Redaction versions](redaction-versions.md): stored records of earlier releases.
- [Upgrade notes 1.0.20](https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/notes-1.0.20.md).
- [Inventory of the 1.0.17 allowlists](../dev/strict-inventory-1.0.20.md) (development record, in Czech).
