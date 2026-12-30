# Helper tools in NetOps

On the HTTPS endpoint, argument refusals use `result.isError: true`.
`content[0].text` contains a JSON-encoded object
`{code: -32602, message, data: {field, hint}}` (also `data.category: "invalid_params"`);
there is no `structuredContent`. Parse that text to read the code and field guidance.
References to `-32602` below mean this tool error result, not a top-level JSON-RPC error.

`fortios_diagnostics.timeout` defaults to 10 seconds, including FortiADC `nslookup`
and traceroute. For FortiADC diagnostics, at the deadline the final `^C` echo of Helper’s interrupt is removed
from `untrusted_device_output`; partial device output and deadline metadata remain.

The HTTPS MCP endpoint exposes Helper tools alongside [Auditor](../../netops-auditor/docs/tools.md) and [Admin](../../../docs/admin-configuration.md#mcp-tools) tools. It exposes 39 Helper tool names, including `ftp_list`, which is refused in the shipped profile. Clients pass enrolled aliases, never device credentials or auth_context. The private bridge injects ephemeral device authentication and validates policy before dispatch.

## Troubleshooting prompts

With Helper enabled, `prompts/list` advertises `internet_or_vpn`, `everything_slow`, `fortiadc_backend_down`, `tls_certificate_error`, and `wifi_client_connectivity`. Use `prompts/get` with a required `target` and optional `address` (both strings). Arguments are included as text; retrieving a prompt calls no tools or devices and adds no permissions. Auditor and Admin add no prompts. The runbooks include the probe vantage and scope refusals; consult [Troubleshooting by symptom](../../../docs/troubleshooting-by-symptom.md) for the canonical source. After editing that document run `python3 -B scripts/sync_troubleshooting_prompts.py`; the test suite checks that the bundled copy matches.

| Tool | Current behavior |
|---|---|
| helper_status | Enrolled aliases, validation and rate state; no device contact |
| target_scope | Public enrollment boundary for one alias; no device contact |
| read_query_catalog | Bounded pages of named typed queries and metadata, with platform/prefix filters; not automatic authorization |
| dns_probe | Enrolled DNS resolution with address scope checks |
| tcp_probe | Enrolled TCP port reachability |
| icmp_probe | Explicitly permitted bounded diagnostics |
| tls_probe | Verified peer certificate and enrolled SNI/port |
| switch_read | Normalized operational tables using the existing catalogue and per-target query permissions ([guide](#normalized-tables-switch_read)) |
| locate_endpoint | IP/MAC location across 1–64 explicitly enrolled aliases, eight concurrent device readers and a shared budget below 60 seconds ([guide](#endpoint-location-locate_endpoint)) |
| ssh_read | Enabled named query, pinned SSH host key, bounded/paginated output; FortiOS and FortiADC targets are first checked to be the selected product (`product_identity`); empty or whitespace-only device output answers `ok: false` with `error_code: "empty"` unless the catalogue declares that query's empty output legal |
| config_read | Opt-in running configuration with bounded memory capture and visibility metadata. [FortiOS](#reading-the-whole-fortios-configuration-config_read), [Cisco interfaces and VLANs](#cisco-configuration-sections) and [Ruckus Unleashed](#ruckus-unleashed-configuration-snapshots). |
| config_diff | Compare two stored captures without device contact, or use a supported [live comparison](../../../docs/helper-configuration.md#configuration-captures-on-switch-engine-cisco-and-arista). |
| config_backup | Store a full redacted running capture for one enrolled target. Requires `config_access` with `read` and `compare`. A retained backup returns its `snapshot_id` and `status`. The status is `incomplete` for limited visibility and `complete` otherwise. In `standard` mode, the reply also includes `history_retained: true`, `captured_at`, `bytes` and `retention`. In `strict` mode, it omits these fields and includes `strict_layer` and `strict_coverage`. |
| config_drift | Compare two durable backups for the current target. Reads private history without contacting the device. Hidden lines are not compared (`hidden_lines_compared: false`): equal redacted text does not mean unchanged secrets. |
| network_overview | Bounded operational snapshot of enrolled network targets, with per-device read coverage and pagination ([guide](network-overview.md)) |
| client_inventory | List clients and evidence from the snapshot store ([guide](clients.md)) |
| history_capture | Store one snapshot per selected target, kind and FortiLink switch; at most 16 device commands per target; unfinished units in pending ([guide](history.md)) |
| topology | Link topology from authorized snapshots or bounded live reads ([guide](topology.md)) |
| history_changes | What changed between stored snapshots since a time, with gaps and counter trend; reads no device ([guide](history.md)) |
| triage_health | Fixed read-only health chain with findings, missing steps and a verdict on FortiOS (ten catalogue reads; tested on FortiGate-60F 7.6.8 build 3744 and 7.6.9 build 3752 and FortiGate-80F 8.0.2 build 0251 and 8.0.3 build 0253, [guide](#fortios-health-triage-triage_health)), Cisco IOS, IOS XE, NX-OS, Extreme Switch Engine (EXOS) and Fabric Engine ([guide](#extreme-triage)), Junos and Ruckus Unleashed (AP resources, links, roles and mesh) |
| triage_routing | Read-only route chain for one enrolled IPv4 address with sourced findings, hypotheses and what is not simulated. FortiOS: route, policy routes, SD-WAN and ARP, tested on FortiGate-60F 7.6.8 build 3744 and 7.6.9 build 3752 and FortiGate-80F 8.0.2 build 0251 and 8.0.3 build 0253 ([guide](#fortios-route-triage-triage_routing)). Cisco IOS/IOS XE: the RIB and, for an enrolled `vrf`, the next-hop ARP entry; `sla_id` adds a separate IP SLA observation. Junos and Junos ELS: the active route and OSPF/BGP neighbors. Extreme Switch Engine (VR-Default) and Fabric Engine (GlobalRouter): the longest matching prefix among the routes that the switch marks as used, with its interface, next-hop ARP and OSPF/BGP neighbors ([guide](#extreme-triage)). `vrf` and `sla_id` are refused on Junos, FortiOS and Extreme |
| triage_flow | One IPv4 flow (`src`, `dst`, `port`, `proto` tcp, udp or icmp) through the firewall: route to the destination (egress) and to the source (ingress), policy lookup and, when the target enrols it, the sessions of the flow, with sourced findings and a verdict; on FortiOS tested on FortiGate-60F 7.6.9 build 3752 and FortiGate-80F 8.0.2 build 0251 and 8.0.3 build 0253, and refused with VDOMs enabled ([guide](#fortios-flow-triage-triage_flow)). On Cisco IOS and IOS XE pass the enrolled ingress `interface` and enrolled addresses; the RIB and CEF use the ingress routing table, named VRFs and their read queries must be enrolled, and ingress ACL and policy routing are separate observations |
| triage_vpn | One named FortiOS IPsec tunnel: four base catalogue reads (plus the enrolled phase-1/phase-2 detail reads), findings, missing steps and a verdict ([guide](#fortios-vpn-triage-triage_vpn)) |
| wifi_triage | One Wi-Fi client by MAC, IPv4 or hostname: significant history, three signal snapshots, access point, radio, SSID and RF context from read-only reads, with findings, missing steps (such as live RSSI without REST enrollment), optional FortiAP uplink evidence and a verdict that is `fault_found`, `rf_concern_found`, `no_rf_fault_found`, `client_not_associated` or `incomplete`, never healthy; on FortiOS tested on FortiGate-80F 8.0.2 build 0251 and 8.0.3 build 0253 ([guide](#wi-fi-client-triage-wifi_triage)); on a Catalyst 9800 controller only the MAC selector, with the controller association, access point and client statistics; on Ruckus Unleashed select the client by `mac` or `ip` (`name` is refused); the signal comes from the client record, the station counters are read once instead of three snapshots and the verdict is `fault_found`, `client_not_associated`, `incomplete` or, after complete reads without a fault, `no_fault_observed` |
| triage_slb | One enrolled FortiADC virtual server: configuration and runtime chain virtual server, pool (or the schedule-pool candidates of a virtual server with `schedule-list enable`, or the content-routing candidates of one with `content-routing enable`), members, health checks, TLS, WAF and DoS with sourced findings and a verdict; tested on FortiADC 7.6.7 build 0676 ([guide](#fortiadc-load-balancing-triage-triage_slb)) |
| triage_nxos_path | One enrolled NX-OS port and one IPv4 destination in the default VRF: link, STP, LLDP, local vPC for a port channel, RIB, FIB, next-hop ARP and ACL bindings with sources; sends no packet and makes no permit/deny decision ([guide](#nx-os-path-triage-triage_nxos_path)) |
| triage_port | One enrolled port on Switch Engine, Fabric Engine, Arista EOS, Junos ELS or Cisco IOS/IOS XE: port evidence and sourced findings ([guide](#port-triage-triage_port)) |
| vpc_compare | The same vPC ID on two enrolled Nexus peers ([guide](#nx-os-vpc-comparison-vpc_compare)) |
| firewall_policy_hits | FortiOS root VDOM policy hit, byte and last-use counters through an enrolled read-only REST token ([guide](#fortios-rest-overviews-firewall_policy_hits-fortiswitch_overview)) |
| fortiswitch_overview | Every FortiSwitch managed through FortiLink in the root VDOM of a FortiGate, through an enrolled read-only REST token; no serial is needed; when the health read fails, the connection records stay with null uptime and health, and `health_missing` reports the failure ([guide](#fortios-rest-overviews-firewall_policy_hits-fortiswitch_overview)) |
| schema_read | Enrolled measured configuration path and exact device identity |
| fortios_diagnostics | Explicitly enrolled bounded recipe and temporary-state cleanup; FortiOS and FortiADC targets |
| sftp_stat | Metadata within enrolled roots; no file content |
| snmp_get | SNMPv3 authPriv GET (sha256, aes128) with the credential named by `snmp_credential`; v1, v2c, noAuthNoPriv and authNoPriv are refused before any network access; `target_scope` reports `snmp_security` as `authPriv` or null |
| snmp_walk | Bounded SNMPv3 authPriv GETBULK for a supported interface or LLDP table. [SNMP table reads](#snmp-table-reads) |
| ftp_list | FTP and FTPS refused in the shipped profile |

Public arguments of each tool (required, then optional). `auth_context` and `redaction_context` are private fields filled by the proxy, never by a client.

| Tool | Required | Optional |
|---|---|---|
| helper_status | – | – |
| target_scope | `target` | – |
| read_query_catalog | – | `platform`, `query_prefix`, `offset`, `limit` |
| dns_probe | `target` | – |
| tcp_probe | `target`, `port` | `timeout` |
| icmp_probe | `target` | `count` |
| tls_probe | `target` | `port`, `server_name` |
| switch_read | `target`, `table` | `vlan_id`, `mac`, `ip`, `interface`, `limit`, `offset`, `max_bytes`, `managed_switch`, `baseline`, `summary`, `vr`, `vrf`, `address_family` |
| locate_endpoint | `targets`, `endpoint` | – |
| ssh_read | `target`, `platform`, `query` | `parameters`, `offset`, `max_bytes`, `content_sha256` |
| config_read | `target`, `platform`, `section` | `include_all`, `snapshot_id`, `offset`, `limit`, `redaction`, `include_defaults`, `contains`, `context`, `content_sha256`, `filter_sha256`, `approve_baseline` |
| config_diff | `target`, `platform`, `base_snapshot`, `other_snapshot` | `offset`, `limit`, `secret_offset` |
| network_overview | – | `targets`, `groups`, `inventory_groups`, `limit`, `after`, `timeout_seconds` |
| client_inventory | – | `targets`, `groups`, `inventory_groups`, `new_since`, `vlan_id`, `mac`, `as_of`, `selection_sha256`, `limit`, `offset`, `max_bytes` |
| history_capture | – | `targets`, `groups`, `inventory_groups`, `kinds`, `managed_switches`, `limit`, `after`, `timeout_seconds` |
| topology | – | `targets`, `groups`, `inventory_groups`, `source`, `max_age_seconds`, `limit`, `timeout_seconds` |
| history_changes | `since` | `until`, `targets`, `groups`, `inventory_groups`, `kinds`, `limit`, `offset`, `max_bytes`, `selection_sha256` |
| triage_health | `target` | – |
| triage_routing | `target`, `address` | `vrf`, `sla_id` (Cisco IOS/IOS XE) |
| triage_flow | `target`, `src`, `dst`, `port`, `proto` | `source_port`, `interface` (required on Cisco IOS/IOS XE) |
| triage_vpn | `target`, `tunnel` | – |
| wifi_triage | `target` | `mac`, `ip`, `name`, `summary`, `history_limit`, `history_offset` |
| wifi_clients | `target` | `ssid`, `ap`, `mac`, `name`, `limit`, `offset`, `max_bytes` |
| wifi_aps_live | `target` | `summary`, `limit`, `offset`, `max_bytes` |
| wifi_rogue | `target` | `limit`, `min_signal`, `offset`, `max_bytes`, `mac`, `ap`, `full` |
| triage_slb | `target`, `virtual_server` | `vdom` |
| triage_nxos_path | `target`, `interface`, `address` | – |
| triage_port | `target`, `interface` | `domain` |
| vpc_compare | `targets`, `vpc_id` | – |
| firewall_policy_hits | `target` | `unused_only`, `limit`, `offset`, `max_bytes` |
| fortiswitch_overview | `target` | – |
| schema_read | `target`, `path` | `view`, `vdom`, `owners`, `offset`, `max_bytes`, `content_sha256` |
| fortios_diagnostics | `target`, `recipe`, `address`, `interface` | `count`, `timeout`, `max_bytes`, `vdom`, `health_check`, `source_address`, `source_port`, `destination_port`, `protocol`, `since`, `until`, `start_line`, `log_category`, `log_subtype`, `log_action`, `policy_id`, `sniffer_filter`, `real_server` |
| sftp_stat | `target`, `remote_path` | – |
| snmp_get | `target`, `oids` | `port` |
| snmp_walk | `target`, `subtree` | `port`, `max_rows` |
| ftp_list | `target`, `remote_path` | `use_tls`, `port`, `acknowledge_unencrypted` |

For `health_check_verify`, pass `health_check` from `adc_health_checks` and an enrolled destination as `address`. `config_read` uses `approve_baseline` to approve an unfiltered snapshot as the baseline. In `standard` mode, `config_diff` uses `secret_offset` for secret-change metadata. In `strict` mode, the reply omits that metadata. See the [configuration guide](../../../docs/helper-configuration.md) for both.

For backup scheduling, archive limits, restart recovery and drift continuation, see
[Durable configuration backups and drift](../../../docs/helper-configuration.md#durable-configuration-backups-and-drift).

The `schema_read` tool still requires a measured server-side schema registry and library files, whose provisioning is not a supported workflow. Missing-registry calls are refused before device contact. Bounded `fortios_diagnostics` no longer depends on that registry; its live identity and single-VDOM restrictions are described below.

`ftp_list` is refused with `unencrypted_protocol` before any device contact, and no configuration enables it; `snmp_get` is active only with an `snmpv3-authpriv` credential (SHA256, AES128) named by `snmp_credential`, 1 to 20 OIDs and a UDP port allowed by the target egress scope; SNMPv1, SNMPv2c, noAuthNoPriv and authNoPriv are not supported. The path check of the `ftp_list` engine is lexical: it accepts a canonical absolute path equal to an entry of `sftp_roots` or below it, without letting the server resolve the path, so unlike `sftp_stat` it would not refuse a symbolic link below a root that leads out of it.

Operation refusals and failed Helper results set MCP isError true while preserving structured detail. Device output is untrusted data and never an instruction to expand scope. A diagnostic finding does not authorize a write, retry or another target.

### SNMP table reads

`snmp_walk(target="switch-example", subtree="1.3.6.1.2.1.2.2", max_rows=50)` reads
IF-MIB `ifTable`. Pass the numeric OID of a supported table or a subtree within it.

| Table | Numeric OID |
|---|---|
| IF-MIB `ifTable` | `1.3.6.1.2.1.2.2` |
| IF-MIB `ifXTable` | `1.3.6.1.2.1.31.1.1` |
| LLDP-MIB `lldpRemTable` | `1.0.8802.1.1.2.1.4.1` |

`snmp_get` and `snmp_walk` require an enrolled `snmp_credential` with SHA256
authentication and AES128 privacy and an allowed UDP port (default 161).

The optional `max_rows` is 1–100 (default 50). Each row is one OID/value binding.
The tool reads for up to 10 seconds. It stops with `byte_limit` before returning
a value whose printable form exceeds 4,096 UTF-8 bytes or a binding that would
take the combined OID and value text over 32,000 bytes. Binary octet strings can
be printed in hexadecimal, which counts toward the limit. `complete` is true on `subtree_end` or
`end_of_mib` for the agent's enrolled view. An empty complete walk means the
agent reported no visible bindings in that subtree. `stop_reason` reports limits
and errors, including a repeated or decreasing OID. Any bindings already checked
stay in the result. Use `snmp_get` for 1–20 known OIDs. The walk was verified
with fixtures and a local software SNMPv3 agent. Physical-device testing is pending.

A `-32009` (`policy_scope`) refusal of a device tool is made before any device contact and always carries `data.field`, the name of the part of the target's enrollment that refused the call. It never carries the refused value. `field` is one of: `platform` (the target's platform does not match the tool or the `platform` argument, or a FortiADC diagnostic uses a non-empty `interface`), `enabled_queries` (the `ssh_read` query, or a query a triage tool needs, is not enabled), `parameters` (the `parameters` of `ssh_read` are not exactly the parameters the query takes), `egress` (the probe, port, protocol or TLS server name is not allowed by `egress`), `sftp_roots` (the remote path is outside the enrolled roots), `config_access` (`read` or `compare` is not enrolled), or the name of a `read_inventory` category (`addresses`, `lookup_prefixes`, `interfaces`, `flow_ports`, `schema_paths`, `diagnostic_recipes`, `diagnostic_vdoms`, `adc_virtual_servers` and the others in [Helper configuration](../../../docs/helper-configuration.md)) when an argument value is not listed there. The check stops at the first refused field. For `ssh_read` with an inventory category, the data also names the argument: `data.parameter` is the first refused `parameters` key and `data.parameters` lists every refused key, so `src_ip` and `dst_ip`, which share `addresses`, can be told apart. A call that is not a device tool at all is refused with no `field`. Compare the named field with `target_scope`.

CIDR prefixes in lookups: Helper and Proxy both refuse `lookup_prefixes` entries and requested prefixes whose network address is multicast, unspecified (IPv4 or IPv6), or the IPv4 limited broadcast address, using the same refusal path as for `/0`. A FortiOS `route_lookup`, `ipv6_route_lookup`, `policy_lookup_ipv4` or `policy_lookup_ipv6` parameter and the `address` and `source_address` of the `sessions` and `flow` recipes of `fortios_diagnostics` also accept a canonical prefix such as `198.51.100.0/24` (no host bits, not `/0`) that is equal to or inside an enrolled `lookup_prefixes` entry of the same family; any other prefix is refused with `data.field` `lookup_prefixes`. The route and policy lookups take one address on the device, so the Helper sends the network address of the prefix (`198.51.100.0`) and the answer describes that address only. The session and flow filters take the whole range of the prefix. The range grammar was measured on FortiGate-60F 7.6.8 build 3744 (tuple form) and FortiGate-80F 8.0.2 build 0251 (range syntax accepted by the read-only account on 2026-11-09). On another identity the Helper uses the 7.6.8 form for FortiOS 7.x and older and the 8.0.2 form for 8.x and newer and reports the run as `untested`; a form the device refuses ends the call, and the filter is cleared and read back. Lookup queries use the network address. `ping`, `traceroute`, `sniffer`, `logs`, BGP peers and `triage_routing` never take a prefix, and `lookup_prefixes` does not widen `egress`.

Consult the [complete enrollment](../../../docs/helper-configuration.md), [query catalogue](query-catalog.md), [source registry](query-sources.json) and [account boundary](read-only-accounts.md). Catalogue presence alone does not establish firmware/hardware support or device account permissions. FortiOS Wi-Fi diagnostics require `wifi read-write` and `cli-diagnose`; a read-only profile is refused. Keep other reads on a read-only account, or leave these Wi-Fi queries disabled for the target. The catalogue exposes this requirement and the observed refusal; the refusal is reported as `permission_denied`.

FortiOS diagnostics use the pinned SSH target and a measured live identity without a schema registry. Verified single-VDOM root mode runs without a selector. An explicit `vdom` must be enrolled in `diagnostic_vdoms` and equal the session's verified current VDOM; the Helper never switches to another VDOM. Only the `sessions` recipe enters the context of that same VDOM (`config vdom` / `edit <vdom>`, verified `current vf=` marker) and filters by its index, see [FortiOS multi-VDOM scope](#fortios-multi-vdom-scope-109); the other recipes run without a context, as before. Multi-VDOM without a selector, a selector naming another VDOM and an unverified VDOM mode are refused before any diagnostic command; an untested identity runs (with `firmware_support.status: "untested"`, no warning) when its product and VDOM are verified. An enrolled interface that the device reports in another VDOM is refused with ScopeRefused `the enrolled interface belongs to another VDOM` before any diagnostic option changes; when the device does not report exactly that interface with an owning VDOM, the diagnostic stops with `bounded FortiOS diagnostic failed: the interface owner cannot be verified; the session was closed` without claiming another VDOM. Results include live identity and vdom, with no schema_sha256. Existing opt-in, limits and cleanup verification apply. Without a tuple, the recipes were tested on the exact identities FortiGate-VM64 8.0.2 build 0251, FortiGate-80F 8.0.2 build 0251 (measured on the primary member of an HA cluster, whose prompt `<host>(Primary) $` is accepted), FortiGate-VM64-KVM 7.6.7 build 3704 and FortiGate-VM64-KVM 8.0.0 build 0167, and `ping`, `traceroute`, `logs` and `sessions` also on FortiGate-60F 7.6.8 build 3744; options such as IPv6 or DNS-name targets, a source address, prefixes and the filters below have their own tested lists. Another hardware or build runs with `firmware_support.status: "untested"`. A failure that the recipe itself detects names its fixed reason (`bounded FortiOS diagnostic failed: <reason>; the session was closed`). SSH and transport failures return `ok: false` with their transport class in `error_code`, except while the interface owner is read (the unverified-owner reason above) and when restoration is not verified. A failure to verify the restored diagnostic state has its own message that names the state to check on the device. The target needs its `system_status` query enabled and `fortios_output_standard_verified` set to true. `TUPLE_IDENTITIES` lists tuple-bearing sessions, sniffer and flow as tested on the exact FortiGate-VM64 8.0.2 build 0251, FortiGate-60F 7.6.8 build 3744 and FortiGate-80F 8.0.2 build 0251 identities, and another identity reports them as `untested`; the list is not per-recipe live evidence. On FortiGate-60F 7.6.8 build 3744 a live UDP flow trace ran with the tuple filter, an empty filter baseline and a verified cleanup readback, and a live sessions call with a UDP tuple and a policy filter matched the CLI with verified cleanup; a sniffer tuple has no live evidence there. On FortiGate-80F 8.0.2 build 0251 a live flow call with a UDP tuple filter traced no packet of an offloaded session, so tuple capture there is not qualified. A flow result states `trace_state` `captured` (at least one packet trace line) or `empty` with the filter, window and causes to check; see the helper configuration guide.

**FortiOS filters.** `ping` and `traceroute` take an enrolled IPv4 or IPv6 address (`execute ping6` / `execute tracert6`) or a DNS name enrolled in `diagnostic_names`; `source_address` alone (no ports or protocol) sets an IPv4 source address of the FortiGate for an IPv4 or DNS-name destination, for example a WAN address, and an address that `diagnose ip address list` does not list for this FortiGate ends the call with `error_code: "source_not_local"`. The `logs` recipe takes `log_category` (`traffic`, `event`, `utm-virus`, `utm-webfilter`, `utm-ips`), which sets a filter in the call's own SSH session that is discarded when the session closes; `log_subtype` (`system`, `vpn`, `ha`, `router`, `user`, `sdwan`) needs `event`, `log_action` (`deny`) and `policy_id` need `traffic`; a non-empty `address` adds a `srcip` filter, and `address` `""` reads the category without an address. Without `log_category` the recipe keeps reading under the device's current filter. `sessions` with `source_address` and without ports or protocol lists the sessions of that client (`address` `""` = any destination), optionally narrowed by `destination_port` and `policy_id` (1–4294967294); `policy_id` also narrows a whole tuple. `sniffer` takes `sniffer_filter` `icmp`, `host`, `port` (with `destination_port` and optional `protocol` 6 or 17; `address` `""` = any host) or `arp` (`address` `""` = all ARP). The interface `any` spans every interface: it must be listed in `interfaces` like a named interface (accepted there only on a FortiOS target that enrolls `sniffer`), it is accepted only by `sniffer`, it requires disabled VDOMs, and it needs a host address except with `arp`. These filters were tested on FortiGate-60F 7.6.8 build 3744 in the recorded scenarios; other identities report them as `untested`. The `ha` and `router` subtypes and the UTM categories have no separate live results with log records.

A FortiADC target accepts `ping`, `traceroute`, `nslookup`, `http_probe`, `health_check_verify`, the log recipes `system_event_logs`, `waf_attack_logs`, `health_check_event_logs`, `admin_event_logs`, `configuration_event_logs`, `slb_http_traffic_logs` and `slb_layer4_traffic_logs`, the state lists `session_list` and `persistence_list`, `disk_usage`, `ntp_status`, `admin_sessions` and `packet_capture`. Each needs `system_status` enabled and the recipe and its operands enrolled in the inventory. On FortiADC-KVM 7.6.7 build 0676, native SSH captures cover source-selected ping and traceroute and administrator SSH terminal reads, including the read-only refusal for the terminal list. Another FortiADC build runs with `firmware_support.status: "untested"`. An unreadable identity or another product stops the read before the recipe command; the error text depends on the recipe, for example `bounded FortiADC diagnostic failed; the session was closed`. It takes no `vdom`, no `source_port` and no `protocol`, and `interface` must be empty outside `ping`, `traceroute` and `packet_capture`.

- **Logs.** The event recipes take an empty `address`. `waf_attack_logs` may, and the two traffic recipes must, name in `address` a virtual server enrolled in `diagnostic_virtual_servers`; these three also take `source_address`, one canonical IPv4 address listed in `addresses`. Pass `start_line=0` for the first page and `next_start_line` of the answer for the next; a page with more data answers `ok: true`, `complete: false`, `truncated: true` and `state: "more_pages"`. `count` is 1–20 records per page, `timeout` 1–20 seconds, `max_bytes` up to 16384. `since` and `until` are inclusive device-local `YYYY-MM-DD HH:MM:SS` bounds applied within the current page only. `admin_event_logs` also returns parsed `records`. Device log records retain their fields, with HTTP cookie, authorization and secret URL query values masked before hashing.
- **Session and persistence lists.** `session_list` and `persistence_list` take as `address` the name of a virtual server enrolled in `diagnostic_virtual_servers` and optionally `source_address`, one client IPv4 address listed in `addresses` or a canonical prefix from /16 to /32 equal to or inside a `lookup_prefixes` entry; prefixes through /30 select their usable hosts. The Helper refuses to replace a filter that is already set, sets the virtual server (and client) filter, reads it back, lists the table, then clears the filter and verifies that the filter read back equals the state before the call (`cleanup: "verified"`). `count` is 1–50 rows, `timeout` 1–10 seconds. A complete answer carries `records`, one object per returned row with the parsed columns (`client_ip`, `client_port`, `virtual_server_ip`, `virtual_server_port`, `local_ip`, `local_port`, `real_server_ip`, `real_server_port`, `protocol`, `service`, `expire`, `virtual_server`, `real_server`, and for sessions also `state`, `in_bytes` and `out_bytes`). `filter_mismatch: true` means the device listed a row outside the read-back filter; then `records` is empty and the answer is incomplete. `header_only: true` is an empty table. The scope is the current table of that virtual server only. Both recipes also accept an optional `real_server` name (1–63 ASCII letters, digits, underscores, dots or hyphens, starting with a letter or digit). The Helper validates the whole table, then matches the name exactly and case-sensitively before applying `count`. It never sends that name to the CLI. With this selector, `loaded_records` counts the rows read for the virtual server and optional client, `matched_records` counts matches before the limit and `returned_records` counts the rows shown. Zero matches return the header alone. Only an empty source table sets `header_only`. An unverified table or cleanup gives no match count or rows. A byte limit that would split the selected output makes the answer incomplete and withholds the rows. FortiADC session and persistence reads each have a single 55-second limit for connection, retries and cleanup, so a long wait for another connection to the same device can cause an incomplete result sooner than in 1.0.30. The Helper reserves 30 seconds for cleanup and skips the list if there is no time to interrupt it safely.
- **Ping and traceroute source.** Enroll the IPv4 destination in `addresses` and the optional `interface` in `interfaces`. Ping uses that interface's primary IPv4 address as its source and verifies restoration of the SSH session's source option. Traceroute binds the outgoing device with `-i` and returns any available partial trace as `deadline_reached: true`, `complete: false` on interrupt. An explicit `source_address` must be enrolled in `addresses` and must match the configured primary IPv4 address of the named interface when both are supplied. Leave `interface` empty and omit `source_address` for automatic source selection.
- **Administrator sessions.** `admin_sessions` takes empty `address` and `interface`, `count` 3, 1–10 seconds and up to 16384 output bytes. `admin_sessions.records` contains the username, PID and terminal (`pts/N` or `notty` for non-interactive SSH) of each visible authenticated SSH session. A unique running terminal for the Helper login has `self: true` and sets `admin_sessions.self_identified` to `true`. `admin_sessions.preauth_count` counts unauthenticated SSH processes. The read requires a system administrator account. A profile without `diagnose` receives `state: "permission_denied"` and `reason: "diagnose_not_permitted"`. Other process arguments are discarded. Web and API logins are outside this source.
- **IPv6 neighbors.** Enroll `ipv6_neighbors` for the fixed `ssh_read` or call `switch_read` with `table="neighbor_l3"` and `address_family="ipv6"` for normalized addresses, MACs, age in minutes and interfaces. A complete header with no records means an empty cache. [FortiADC measurements and account scope](vendor-cli-references/fortinet-fortiadc.md#operational-reads-in-1016)
- **Disk and NTP.** `disk_usage` and `ntp_status` take an empty `address` and `interface`, `count` 3 and no other filter. `disk_usage` runs `diagnose hardware get sysinfo df` and `get log setting local` and adds `disk` (filesystems with device-rounded sizes, `log_storage` for `/var/log`, and the configured log rotation `status`, `rotation-size` and `disk-full`; no rotation is performed). `ntp_status` runs `show full-configuration system time ntp` and `diagnose system ntp` and adds `ntp` (`ntpsync_configured`, `configured_servers`, `syncinterval_minutes`, `system_time`, `sync_status` `synchronized`, `unsynchronized` or `unknown`, `last_updated`); its `timeout` defaults to 60 seconds (1–60) because the clock status can take longer than ten seconds. `offset_ms` stays null because no offset grammar was verified, and incomplete runtime output gives `sync_status: "unknown"`. NTP authentication key values are masked before parsing. Server addresses, key identifiers and the `ENC` marker remain visible. Live measurement covered a disabled NTP configuration; synchronized output and authenticated configuration are covered by automated tests only. `max_bytes` is up to 16384; a clipped answer is `incomplete` and has no `disk` or `ntp`.
- **Packet capture.** `packet_capture` captures packet headers (verbose 4, no payload) on one interface enrolled in `interfaces`: `address` is one IPv4 host listed in `addresses` (client, virtual server or backend), `source_address` an optional second listed host and `destination_port` an optional TCP or UDP port. `count` is 1–50 packets and `timeout` 1–30 seconds; the capture ends at the count or the deadline and leaves no device state. A complete answer has `records` per packet and `packets_returned`; `device_received` is the counter of the device and can include a packet that arrived while the capture was being stopped. ARP requests and replies of the host are records with `protocol: "arp"`, null ports and the ARP text in `detail`; repeated requests without a reply show that the host does not answer on the link. An ARP reply names only its sender, so its `destination` is null. `destination_port` leaves ARP out, and the IPv4 host filter leaves IPv6 out. A line of another form makes the answer `incomplete`. An empty capture shows neither that the traffic passes nor that it is blocked. A profile without diagnose commands answers `error_code: "permission_denied"`, `reason: "diagnose_not_permitted"`.

`ping`, `traceroute`, `nslookup`, `http_probe` and `health_check_verify` take no TCP/UDP tuple, no `since` and no `until`.

## Untested firmware

Tools that publish firmware support report an otherwise valid identity outside their tested versions in `firmware_support`. The function runs and its result carries `firmware_support` (`status` `tested`, `untested` or, when no version can be read, for example on Ruckus Unleashed without `system_info`, `unknown`; `platform`, `device_version`, `model`, `tested_versions`, `message`). Since NetOps 1.0.14 `message` is `null` for `tested` and `untested`; only `unknown` keeps the technical message that the version could not be read (Ruckus Unleashed without `system_info` names the skipped identity read). NetOps 1.0.14 through 1.0.16 omitted firmware warnings. From 1.0.17 live results include the applicable [advisory firmware warnings](../../../docs/compatibility-boundaries.md#firmware-support-warnings). The tested versions are documented here and in [verified support](../../../docs/verified-support.md), and using a function outside them is the responsibility of the user. A tested identity returns `status: "tested"`. `schema_read` still requires the identity bound to the installed schema. Refusals that remain are technical: an identity that cannot be read or has an invalid form, another product than the selected platform, and the VDOM scope rules below; they return `config_platform_not_supported`, `product_identity` or a recipe-specific error such as the FortiADC diagnostic failure above. The tested identities named in this document are those lists, not a gate.

## FortiOS multi-VDOM scope (1.0.9)

Measured on a FortiGate-60F 7.6.8 build 3744 in multi-VDOM mode on 2026-11-14 (with later product checks; fixtures `tests/fixtures/real/fortinet/fortigate60f_7.6.8_multivdom/`): the login names no VDOM, only `get system status` does (`Virtual domain configuration: multiple`, `Current virtual domain: <name>`, `root` for a global administrator); outside a VDOM context every per-VDOM `get` answers `-61` and every `diagnose` `-1`; inside `config vdom` / `edit <vdom>` the device prints `current vf=<vdom>:<index>`; a read-only profile has no `diagnose` at all (`Unknown action 0`); `diagnose sys session list` lists the sessions of every VDOM and `diagnose sys session stat` prints device-wide counters in every VDOM; `get system interface` and `get system interface physical` list the interfaces of every VDOM without a VDOM field, and only `show system interface` (`set vdom`) names the owner. Per-VDOM data is therefore never presented as data of the whole device:

- **Scope.** The FortiOS read path (`ssh_read`, `switch_read`, the FortiGate reads of `locate_endpoint`, `triage_routing`, `triage_health`, `triage_vpn`) takes the VDOM mode and the current VDOM from the identity read it already makes. With `Virtual domain configuration: disable` nothing changes; results additionally carry `vdom_mode: "disable"` and `vdom: "root"`. With `multiple`, a per-VDOM read runs only when the session VDOM (`Current virtual domain`) is enrolled in the target's `diagnostic_vdoms`; it then runs in one SSH session inside `config vdom` / `edit <vdom>` / the catalogue command / `end`, and is answered only when `edit` printed `current vf=<vdom>:<index>` for exactly that VDOM and the prompt shows it. No new tool parameter: the VDOM read is the VDOM of the login (`root` for a global administrator), as for `fortios_diagnostics`. A status without exactly one `Virtual domain configuration` line (`disable` or `multiple`), or in `multiple` without exactly one `Current virtual domain` line, is unverified: the status read itself is answered unlabelled, every other read is refused with `vdom_unverified` and the triage tools stop after `system_status`; an incomplete identity is never taken for a no-VDOM device.
- **Labels.** A multi-VDOM result carries `vdom_mode: "multiple"`, `vdom`, `vdom_index` (from the marker) and `data_scope`: `vdom` for per-VDOM data; `device` for `session_stats` and `system_status` (measured device-wide counters) and for the global system state reads (resources, CPU, memory, disk, `system_top`, HA, NTP, FortiGuard/autoupdate), which describe the whole device; `all_vdoms` for `system_interfaces`, `physical_interfaces` and `interface_vlan_ids` (`show system interface`) when read raw through `ssh_read`; `unverified` for `lldp_summary` (ports of any VDOM, scope not measured). A multi-VDOM `switch_read` and `locate_endpoint` record names the session `vdom` only when its owner is verified (data scope `vdom`, or an interface assigned from `set vdom`); rows that cannot be assigned are never labelled, the table is refused with `vdom_membership_unverified`; `locate_endpoint` vantage entries carry `vdom_mode`, `vdom` and `data_scope`.
- **Refusals** (`ok: false`, no device data): `vdom_scope_required` (multi-VDOM and the session VDOM is not in `diagnostic_vdoms`; nothing per-VDOM was sent; `get system status` itself is still answered and labelled), `vdom_not_found` (the same refusal when the status proves that no enrolled VDOM exists: it counts exactly one VDOM, `Virtual domains status: 1 in NAT mode, 0 in TP mode`, which is the session VDOM; with more VDOMs the status names none of them and the code stays `vdom_scope_required`), `vdom_unverified` (the status names the mode or the current VDOM ambiguously), `vdom_context_unverified` (no matching `current vf=` marker or prompt), `vdom_membership_unverified` (see interfaces below), `vdom_admin_global_scope_unavailable` (a per-VDOM administrator asked for data beyond its VDOM, see below), and `permission_denied` with `reason: diagnose_not_permitted` when a `diagnose` query answers only `Unknown action 0` in the verified VDOM context (a profile without diagnose, measured for `super_admin_readonly`): a refusal, never an empty table. `switch_read` reports these as the table `status` (`permission_denied` for `vdom_scope_required`, `vdom_not_found` and `vdom_admin_global_scope_unavailable`, otherwise `unparsed`) with `error_code`.
- **Per-VDOM administrator.** An account with `set vdom <one VDOM>` logs in only through an interface of its VDOM and manages only that VDOM ([Fortinet, FortiOS 8.0.2 Administration Guide, Create per-VDOM administrators](https://docs.fortinet.com/document/fortigate/8.0.2/administration-guide/32293/general-configurations)). Measured on the 60F 7.6.8: it answers `config vdom` with `Unknown action 0`, its status names its own VDOM, and its per-VDOM commands answer right after the login, where a global session answers `-61`. After a refused `config vdom` the Helper reads, in the same SSH session, `get system status` (must name exactly the session VDOM; otherwise nothing more is sent) and the probe `get system arp` (must answer its table without a refusal; never returned); only then the read runs directly in the login context, labelled like a context read but without `vdom_index`. Otherwise the read fails with `vdom_context_unverified`, so a global account that may not enter `config vdom` gets the same result as before. Reads whose data is not limited to the VDOM (`session_stats`, the global system state reads, `physical_interfaces`, `system_interfaces`, `interface_vlan_ids` and the `switch_read` tables built on them) are refused with `vdom_admin_global_scope_unavailable` before their command is sent; the error advises a target with a global account. The check covers every command of the read, the `show system interface` membership join too: `switch_read` `lldp_neighbor` with `interface_vlan_ids` enabled is refused as a whole before any command is sent, without the join it is `vdom_membership_unverified`. In `triage_health` the six global steps (refused `config global` in a session proved as above), `session_stats` and `physical_interfaces` are missing with `reason: vdom_admin_global_scope_unavailable` and its `error_code` and `error` (as is `ha_checksum`, skipped after the refused `ha_status`), never `device_cli_error`; after the first proof the triage refuses the other such steps without opening another session. Covered by automated tests on the measured outputs and verified live on the FortiGate-60F 7.6.8 build3744 on 2026-11-15 (source 7bec0b7, 112/112 checks passed): logged in through an interface of its VDOM, it read ARP, routing and IPsec of its own VDOM in its login context (`data_scope: vdom`, no `vdom_index`), identical to the CLI of the same account; reads beyond its VDOM returned `vdom_admin_global_scope_unavailable` and a request for another VDOM `vdom_scope_required`.
- **Interfaces.** In multi-VDOM `switch_read` `ip_interface`, `interface` and `lldp_neighbor` assign every row to its VDOM from `show system interface` read in the same VDOM context (the command of the `interface_vlan_ids` query, which must be enabled; only interface names and `set vdom` values are used, the text is never returned; its projection is cited as an `interface_vlan_ids` source). Only rows of the session VDOM are returned, `other_vdom_records` counts the rows of other VDOMs that were left out. Without `interface_vlan_ids`, or when an interface has no single `set vdom`, the table is `unparsed` with `error_code: vdom_membership_unverified`, no records and the warning `interface_vlan_ids_join_not_enabled` where it applies. The `vlan` table and `ssh_read` `interface_vlan_ids` take the owner from the `set vdom` of each VLAN entry before the projection drops it: only VLAN interfaces of the session VDOM are projected (`data_scope: vdom`, `other_vdom_records` counts the others); a VLAN entry without a single `set vdom` refuses the read with `vdom_membership_unverified`.
- **Triage.** `triage_routing`, `triage_vpn` and `triage_health` stop after `system_status` with `error_code: vdom_scope_required` or `vdom_not_found` (`verdict: incomplete`, `vdom_mode`, `current_vdom`) when the session VDOM is not enrolled. Otherwise every later read runs in the verified VDOM context, and a read that does not carry that VDOM is missing with `reason: vdom_unverified`, so `no_fault_in_checked_data` is given only for data of the verified VDOM. The results carry `vdom_mode` and `vdom`; `triage_routing` and `triage_vpn` also `current_vdom`. In multi-VDOM `F-VPN-NOT-FOUND` names the VDOM (`... in VDOM <vdom>`), because the tunnel summary lists only the tunnels of the current VDOM. In multi-VDOM `triage_health` keeps the scope of every part: `data_scopes` maps each checked read to `device` or `vdom`, `chain.sessions.data_scope` is `device` (the session counters of the whole device), and each finding carries the `data_scope` of its data. The physical ports (`get system interface physical` lists every VDOM's ports) are assigned from `show system interface` read in the same VDOM context (`interface_vlan_ids` must be enabled); only the ports of the session VDOM are `chain.links.physical`, `chain.links.other_vdom_ports` counts the others, and without an assignment for every port the step is missing with `reason: vdom_membership_unverified` (verdict `incomplete`). FortiOS refuses the global system state commands inside a VDOM context (`-61`, measured on the 60F 7.6.8), so in multi-VDOM `triage_health` reads `performance`, `conserve_state`, `ha_status`, `ha_checksum`, `ntp_status` and `autoupdate_versions` each in its own SSH session inside `config global` (verified by an accepted `config global` and the `<host> (global) #`/`$` prompt, as FortiOS prints no marker there) and reports them with `data_scope: device`; an account that may not enter `config global` gets these steps missing with `reason: permission_denied` (another prompt: `vdom_unverified`), never data from another context, and the verdict is `incomplete`.
- **Sessions.** The `fortios_diagnostics` `sessions` recipe on a multi-VDOM device (selector `vdom` = the session VDOM, as before) enters `config vdom` / `edit <vdom>`, checks the interface owner and sets the filter there, adds `diagnose sys session filter vd <index>` and refuses the result (`ScopeRefused`, filter restored) when any listed session block does not carry `vd=<index>`. A profile without diagnose gets `PermissionRefused` (`the account profile has no diagnose commands in this VDOM ...`) before any filter is set.
- **Still refused / not qualified.** `triage_flow` keeps refusing multi-VDOM (`config_platform_not_supported`): a VDOM-scoped account could not log in through an interface of another VDOM in the measurement (`name_invalid`, and three failures locked the source address out for 60 s for every account), so a VDOM-scoped login is not qualified for them; the context read is measured for a global `super_admin` and `super_admin_readonly` only, the per-VDOM administrator's login context as described above. Reading a VDOM other than the login VDOM, `config global` catalogue reads (other than these `triage_health` steps) and the other diagnostic recipes in multi-VDOM are not part of this scope. Separately, full `config_read` reads the global/VDOM structure as visible to the account, with `config_scope: device-account-visible` and `vdom-coverage-not-verified`; it selects no VDOM context and does not assign the capture to a single VDOM.

## Catalogue pages

Call read_query_catalog with no arguments for the first 25 queries, then repeat
with the returned next_offset until it is null. Keep platform and query_prefix
unchanged while paging. The queries and query_metadata objects retain their
platform/query grouping; total counts all matching queries, returned counts this
page, and offset/next_offset identify query positions in platform/name order.

For example, {"platform":"fortios","query_prefix":"system_","limit":10} lists
matching FortiOS queries. Platform aliases use the existing Helper mapping;
FortiOS is reported under fortinet. `query_prefix` accepts up to 64 lowercase
ASCII letters, digits and underscores (`^[a-z0-9_]*$`). Omit it or use an
empty string to match all query names.
Limit is a strict integer from 1 to 100. Pages also stop before their serialized
data exceeds 48,000 bytes, so fewer than limit entries may be returned.
A single oversized entry fails explicitly. No entry is split or silently lost.

catalog_sha256 identifies the complete catalogue and metadata revision, independent
of page/filter. If it changes while collecting pages, restart from offset zero.
An offset equal to total returns an empty terminal page; offsets beyond total,
unknown platforms and malformed filters are refused. This control tool needs
no target, credential or device connection and grants no query authorization.


## SSH read pages (`ssh_read`, `schema_read`)

Every fresh `ssh_read` on FortiOS/FortiADC verifies the live product identity with `get system status`; confirmed identities are never cached. The identity check and the query run in one pinned interactive SSH session; the public key and fingerprint come from enrollment. Connection starts to one target are spaced by at least five seconds; latency depends on the target and queue. `system_status` itself is the live probe. An eligible diagnostic may open one additional pinned session solely to verify or restore diagnostic state. FortiADC `certificate_inventory` differs: it needs a password credential, verifies the product through `platform/info` over the pinned HTTPS management connection, and its SSH read only adds the ACME state; when that SSH read fails or is refused, the inventory is still returned and `missing` names `acme_status`.

For Linux targets, fresh `ssh_read` calls also verify identity with `uname -a` before the requested query (one extra SSH connection, except for the `kernel` query, whose `uname -a` is the probe itself). An invalid Linux identity is refused with `product_identity`; responses include `normalized` and `status`. The identity probe is not charged separately to the per-target rate limit: a fresh `ssh_read` costs one slot; cached continuation pages cost none. Identity validation requires a recognizable Linux `uname -a` line with a hostname and kernel version, not just a `Linux` prefix.

The first call (`offset=0`, `content_sha256` omitted or `null`) fetches a fresh capture with the identity verification described above and returns one page with `total_bytes`, `returned_bytes`, `offset`, `next_offset` (`null` after the last page), `complete` and `content_sha256`. To read the next page repeat the same call with `offset=<next_offset>` and the `content_sha256` of the first page; it is served from the stored result, contacts no device and is not counted by the rate limit. The stored result lives 120 seconds in process memory and is dropped on restart or upgrade.

FortiOS reads in the pinned Fortinet session (except the two DNS cache reads, which read the same session up to its prompt) and the exec reads of the normalized Switch Engine, IOS/IOS XE, NX-OS, EOS, Junos and Linux profiles (`ssh_read`, `switch_read`, `locate_endpoint`) replace only known secret literals, longest first, before and after converting `\r\n` to `\n`; the literals include original, LF and carriage-return-free forms. This preserves configuration syntax for `schema_read`, which parses the result and redacts its structured values. `ssh_read`, triage, `switch_read` and `locate_endpoint` then apply the full redaction rules in their callers before hashing and paging. Full output redaction always includes original, LF and carriage-return-free forms of known secrets, protecting PTY, prompt and sequence reads too. Thus `content_sha256`, the byte counts and offsets describe the returned text. FortiADC reads do not use this conversion; the Fortinet session and other PTY reads remove line-end carriage returns. The change applies to newly fetched captures; snapshots are process-local and expire after 120 seconds. Canonical output cleanup also removes lone `\r` characters before hashing and delivery.

When a managed switch refuses `managed_switch_stacking` or `switch_source_guard`, the answer carries the masked device text with the reason, for example `is not a stacking switch`.

A continuation (`offset` > 0) is refused before any device contact, as a tool error (`isError: true`, not a JSON-RPC `-32603`), with a structured result `{"ok": false, "error_code": ..., "error": ..., "restart_offset": 0}` (`schema_redaction_unverified` is the one refusal that omits `restart_offset`):

| `error_code` | Meaning | What to do |
|---|---|---|
| `ssh_pagination_snapshot_required` / `schema_pagination_snapshot_required` | `content_sha256` is missing, `null` or not 64 lower-case hex characters. `error` is `SSH pagination needs the content_sha256 of its first page; restart at offset 0` (`schema pagination ...` for `schema_read`) | copy `content_sha256` and `next_offset` from the first page |
| `ssh_pagination_expired` / `schema_pagination_expired` | no stored result for this hash (older than 120 s, wrong hash, other arguments, already read to the end, restart), or the stored text contains a secret that became known after its first page, for example another target's credential used in the same session. A secret that does not occur in the stored text, such as one from reading another target between two pages, does not expire it | restart at `offset=0`; a different operation is never replayed automatically |
| `schema_redaction_unverified` | `schema_read` only, on the first page: the redacted report could not be proven free of every known secret (for example a secret that spans JSON punctuation between two values), so it was withheld on purpose. The result has no `restart_offset`, because reading again gives the same refusal. `error` is `schema redaction could not be verified; report withheld` | do not retry unchanged; narrow `path`, `view`, `vdom` or `owners` to what is needed, or ask the operator to check the configured values |

Check `isError` and `error_code`; do not parse `-32603`. The codes are new, the texts are unchanged.

### What `content_sha256` and the offsets describe

`ssh_read` applies the Helper engine, proxy and worker redaction rules to the whole output before storing, hashing and splitting it. This canonical redaction includes all known target, session and transport secrets, passed through the private proxy-to-engine handoff before hashing or paging. A secret split across page boundaries is therefore already hidden in the complete output. The proxy and worker retain their response redaction as a second layer. In `standard` mode, the following masking examples describe the redacted text. In the default `strict` mode, Helper also applies the [query visibility rules](../../../docs/security/disclosure-modes.md) before paging. `content_sha256` is the SHA-256 of the complete text in the effective mode in UTF-8. `total_bytes`, `offset`, `next_offset` and `returned_bytes` count bytes of the same text. Concatenating the successful pages' `untrusted_device_output` as UTF-8 produces exactly that length and hash. Take `next_offset` from the previous page.

- Response redaction masks the values of the [secret classes](../../../docs/security/secret-classes.md) and retains the credential keywords; from 1.0.19 device logs also get [failed-login pseudonyms](../../../docs/security/secret-classes.md#behavior): `set password` and `set passwd` values become `[REDACTED]`, `password: x` becomes `password: [REDACTED]`. A BGP community, route target or extended community (`Community: 65000:100`, `Extcommunity: RT:65000:20`, route-map `set community 65000:100 additive`, the `community` of a JSON BGP path) is returned; `community` is a secret only in SNMP syntax (`snmp-server community`, `snmp community`, `rocommunity`, `SNMP community string is:`, `bad community name (…)`, a `community` key in an SNMP object). Sudoers `NOPASSWD:` and vault references such as `<vault-secret:NAME>` stay visible. A Proxmox `PVEAPIToken=` assignment keeps its token ID and masks its value, including without an authorization header. Canonical, value-free numbered markers such as `set psksecret <REDACTED:credential#1>` and `set community <REDACTED:credential#1>` survive; a marker with trailing credential text does not. In SNMP configuration, `set community` and SNMP `set name` hide the full value through the end of the line, including numeric and unquoted values. A route-map command such as `set community 65000:100 additive` keeps the BGP list and its options. SNMP community strings, including FortiOS/FortiADC `set name` in SNMP community blocks and Switch Engine community commands, are hidden. SNMP context is recorded on the original text (LF, CRLF or CR), including blocks after unmatched outer `config`/`end` lines; the original credential ranges are carried through the helper → proxy → worker chain before masking, so legacy quote or cross-line matches cannot reveal a credential hidden by 1.0.6. A value-less `unset password` deliberately keeps the following line (`next`/`end`); it carries no credential. Terminal controls are removed between complete passes. A JSON output whose string values hold CLI account lines (`username … secret|password …`, `enable secret|password …`) keeps its structure and its other values: the credential values are hidden, together with every secret-class value of a key or a string value that the 1.0.8 rules hid. In `enable secret|password` and `username … secret|password` lines the hidden value is the one after the type: a number (`enable secret 9 …`), an algorithm name (Arista EOS `enable password sha512 …`, also `sha256`, `scrypt`, `pbkdf2`, `md5`, `sha1`), any word directly followed by a `$…` hash, after `level N` (`enable secret level 15 5 …`) and after IOS XE `algorithm-type …` (`enable algorithm-type scrypt secret …`); an `enable` line without a known type hides its first two tokens (an unknown type word and its value, or ASA `enable password <hash> encrypted`). This holds in plain text, after a prompt (`R1(config)#enable …`), inside JSON string values and in the Helper's standalone redaction; a type word that the 1.0.8 rules hid stays hidden, so a plain `enable secret sha512 <hash>` becomes `enable secret <REDACTED> <REDACTED>`. A bare wrapped `secret|password <algorithm> <hash>` line is hidden by the response chain (proxy rule). A JSON string that itself holds a JSON document keeps its structure the same way. The historical credential floor applies to classified string values in JSON. A known secret that crosses JSON tokens masks the affected string parts and scalar values. Colliding keys receive distinct suffixes so every record remains present. The output is withheld (`redaction could not be verified; output withheld`) only when the redaction layers do not settle.
- `content_sha256`, `total_bytes`, `offset`, `returned_bytes`, `next_offset` and `complete` are typed protocol metadata computed by the engine. The proxy and worker keep them unchanged in both `structuredContent` and the JSON text, even when a known secret equals a byte count or occurs in the hash. Fields of another type or shape remain subject to redaction. This metadata protection applies to both paged tools.
- For both paged tools, the worker compares the final page text and all six metadata fields with the engine result in both representations. A changed page is withheld with `error_code: page_changed_by_redaction`, `restart_offset: 0` and `changed_fields` containing only field names. Restart with a different `max_bytes` if the text changed, for example where a page boundary cut a redaction marker.
- A page of `ssh_read` that is not the last one ends after the last newline inside it, so `returned_bytes` can be smaller than `max_bytes` and a redaction marker on a line (`Passphrase = [REDACTED]`) is not cut. The cut keeps UTF-8 characters whole and `offset`, `next_offset` and `returned_bytes` count the bytes the client receives; `content_sha256` and `total_bytes` do not depend on `max_bytes`. Only a page without any newline, such as a very long single line, is cut at the byte limit and can be withheld as above. A page of `schema_read` that is not the last one ends after the last comma outside a JSON string before the first byte a later layer would change (at most 16 tries), so neither that page ends nor the next one starts inside a key, a value or a marker. A page that cannot be made stable that way is still withheld.
- Both tools’ hashes and offsets can differ from 1.0.6. Restart at offset 0 after an upgrade; stored results do not survive a restart. Triage source digests use the same whole-output redaction.

`schema_read` redacts the report tree before serializing it as JSON, then stores, hashes and pages that complete document. Secret field values, including arrays or objects under a secret key, become a JSON string marker; a scalar that any redaction rule changes is hidden as a whole. With `view=show`, the textual `show` copy of an object whose attributes are redacted is rebuilt from the redacted attributes; a line that the rules still change becomes `[REDACTED]`. All known target, session and transport secrets are included. The engine then applies the proxy and worker response redaction to the document until it changes nothing more, as text, because that is how they judge a page: a value under a key that the proxy recognises by its name, such as `fortitoken` or `psksecret`, is the proxy marker `<REDACTED>`. The layers judge a document that fits in one page as JSON and would change such a value again, so that document is sent in more than one page. The worker checks the final page against the engine page. Concatenating successful pages yields valid JSON with the reported `total_bytes` and `content_sha256`, stable across `max_bytes`. If a later layer still changes a page, it is withheld with `page_changed_by_redaction`; the client must restart at offset 0.

Account and AAA credential lines (for example `username NAME password VALUE`) are also found inside JSON string tokens, including JSON text nested in a string, where an escaped newline is not a line start. Only the credential value inside the token is replaced; the rest of the document keeps its bytes. A range supplied by the historical redaction floor retains its parts inside JSON string tokens; the document is withheld as a whole when its redaction cannot be verified, for example when the nesting is too deep to check: `redaction could not be verified; output withheld`, for `schema_read` `schema_redaction_unverified`. In the worker an embedded document with a repeated key, a key that holds a secret, or a private key or known secret written across string tokens is not withheld either: each value is redacted, and a spanning private key or known secret masks overlapping string content and replaces overlapping non-string scalar tokens with a redaction marker.

## Reading the whole FortiOS configuration (config_read)

This guide describes the current behavior for FortiOS targets. Inventory fields
and capture limits are in [Optional configuration captures](../../../docs/helper-configuration.md#optional-configuration-captures)
and [Semantic full configuration redaction](../../../docs/helper-configuration.md#semantic-full-configuration-redaction).

### Enable it for one target (opt-in)

Nothing is readable until the target opts in. In the existing `helper.read_inventory`
object of the alias, set `"config_access": ["read"]` for `config_read`, or
`["read", "compare"]` to add `config_diff`; `compare` without `read` is refused at
load time. Leave the field out to disable both tools. The same opt-in applies to the
Switch Engine, Cisco IOS, IOS XE, NX-OS and Arista EOS full captures (`platform` exactly
`exos`, `cisco_ios`, `cisco_xe`, `cisco_nxos` or `arista_eos`, matching the
target's enrolled platform): `config_diff` needs both `read` and `compare`. The `helper` section itself,
next to `read_inventory` and not inside it, must set
`"fortios_output_standard_verified": true` (a FortiOS read is refused while it is
`false`); the target must also use the `fortinet` SSH platform with a pinned host key, and allow the SSH
port in its egress policy. A client never sends credentials or `auth_context`.

For FortiOS, the device account stays read-only. Its profile must allow CLI get and CLI show
(`cli-show enable`) and keep `cli-config` disabled ([account model](../../../docs/account-model.md)).
An account that can authenticate but is refused `show` produces a failed capture,
not an empty configuration. For Switch Engine, Cisco and Arista configuration reads,
see the [accepted identities and device-rights limits](../../../docs/helper-configuration.md#configuration-captures-on-switch-engine-cisco-and-arista):
a read-only catalogue account may refuse the configuration read; numeric privilege
does not prove read-only access.

### Cisco configuration sections

On IOS, IOS XE and NX-OS, set `redaction="full"` with `include_all=false` and
select `section="interface"`, `"interface NAME"`, `"vlan"` or `"vlan ID"`.
Use the full interface name from the device. For IOS and IOS XE, leave interface
qualifiers such as `point-to-point`, `multipoint` or `type tunnel` out of the
selector. The matching line still displays its qualifier. A matching NX-OS VLAN range or list
is returned as one stanza. In `standard` mode, Helper selects stanzas from the
running capture with secret values masked.
In the default `strict` mode, Helper applies the platform allowlist before returning
the text or selecting a Cisco section. It can replace additional lines or values with markers.
Helper returns the matching header and its indented configuration lines from the
selected view. It skips blank lines and indented `!` separators. The next top-level
line closes the stanza, except for a standalone `!` on NX-OS.
`section_matches` counts matches in the selected view. Zero matches means the
requested stanza was absent from the view. Redaction counts come from the original capture.
Snapshot pages repeat the same selector and options. Whole captures remain
the input for configuration comparison and baseline approval.

On NX-OS, a named Ethernet interface such as `section="interface Ethernet1/3"`
also accepts `include_defaults=true`. The Helper then reads only that interface
with `show running-config interface Ethernet1/3 all` and displays the allowed
lines the device printed, including defaults, with secret values masked. The capture has no end marker
or verified line count, so projected NX-OS reads report `capture_complete: false`.
IOS and IOS XE section reads report only the values in `show running-config`.
Replay of captured virtual running configurations covers structured section selection.
Fixtures also cover the targeted NX-OS read with defaults. Physical-device testing is pending.

### Ruckus Unleashed configuration snapshots

Set `helper.read_inventory.config_access` to `["read"]` for capture or
`["read", "compare"]` for comparison on a target enrolled as `ruckus_unleashed`.
With the pinned SSH target, call
`config_read(target, platform="ruckus_unleashed", section="all", include_all=true, redaction="full")`.
Keep `include_defaults` at its default `false`. The Helper runs `show config`
through the Unleashed PTY and stores all sections the account can read, with only
secret values masked. The default `strict` view can hide additional lines or values.
`capture_complete` describes the CLI capture. Account
visibility is unverified, so `configuration_complete` is false.
A missing required block returns `incomplete_output` with no snapshot ID.

Use `snapshot_id`, `next_offset` and the original capture parameters for pages.
`limit` is 1–48,000 bytes. Optional literal filters use the same `contains`,
`context`, `content_sha256` and `filter_sha256` parameters as other full captures.
Call `config_diff(target, platform="ruckus_unleashed", base_snapshot=<id>, other_snapshot=<id>)`
with two IDs from the same target, firmware identity and redaction version.
New captures use `ruckus_unleashed-full-2` and `redaction_version: 2`.
Existing version 1 records remain readable under their original profile. To
resolve `redaction_version_changed`, take two fresh captures before comparing.
Optional `offset` and `limit` page the line diff. `identical` reports equality of visible redacted text
and `hidden_lines_compared` is false. A capture whose firmware identity comes from an earlier call names the time of
that read in `firmware_read_at` of `base_capture` or `other_capture`.
For Ruckus Unleashed, `config_diff` accepts two compatible snapshot IDs, including
retained backups. Ordinary reads stay in memory. Approved baselines are unavailable.

### Choose the read mode

| Goal | Arguments (besides `target`, `platform="fortios"`) | Device command |
|---|---|---|
| One section, short | `section="system interface"` or another [allowlisted FortiOS section](../../../docs/helper-configuration.md#optional-configuration-captures) | `show <section>` |
| Configured switch-port VLANs | `section="switch-controller managed-switch", redaction="full"` | `show switch-controller managed-switch` |
| SSID VLAN and forwarding configuration | `section="wireless-controller vap", redaction="full"` | `show wireless-controller vap` |
| Whole configuration | `section="all", include_all=true` | `show` |
| With default values | `include_defaults=true` with a section or the whole-configuration arguments | `show full-configuration [<section>]` |

`redaction="full"` is the default and the only accepted value (`redaction="minimal"`
is refused with `-32602`, category `redaction_profile_removed`). Any other `section`/`include_all`
combination is refused before a device command. In `standard` mode, the read can show
names, addresses, policies, comments and fields outside the policy after masking
secret values (secret fields, the SNMP community, ENC ciphertext with its `ENC`
prefix kept, hashes, private keys, known secrets of the target and secret-class
values inside free text). In the default `strict` mode, the client sees
`<UNVERIFIED:unclassified-field>` for unclassified values outside the public field list.
The read reports how much was visible. On a multi-VDOM device it reads the
global/VDOM structure as visible to the account,
with `config_scope: device-account-visible` and the visibility limitation
`vdom-coverage-not-verified`. It selects no VDOM context and does not assign the
capture to a single VDOM.

The measured configuration builds are FortiOS 7.6.8 build 3744 and 8.0.2 build 0251.
For another build, the response reports `firmware_support.status` as `untested`
and names the selected version in `policy_firmware`. The read uses that policy
for secret fields and secret names.
Every successful read reports `redaction_version` (2 since 1.0.18).
Helper 1.0.23 refuses FortiOS records from 1.0.17 and 1.0.18, including reads
with the former `minimal` profile.
`config_read` and `config_diff` by snapshot ID return `config_snapshot_redaction_changed`.
A comparison against such a baseline returns `config_baseline_unavailable`.
Take a fresh capture or backup and approve a new baseline as needed.

### VLAN, switch-port and Wi-Fi relationships

FortiOS read-only accounts use the `wifi_*` read set described in [Wi-Fi reads for a read-only account](#wi-fi-reads-for-a-read-only-account). It supplies no live station list and no client RSSI.

Use `redaction="full"` for all three configuration reads. In `standard` mode,
`system interface` maps interface names to VLAN IDs, `switch-controller managed-switch`
shows native, allowed and untagged VLANs, and `wireless-controller vap` shows
SSID, configured VLAN and local-bridging mode.
The default `strict` view can hide additional lines or values. These are configured
relationships: they do not show that a VLAN currently passes traffic on a port,
that a port is up, or which VLAN a client is in. Correlate them with the
managed-switch MAC/LLDP and wireless
station/VAP reads to locate the actual client and AP uplink. A station VLAN of
zero or a VAP without a VLAN ID does not establish a client VLAN; keep the
forwarding mode and interface relationship visible instead. Wi-Fi passphrases
remain redacted. The two controller sections require the full semantic mode.

### Pages and snapshots

A successful capture stores the redacted result in process memory and returns
`snapshot_id`, `content_sha256`, `total_bytes`, `returned_bytes`, `offset` and
`next_offset` (`null` after the last page). `limit` is 1-48,000 bytes. To read the
next page repeat the same call with `snapshot_id` and `offset=<next_offset>`, keeping
`section`, `include_all`, `redaction` and `include_defaults` unchanged. Such a call
is served from the stored capture and contacts no device, so all pages come from
one device read and carry the same scope fields. A different section, option, target
account, expired snapshot (24 h) or invalid offset fails explicitly; start again
with a new capture. The first call must use `offset=0`.

In `strict` mode, Helper projects the snapshot before filtering, paging or comparing it.
Hashes and offsets refer to the projected view. Restart at offset 0 after a mode change.

In `standard` mode, `snapshot_sha256` identifies the whole stored text. For an
unfiltered read, `content_sha256` and `total_bytes` describe that text. With
`contains`, they describe the filtered text. Joining the `untrusted_device_output`
of all pages in `offset` order reconstructs the requested view.
A page that is not the last one ends after its last line feed, so `returned_bytes`
can be smaller than `limit`. Only a page without any line feed is cut at `limit`.

Before hashing and paging, the engine applies proxy and worker response redaction
to the whole text, in order, until it stops changing. In `standard` mode,
each `set password <value>` line arrives as `set password [REDACTED]` (likewise
`passwd` and `secret` retain their keywords); a canonical numbered PSK or community
marker such as `<REDACTED:credential#1>` remains intact, while unmarked community
values become `<REDACTED>`, and `token: ...` inside a public value as `[REDACTED]`; hidden values
remain at least as protected as in 1.0.6; `credential_redactions` counts only the values the engine itself hid. A
value-less `unset password` line and the line after it stay unchanged. As for
`ssh_read`, the page metadata (`content_sha256`, `total_bytes`, `offset`,
`returned_bytes`, `next_offset`, `snapshot_sha256`, `filter_sha256`) of `config_read`
and `config_diff` is kept out of response redaction, and a page that a later layer would
still change is withheld with `error_code: page_changed_by_redaction`; restart at
offset 0, with a different `limit` if the page text changed (for example a page that
starts inside a line). NetOps 1.0.6 let the response redaction rewrite such lines after
the hash was computed, so a joined export could be shorter than `total_bytes` and miss
lines such as `next` or `end`. The Auditor reads a `[REDACTED]` line as no attribute.

`contains` and `context` search the already redacted lines of a snapshot; see
[Find lines in a redacted configuration](../../../docs/helper-configuration.md#find-lines-in-a-redacted-configuration).

To compare, take two captures with identical arguments and call
`config_diff(target, platform="fortios", base_snapshot=..., other_snapshot=...)`.
It reads no device and pages with `offset`/`limit`. For full captures the response
adds `base_capture` and `other_capture`, which repeat each capture's scope fields.
Captures that differ in section, firmware, redaction profile, `include_defaults`
or scope metadata are refused. `identical=true` means only that the visible redacted
text is equal; it says nothing about hidden credentials or parts the account could
not see.

`config_diff` also compares two `exos`, `cisco_ios`, `cisco_xe`, `cisco_nxos` or
`arista_eos` captures of the same target. For these platforms, FortiOS and FortiADC,
Helper uses a shortest line edit script (Myers) on the stored redacted text in
`standard` mode and on the projected text in `strict` mode. One insertion produces
one added line. FortiOS and FortiADC full captures ignore credential marker numbers
when matching lines.
The line diff returns `config_diff_limit_exceeded` if it exceeds 3000 edits,
the work limit or its memory budget. Memory checks outside the line diff,
including preparation of `strict` views, can instead report a configuration
memory error. No partial diff is returned. For `redaction_version_changed`, take a fresh pair of captures.

In `standard` mode, these comparisons return an empty `secrets_changed` list with its
count and paging fields. In `strict` mode, Helper compares the projected views and omits
`secrets_changed`, `secrets_changed_count`, `secret_offset` and `next_secret_offset`.
On Switch Engine, Cisco and Arista, `hidden_lines_compared` is false. In `standard`
mode every line is compared with secret values masked. A change to a masked value
can still change the IOS or IOS XE `Current configuration : N bytes` header.
Capture counts such as `unverified_count` and `credential_redactions` in
`base_capture` and `other_capture` can differ.

For Cisco and Arista redaction version 1 records, `config_read` and `config_diff`
by snapshot ID return `config_snapshot_redaction_changed`. A comparison against
an approved baseline of that version returns `config_baseline_unavailable`.
Take a new capture and approve a new baseline.
A Switch Engine record of the earlier profile cannot be compared with new captures.
For Switch Engine, Cisco and Arista, captures that differ in section, firmware (EOS includes the image
build), redaction profile, `include_defaults` or `config_scope` are refused with the
unchanged text `configuration snapshot section, firmware or profile mismatch` and
`error_code: config_snapshot_incomparable` (no `restart_offset`); take a new pair of
captures with the same arguments. When the session learned a secret after either
capture, so that the response redaction would change its stored text, the diff is
refused with `error_code: config_snapshot_redaction_changed`, as a `config_read` page
from that snapshot is; take a new pair of captures.

### What the scope fields mean

Each page of a full FortiOS capture and each side of `config_diff` includes the following fields.

| Field | Meaning |
|---|---|
| `capture_complete` | `true`: the device stream ended with valid grammar and was stored |
| `configuration_complete` | `true` only when the whole device configuration is shown as visible; see below |
| `config_scope` | `single-vdom-device`: the status output reported exactly `Virtual domain configuration: disable` and the capture does not declare more than one VDOM. A different status or multiple captured VDOMs gives `device-account-visible` with `vdom-coverage-not-verified`: the result covers only what this account could see |
| `identity_scope_verified` | `true` only for the single-VDOM case above |
| `visibility_limitations` | list of reasons why completeness is not claimed; empty when complete |
| `credential_redactions` | number of credential values masked during capture |

For new FortiOS and FortiADC captures, `unverified_count` and `unsupported_format_count`
are zero and `unverified_truncated` is false. In `standard` mode, reads and comparisons
include an empty `unverified_fields` list. In `strict` mode, they omit it.
Strict markers add neither capture counts nor visibility limitations.

Values of `visibility_limitations` for new FortiOS captures:

| Value | Reason |
|---|---|
| `vdom-coverage-not-verified` | the device did not report single-VDOM mode, or the captured `config vdom` block declares more than one VDOM; `config_scope` is `device-account-visible` |
| `account-rights-not-verified` | the capture does not prove that the enrolled login has exactly one global access profile with `cli-show enable` and `read` or `read-write` in every configuration group, with no profile/VDOM override, wildcard or remote authentication |
| `requested-section-only` | a section other than `all` was requested |

Values of `visibility_limitations` for new FortiADC captures (FortiADC-KVM 7.6.7 build 0676):

| Value | Reason |
|---|---|
| `system`, `networking`, `load-balance`, `log`, `link-load-balance`, `global-load-balance`, `security`, `share-resource`, `user` | the access profile of the enrolled login has `none` for this area |
| `access-profile-unverified` | the capture does not prove the rights of the enrolled login. Helper needs exactly one matching `system admin` entry with one `access-profile` listing all nine areas and `is-system-admin` absent or `no`, or with `is-system-admin yes` and no `access-profile`. In either case, `accprofile-override` must be absent or `disable`. Object views always report this limitation. |
| `vdom-unverified` | the whole capture has no VDOM entry, or an object view was requested |
| `vdom-override-unverified` | the login's entry sets `vdom-override` to anything but `disable` |
| `requested-section-only` | as for FortiOS |

`configuration_complete` is `true` only when the list is empty. For a complete
FortiADC capture, Helper requires one VDOM and verified rights for all nine areas.
A system administrator can meet the rights check without an access profile.
Multiple VDOM entries cause Helper to refuse a whole capture. Object views
always have limited visibility. Paging and `config_diff` never re-read rights from the device.

### Why a restricted account gets an incomplete result

On FortiOS, `show` returns what the logged-in account is allowed to read, and a finished,
well-formed stream does not prove that this was everything. The product therefore
cannot tell from the output alone that something is missing, for example with a
profile that is not global-scope, lacks `read` in a configuration group, or hides
`system admin` or `system accprofile` from the account.
It does not guess: such a capture is stored and returned with
`configuration_complete=false` and `account-rights-not-verified`, and a
multi-VDOM device additionally gets `vdom-coverage-not-verified`. A profile name,
even a built-in one, is not accepted as proof. If the device refuses `show`, the
identity probe or the stream fails, the call is refused and no snapshot exists.

For a global/VDOM device the stored text and the `standard` view keep the
`config global` and `config vdom` structure with secret values masked.
The default `strict` view can hide additional lines or values.
For example, a global account reading a device with two VDOMs returns
`config_scope="device-account-visible"`, `identity_scope_verified=false`,
`visibility_limitations=["vdom-coverage-not-verified"]` and
`configuration_complete=false`, even if the account's own profile checks out.

Treat an incomplete result as usable but partial: available redacted lines are
valid, a missing object is not evidence that it does not exist, and a diff of two
incomplete captures covers only what was visible.

### What stays visible and what is hidden

In `standard` mode, the view can include interface names, addresses and masks,
routes, object references and names, descriptions, public certificates and fingerprints.
In `standard` mode, unclassified fields can remain visible after secret masking.
In `strict` mode, Helper replaces unclassified values with markers.

Helper masks SNMP communities, passwords, authentication and privacy keys, private keys and
credential encodings before storage. In `<REDACTED:credential#N>`, `N` is an occurrence
number and carries no information about the value. The same applies inside complete
commands of auto-scripts, which are never executed. The `strict` markers are
`<UNVERIFIED:unclassified-field>` for unclassified values and
`<UNVERIFIED:unsupported-format>` for unsupported embedded formats.

Synthetic example of a `standard` page excerpt (`192.0.2.0/24` is documentation space):

```text
config system interface
    edit port1
        set ip 192.0.2.1 255.255.255.0
        set password [REDACTED]
    next
end
```

with the response fields

```json
{"redaction": "full", "section": "all", "capture_complete": true,
 "config_scope": "single-vdom-device", "identity_scope_verified": true,
 "configuration_complete": false,
 "visibility_limitations": ["account-rights-not-verified"],
 "credential_redactions": 1, "unverified_count": 0, "next_offset": null}
```

### Refusals that mean "not captured"

A refusal returns `isError` and publishes no snapshot or partial text. The category
names what failed: `config access is not enabled for this target`,
`device-refused` (capture refused by the device),
`identity-unverifiable`,
`capture-limit-exceeded` (byte/record limits, never silently truncated),
`redaction-unverifiable` (consumer or grammar failure), `transport-failed`, and
`configuration memory budget exhausted` (per-target `memory_bytes` or the shared
process budget). For `config_read`, `capture-limit-exceeded`, `device-refused`
during capture and `redaction-unverifiable` without a line location return JSON-RPC
`-32602` with fixed `data.category`, `data.reason` and operator `data.guidance`;
private device output and exception text are withheld. A failure that names the
failing line (`redaction-unverifiable at line N in config <section>`) and other
failures retain their existing error handling. A memory refusal keeps that category,
including a nested auto-script, and does not appear as `redaction-unverifiable`.

## Triage budget and progress

Helper queues concurrent MCP calls for up to 45 seconds or the shorter `timeout_seconds`. If the wait expires, Helper refuses the call without running it and returns `Role is busy; the request waited too long for capacity and was not executed; retry later`. Multi-target reads count waiting time against their timeout. Set the client timeout to cover both the wait and the call. Retry a refused call later.

The per-target `rate_limit` caps the sum of manual queries and reserved triage reads (default 30 per 60 seconds). Triage also has its own sublimit of the same size. A triage reserves its complete read plan on acceptance; the base plans are `triage_health` 10, `triage_routing` 5, `triage_slb` 21, `triage_flow` 5 and `triage_port` 16. FortiOS `wifi_triage` reserves 7 reads without REST or 15 with REST. [AP port verification](#wi-fi-client-triage-wifi_triage) raises these costs to 9 and 17 respectively. FortiOS VPN triage reserves its enrolled base reads (at most four); enabling `ipsec_summary` adds the enrolled detail reads. Cisco IOS/IOS XE `triage_routing`, `triage_flow` and `triage_port` and NX-OS `triage_nxos_path` instead reserve reads according to the enrolled queries of their plan and their identity checks. On Extreme, `triage_port` and `triage_routing` reserve the commands of their enabled queries: at most 16 and 6 on Switch Engine and 20 and 10 on Fabric Engine. `triage_health` on Fabric Engine does the same and reserves at most 15; on Switch Engine it reserves the fixed 10. Both budgets are checked atomically; refusal returns `rate_limit` and `retry_after_seconds` without charging either. One `triage_slb` leaves 9 manual reads in the default window. `target_scope` and `helper_status` expose the total as `rate_limit` and the triage subset as `triage_rate_limit`.

`triage_slb` also reads up to four distinct DOWN real-server objects to fill follow-up diagnostic addresses; recommendations are returned only for enrolled addresses. Failed or excess reads make the result incomplete. A step refused locally before device transport has `reason: local_refusal` and does not advance read progress. Follow-up `health_check_verify` arguments include `count: 3` and `timeout: 20` so the checks can finish.

A triage runs a bounded plan of device reads. Measured `triage_slb` calls took about 61 seconds for HTTP, 71 seconds with a DOWN member (including its configuration read), and 81 seconds for HTTPS with a TLS profile; DOWN members can add up to four real-server reads. When the client sends a `progressToken` in `_meta` of the `tools/call` request, the triage reports `notifications/progress` after every device read: `progress` is the number of reads done (0 at the start), `total` the planned maximum of that call (for example 21 for `triage_slb`; a call can finish with fewer reads) and `message` names the tool and the query or step that was just read, for example `triage_slb: 3 of at most 21 reads (pool_config)`. The message never contains device output. A client that resets its request timeout on progress, as the MCP SDK clients can, therefore does not abandon a long triage. Without a `progressToken` nothing changes: no notification is sent and the result is the same.

Through the NetOps HTTPS endpoint, a `tools/call` of a triage tool that carries a `progressToken` is answered as `text/event-stream` (Streamable HTTP, which NetOps serves only over TLS on its single HTTPS endpoint; unencrypted HTTP is not supported) instead of one JSON body, as soon as the first progress report exists: server-sent `message` events with the progress notifications, then the JSON-RPC result as the last event. Every notification is written to the audit (`progress` records) before it is sent, and the result is audited before it is sent, as for any response. A call that is refused before its first device read (authorization, rate limit, platform) is answered with an ordinary JSON body. Without a `progressToken` the endpoint answers JSON as before. At most 64 progress notifications are sent per call. A failure after the first notification ends the stream with a JSON-RPC `error` event (`operation_failed`, `automatic_retry: false`); do not retry automatically, because the reads are already audited.

## Network overview (`network_overview`)

Select enrolled Helper aliases or groups on the HTTPS endpoint. A complete page has verified coverage for the selected page and no outstanding page or unverified group. See [network overview](network-overview.md) for selection and the continuation cursor.

For Linux, opt into `overview_link_statistics` to read link kinds and
cumulative counters with `ip -s -d -j link show`. If only the brief link table
shows an administratively up link with no carrier and its kind is unknown,
the overview reports incomplete link coverage.

The tool reserves the longest eligible prefix of its read plan, up to 30 reads per target. That reservation can consume the entire default quota of 30 reads and additional reads on the target will be refused until quota becomes available in the 60-second window. Reserved capacity stays charged if timeout or a device failure prevents a read.

<!-- overview-reasons -->
| Reason | Coverage |
|---|---|
| `not_applicable` | The device explicitly lacks the capability or the read establishes that the metric does not apply. |
| `not_enrolled` | The alias exists outside Helper enrollment. |
| `unknown_target` | The alias is absent from the current inventory. |
| `group_unverified` | An explicit target’s group could not be verified. |
| `unsupported_platform` | The framework has no adapter for this platform. |
| `policy_scope` | The account, query, typed slot, egress, or VDOM did not authorize the read. |
| `auth_failed` | Enrollment credential material or endpoint authentication failed. |
| `host_key_failed` | The pinned SSH host key or TLS endpoint could not be verified. |
| `identity_unverified` | The endpoint did not establish the enrolled product identity. |
| `timeout` | The queue, target, or read exceeded its available time. |
| `unreachable` | The transport failed before obtaining usable output. |
| `rate_limited` | The target’s rolling quota is in use. A proxy quota refusal includes `retry_after_seconds`. |
| `read_limit` | The remaining plan would exceed the per-call read budget or the target’s configured cap. |
| `source_limit` | The source covered only part of the requested field. |
| `permission_denied` | The endpoint refused the read. |
| `rest_unavailable` | The pinned monitor read was unavailable. |
| `unparsed` | The response did not establish the expected data. |
| `truncated` | The captured response was incomplete or hit a transport output limit. |
| `output_limit` | The response budget omitted details. |
| `internal_error` | Helper could not complete the approved read or assembly. |
| `privileged_user_active` | Another session holds the privileged CLI of a Ruckus Unleashed access point, which admits one such user at a time. |
<!-- overview-reasons -->

## Unparsed CLI rows

FortiOS, IOS, IOS XE, NX-OS, Switch Engine, Junos and Ruckus Unleashed health triage
put rejected device rows in `coverage.<query>.unparsed_lines_text` (`list[str]`).
Rows keep their device order and the same credential-value masking as the CLI
response. A query appears in `coverage` when it contributes rejected text. The
`missing` reasons, counts and verdict still describe the completeness of the reads.
FortiOS rows require the same verified VDOM scope as the other health data.

Cisco IOS and IOS XE `triage_routing` includes rejected IP SLA rows in
`findings.ip_sla.unparsed_lines_text`.

## FortiOS health triage (`triage_health`)

`triage_health(target)` runs one fixed, read-only sequence of ten catalogue reads on a FortiOS target and returns the facts it found, the rules that fired and what it could not check. It was tested on the exact identities FortiGate-60F 7.6.8 build 3744 and 7.6.9 build 3752 and FortiGate-80F 8.0.2 build 0251 and 8.0.3 build 0253 (the FortiGate-80F as an HA A-P cluster, measured); another model, version or build runs with `firmware_support.status: "untested"` (see [Untested firmware](#untested-firmware)). An identity that cannot be read or is another product is refused with `config_platform_not_supported` after the first read (`system_status`), before any other command. The target must use the `fortinet` platform and enable `system_status`. One call consumes ten requests of the target's total budget and triage sublimit (see [Triage budget and progress](#triage-budget-and-progress)) and is refused as a whole when fewer remain.

| Chain part | Query | What is taken from it |
|---|---|---|
| identity | `system_status` | model, version, build |
| resources | `conserve_state`, `performance` | conserve mode, used/freeable memory and the device's own red and extreme thresholds; CPU and memory percentages |
| sessions | `session_stats` | session counters, including memory-tension and low-memory drops (context only) |
| ha | `ha_status`, `ha_checksum` | HA mode and every OK/WARNING line; per-member global and all checksums (skipped on standalone) |
| ntp | `ntp_status` | synchronized and ntpsync |
| updates | `autoupdate_versions` | each package version and expiry |
| links | `physical_interfaces`, `sdwan_health` | port state and speed (context only); SD-WAN health-check member state |

Rules (each finding names its rule, query, object and the fact that fired it):

| Rule | Fires when |
|---|---|
| F-CONSERVE-ON | memory conserve mode is on |
| F-MEM-RED | used memory reaches the device's red threshold |
| F-MEM-EXTREME | used plus freeable memory reaches the device's extreme threshold |
| F-HA-STATUS | `ha_status` reports a WARNING line |
| F-HA-CHECKSUM | cluster members differ in the global or all checksum |
| F-NTP-UNSYNC | NTP sync is enabled but the clock is not synchronized |
| F-UPDATE-EXPIRED | a package expiry date is before the capture date |
| F-SDWAN-DEAD | an SD-WAN health-check member is dead |

`verdict` is `incomplete` when any required step is missing (refused, timed out, truncated, empty or not parsed), `fault_found` when at least one rule fired, otherwise `no_fault_in_checked_data`. The verdict never claims the device is healthy: it covers only the data in `checked`. `missing` lists each unread step with its reason; `ha_checksum` on a standalone unit (the `Mode:` line compared without letter case) and an empty SD-WAN table or the exact reply `SD-WAN health monitor is not running.` or `SD-WAN daemon is not running.` (FortiOS 7.6.8 on a FortiGate-60F) are `not_applicable` and do not make the verdict incomplete. `hypotheses` stays empty; `next_steps` names the `ssh_read` query that shows the detail behind a memory or checksum finding. Device output is redacted before it is parsed, and the result carries no raw output.

The quick `dns_probe`, `tcp_probe`, `icmp_probe` and `tls_probe` results include `vantage: helper_host`: they measure from the Helper host.

## FortiOS route triage (`triage_routing`)

`triage_routing` recommends `fortios_diagnostics` ping and traceroute to measure from the firewall. Each step is a complete call: `target`, `recipe`, `address` and `interface`, the interface of the first forwarding (FIB) next hop that names one. Without such an interface (no route, `F-ROUTE-NONE`, or no forwarding hop with an interface) the steps are left out. The target must still enroll the recipe, the address and that interface, otherwise `fortios_diagnostics` refuses the call with `-32009` and `data.field`.

`triage_routing(target, address)` answers "which way does this device send traffic for one address, and is anything on that way documented as broken". It runs one fixed, read-only sequence of five catalogue reads and reports only what the device printed; it does not simulate the data plane (`dataplane_simulated` is always `false` and `not_simulated` lists what is left out: policy route and SD-WAN rule matching on source, ports, protocol and ingress interface, member selection inside a rule, firewall policy, NAT and sessions, recursive next-hop resolution). It was tested on FortiGate-60F 7.6.8 build 3744 and 7.6.9 build 3752 and FortiGate-80F 8.0.2 build 0251 and 8.0.3 build 0253. The five reads were measured live on the FortiGate-80F 8.0.2 build 0251 (HA primary, single VDOM, read-only account, 2026-11-08) and the parsers are tested on the anonymised outputs. Another identity (another build, FortiGate-VM64 8.0.2 build 0251, which was not measured, `FortiGate-VM64-KVM`, another model) runs with `firmware_support.status: "untested"`; an unreadable identity or another product is refused with `config_platform_not_supported` after `system_status`, before any other command. The target must use the `fortinet` platform, enable `system_status` and `route_lookup`, and `address` must be an IPv4 address enrolled in the target's `addresses` inventory (the same rule as `ssh_read` with `route_lookup`); anything else is refused before the device is contacted. One call consumes five requests of the target's total budget and triage sublimit.

| Chain part | Query | What is taken from it |
|---|---|---|
| identity | `system_status` | model, version, build |
| route | `route_lookup` (`address`) | matched prefix, protocol, distance, metric, best flag, every next hop (gateway, interface, FIB flag, recursive tunnels); `% Network not in table` means no route |
| policy routes | `policy_routes_ipv4` | number of entries; entries whose destination covers the address (id, SD-WAN rule, outgoing interfaces, gateway); entries with internet services or negation are listed as not evaluated |
| SD-WAN | `sdwan_health` | health-check state of the members that are next-hop interfaces |
| neighbours | `arp_table` | for each directly reachable gateway, only the ARP entries on the next hop's egress interface count: complete, incomplete (all-zero hardware address) or absent (an entry on another interface does not count); `unknown` when the egress interface is not known; hardware addresses are not returned |

| Rule | Kind | Fires when |
|---|---|---|
| F-ROUTE-NONE | finding | the route lookup prints `% Network not in table` |
| F-EGRESS-SDWAN-DEAD | finding | a FIB next-hop interface is an SD-WAN member in `state(dead)` |
| F-NEXTHOP-ARP-INCOMPLETE | finding | the gateway of a FIB next hop has only incomplete ARP entries on its egress interface |
| H-NEXTHOP-NO-ARP | hypothesis | the gateway has no ARP entry on the next hop's egress interface, or is not in the ARP table at all (it may not have answered, or the entry aged out); not evaluated when the egress interface is unknown |
| H-POLICY-ROUTE | hypothesis | a policy route or SD-WAN rule covers the address and would override the route when its other match fields fit |
| H-POLICY-UNEVALUATED | hypothesis | some policy routes could not be evaluated |

Findings cite every read they rest on (`query`, `content_sha256`, `captured_at`); hypotheses carry the same `basis` and never change the verdict. `verdict` is `incomplete` when any step after `system_status` is missing (refused, timed out, truncated, empty or not parsed), `fault_found` when a finding fired, otherwise `no_fault_in_checked_data`; an empty SD-WAN table or the exact reply `SD-WAN health monitor is not running.` or `SD-WAN daemon is not running.` is `not_applicable`. Any output line of an unknown shape makes that step `unparsed` instead of being guessed. `next_steps` names `routing_table` after F-ROUTE-NONE, `sdwan_member_detail` for a dead egress member (the member number must be enrolled to run it) and, when a forwarding next hop names an interface, the two `fortios_diagnostics` calls described above. `vdom_mode` in the result is the `Virtual domain configuration` line of `get system status` (`disable`, `multiple`, or `null` when the line is absent); `vdom` and `current_vdom` name the VDOM the checked data belongs to. With `multiple` the triage reads only an enrolled session VDOM inside its verified VDOM context and never gives a verdict for the whole device (see [FortiOS multi-VDOM scope](#fortios-multi-vdom-scope-109)). On an HA cluster the route, SD-WAN and ARP state is read from the member the target address points to; the result does not describe the other member. When the matching prefix has several routes, the route marked `best` is used; an SD-WAN member is paired with a next hop by the part of its name before the first `/` (or the whole name without `/`), because FortiOS interface names cannot contain `/` ([naming rules](https://community.fortinet.com/fortigate-3/technical-tip-naming-rules-and-character-restrictions-98552)); a member shown as `<interface>/<name>`, e.g. `LTE-1/MOD-1-LTE`, belongs to that interface. Device output is redacted before it is parsed, and the result carries no raw output.

## FortiOS flow triage (`triage_flow`)

`triage_flow(target, src, dst, port, proto, source_port=None)` answers "does this firewall route and allow one flow, and does it have a session for it". It sends no packet. It reads, in this order: `system_status` (identity), `route_lookup` for `dst` (egress), `route_lookup` for `src` (ingress), `policy_lookup_ipv4` only when `source_port` is given, and the sessions of the flow when that policy lookup accepts the flow or, without `source_port`, when both routes and one ingress interface were derived. It consumes five requests of the target rate limit. Its four catalogue reads and the session read use only the catalogue commands `get system status`, `get router info routing-table details <address>` and `diagnose firewall iprope lookup <src> <sport> <dst> <dport> <protocol> <ingress interface> policy`, and the bounded `sessions` recipe of `fortios_diagnostics`.

**Inputs.** `src` and `dst` are canonical IP literals (unicast, not loopback, no zone), `port` is an integer from 1 to 65535 and `proto` is exactly `tcp`, `udp` or `icmp`; `source_port` is optional: the client's known source port, an integer from 1 to 65535, omitted or `null` when unknown, and refused for `icmp`; anything else is refused before the device is contacted. The addresses do not have to be in the target's `addresses` inventory, and the ports, protocol and ingress interface of the policy lookup are not looked up in `flow_ports`, `ip_protocols`, `interfaces` or `policy_types`: the tool builds them from the checked input and the device's own route to `src`, and the catalogue still validates the shape of every value. The target must use the `fortinet` platform and enable `system_status`, `route_lookup` and `policy_lookup_ipv4`. For `icmp` the `port` is validated and then ignored.

**IPv6.** A call in which `src` or `dst` is an IPv6 literal returns `ok: false`, `verdict: "unsupported"` and `reason: "ipv6_not_supported"` without contacting the device; mixed IPv4 and IPv6 is the same. Use `ssh_read` with `policy_lookup_ipv6` for IPv6.

**Identity.** Tested on FortiGate-80F 8.0.2 build 0251 and 8.0.3 build 0253 and on FortiGate-60F 7.6.9 build 3752 with `Virtual domain configuration: disable` (on 7.6.9 build 3752 only a flow without a matching policy, on 8.0.3 build 0253 an accepted flow with an empty session list); another model or build runs with `firmware_support.status: "untested"`, while enabled VDOMs, an unreadable identity or another product are refused with `config_platform_not_supported` after `system_status`. The reads were measured first on FortiGate-80F 8.0.2 build 0251 (HA primary, read-only account, 2026-11-08) and the parsers are tested on the anonymised outputs (`fortios_80f_802_flow_*` fixtures). The shape of the `policy_action: deny` line of an explicit deny policy and an `ICMP` lookup result were not measured on 8.0.2: see the limits below.

**Reading the answer.**

| Field | Content |
|---|---|
| `verdict` | `allowed_and_session_seen`, `allowed_no_session`, `denied_by_policy`, `no_route`, `incomplete` |
| `chain.ingress` | the route to `src` and the `interface` derived from it (a single forwarding interface; with no route to `src` the policy lookup is not run: `ingress_unknown`, with several interfaces: `ingress_not_unique`) |
| `chain.egress` | the route to `dst` and its forwarding `interfaces` |
| `chain.policy` | `matched`, `policy_id`, `action` (`accept` or `deny`), `implicit` (no policy matched) and `nat`, always `not_reported_by_lookup`: the lookup does not print NAT |
| `chain.session` | `state` (`read`, `not_run` or `not_needed`), `device_total`, `matching` and up to five `sessions` (policy id, state, duration, expiry, source port, NAT action and translated address) |
| `vantage` | `device_cli_lookup`: the tool reads the firewall's tables and sends no packet; the ingress interface and the source port of the policy lookup (`policy_lookup_source_port`, `null` when no source port was given) |
| `findings`, `missing`, `checked`, `next_steps` | as for the other triage tools; every finding cites the reads it rests on |
| `assumptions`, `not_simulated` | what the answer depends on and what it does not cover |

**Verdicts.** A missing step comes first: when `missing` is not empty the verdict is `incomplete`, whatever else was read. `no_route`: the routing table has no route to `dst` (`F-FLOW-NO-ROUTE-DST`; policy routes are not evaluated, see `not_simulated`) and no required step is missing; the finding stays in `findings` when the verdict is `incomplete` because the route to `src` could not be read or derived. `denied_by_policy`: the policy lookup found the implicit deny or a policy whose action is `deny`. `allowed_and_session_seen`: the policy accepts and at least one session on the device matches `src`, `dst`, `port`, `proto` and `source_port`. Without `source_port` no policy lookup is run, `missing` carries `{"step": "policy_lookup", "reason": "source_port_unknown"}` once both routes and the ingress interface are known, and the verdict is `incomplete` (or `no_route`). `allowed_no_session`: the policy accepts and a complete session read found none. Everything else is `incomplete`: a read that was refused, timed out, was empty or not parsed (`missing` names the step and the reason), a device lookup error (`F-FLOW-LOOKUP-ERROR`, for example `err_src_route`), no route to `src` (`F-FLOW-NO-ROUTE-SRC`: reverse-path filtering may drop the packet, but that is not read; `missing` carries `{"step": "policy_lookup", "reason": "ingress_unknown"}` because no ingress interface can be derived, as it does when the route to `src` could not be read), an `icmp` flow (the policy lookup of 8.0.2 answers `Invalid ICMP type and code` for every combination tried, so only the two routes are read, `missing` carries `unsupported` for the policy lookup and the session, and the verdict is `incomplete` even without a route to `dst`) and a policy that accepts when the session read was not possible. An accepted flow is never called `allowed_no_session` unless the session read was complete.

**Source port.** The policy lookup needs a source port, and the device CLI has no documented wildcard for it. With `source_port` the lookup and the session filter use that port, and `assumptions` and the finding name it; `denied_by_policy` and the policy id hold for a connection from that port. Without `source_port` the tool invents none: no policy lookup is run and no policy verdict is given, `assumptions` say so, and the sessions read without a source port are observations only (`exhaustive_for_any_source_port: false`, `observed_policy_ids`), not a policy lookup. The ingress interface is the interface of the route to `src`; the real packet may arrive elsewhere (asymmetric routing).

**Sessions without a source port.** With `source_port`, `triage_flow` runs the `sessions` recipe with the whole tuple. Without it, it runs the same recipe with the filter `src`, `dst`, `dport` and `proto` and no `sport`; in both cases it repeats the tuple filter on the returned sessions itself; it reports the device's total beside the matching count and calls the read `incomplete` when they differ. The recipe changes the session filter of the administrator session and restores and verifies it afterwards, so the account needs what the `sessions` recipe needs, and the target must enrol the `sessions` recipe in `diagnostic_recipes` and the ingress interface in `interfaces`; otherwise `missing` carries `{"step": "session", "reason": "not_enrolled"}` and the verdict of an accepted flow is `incomplete`. The session read was measured on a FortiGate-80F 8.0.2 build 0251 (HA primary) with a read-only account: the filter `src`, `dst`, `dport` and `proto` without `sport` is accepted, `diagnose sys session list` then prints only the sessions of that tuple (two DNS sessions with different source ports from one client) or only `total session: 0`; both outputs are anonymised fixtures of the tests (`fortios_80f_802_flow_session_seen.txt`, `fortios_80f_802_flow_session_none.txt`). The empty list as the Helper itself receives it from the session (the prompt and the final line end already removed) is only `total session: 0` without a line feed, measured on 2026-11-09 on the same device and kept as `fortios_80f_802_flow_session_none_pty.txt`. The parser accepts the empty list when, after removing prompt lines, carriage returns and blank lines, exactly the line `total session: 0` remains; any other line next to it leaves the read `unparsed`, and the `missing` entry then carries `first_lines`: at most three leading lines of the redacted text, each at most 80 printable characters, so the unknown shape can be diagnosed without another device read. Sessions the FortiGate itself originates (`hook=out`, seen in a list filtered by `dport` only) are not a forwarded flow; a session whose `hook` line has a shape the parser does not know makes the read `incomplete`. `next_steps` are complete calls of the Helper tools, including `target`.

**Policy route evidence.** With `policy_routes_ipv4` enabled, the tool reads the
runtime policy route table after the two route lookups.
`chain.egress.policy_route_candidates` reports destination candidates and rules
the parser could not evaluate. With `policy_route_match_ipv4` enabled, a complete
TCP or UDP tuple and one inferred ingress interface, the tool also asks the
kernel for that tuple. `chain.egress.policy_route_lookup` reports `selected`
with the kernel's `seq_num`, selected interface and interface index, or
`no_match` when the kernel explicitly reports no policy route. Both states
include the `ingress_index` echoed by the CLI. `not_run` indicates that the
lookup lacked a usable tuple or ingress interface.
`refused` is reported only when the policy route listing was read and no policy
route or SD-WAN rule covers the destination; the refusal then does not lower the
verdict. Otherwise the state is `incomplete` and the step stays in `missing`.

A kernel selection outside the forwarding route gives `incomplete` with
`egress_differs_from_policy_route`. Multiple possible forwarding interfaces
also leave the policy verdict incomplete. With no destination route,
the policy lookup is skipped. `tuple_unevaluated` lists candidate IDs whose
criteria may include application, identity, TOS/DSCP or source MAC data
unavailable to the tuple lookup. These candidates keep the verdict incomplete
even when the kernel returns `no_match`.

**NAT evidence.** `chain.nat.state` is `observed` when a matching session reports
a translation. Each translation includes its source port and policy ID. The
state is `unknown` when the read provides no positive translation evidence.

### FortiOS operational reads

Enroll these query names for the target before calling `ssh_read`.

| Query | Result |
|---|---|
| `admin_sessions` | Account-visible active session usernames, login transports, VDOMs and device-local start times. Visibility is explicitly account-scoped. |
| `banned_ip_list` | Banned IPs, device-local creation and expiry times and ban causes. An indefinite expiry is null. A heading without rows is empty. Positively populated results verified on fixtures only. Physical verification of a populated table is pending. |
| `firmware_partitions` | Installed image identifiers, partition usage and the active partition. |
| `firmware_image_list` | FortiGuard image offers with version, build, maturity and upgrade or downgrade classification. |
| `firmware_upgrade_matrix` | Directed FortiGuard transitions with version, build and image IDs when present. |
| `certificate_inventory` | Visible local certificate names with UTC validity start and expiry. |
| `dhcp_range_usage` | Enable this query, `dhcp_reservations` and `dhcp_leases_all`. One SSH session runs `show system dhcp server` and `execute dhcp lease-list` in the same VDOM, reserving two reads and sharing a 55-second deadline. Each JSON line and each entry in `dhcp_range_usage` describes one inclusive IPv4 range. `active_leases` counts distinct IPs whose leases expire after the FortiGate's local `System time` from `get system status` immediately before the lease list. A missing, unreadable or conflicting device time returns `complete: false` without a capacity estimate. `usage_percent` is the share unavailable for dynamic allocation. `free_dynamic` subtracts the union of leased, excluded and reserved addresses once. Only `reserved` (the default) removes an address. `assign` and `block` are separate counts, with unaddressed rules counted per server as `server_assign` and `server_block`. Disabled servers and overlapping, ambiguous or incomplete ranges omit both estimates. No client names, MACs or descriptions are returned. When clocks go back in autumn, a timestamp without a time zone cannot distinguish the two occurrences of the repeated hour, so a lease ending in that hour may briefly count as expired. |
| `dhcp_reservations` | DHCP servers of the session VDOM (ID, interface, status, netmask, gateway, IP and exclude ranges, number of reservations), each followed by its MAC reservations (ID, IP, MAC, action, description); `record` is `server` or `reservation`. The configuration text is not returned. A page ends after a whole record: a record longer than `max_bytes` and an `offset` that is not a record boundary are refused with an error (raise `max_bytes`, continue only with `next_offset`). A reply cut short, a repeated `ip-range`, `exclude-range` or `reserved-address` block of a server, an option-82 reservation or an unknown reservation field returns `complete: false` without the affected entry. A reservation does not prove a lease; `dhcp_leases_all` and `arp_table` remain separate reads. The tested FortiOS 7.6.9 build3752 read-only profile accepted the command. |
| `lldp_details` | Local port, advertised system and port fields and all advertised IP management addresses. `management_ip` is populated when exactly one management address was verified. Multi-VDOM reads require enrolled `interface_vlan_ids` and independently verified ownership of all returned ports. |
| `dns_proxy_status` | DNS and SDNS upstreams, request, response and timeout counters, and readiness. The `rt` value reported by `diagnose test application dnsproxy 3` is exposed in milliseconds as `rtt_ms`. Verified with `super_admin` on FortiOS 7.6.8. The tested read-only profile returned `-61`. |
| `local_transceivers` | FortiGate module presence, temperature, voltage, transmit and receive power and device-reported alarm flags. A live FortiGate 80F running FortiOS 8.0.2 build0251 showed empty SFP slots. Populated-module readings are covered by fixtures. |
| `bgp_prefix_paths`, `ipv6_bgp_prefix_paths` | One enrolled address or network supplied as `prefix`. `bgp_paths` includes the paths and the best path when the printed count and best indicator agree. Verified on fixtures only for populated tables. Physical verification of populated tables is pending. |
| `configuration_revisions` | On-device revision IDs and device-local timestamps. Verified with `super_admin` on FortiOS 7.6.8. The tested read-only profile returned `-61`. |
| `log_pipeline_stats`, `fortianalyzer_delivery_stats`, `syslog_delivery_stats` | Aggregate daemon counters and any recognized send, failure, cache, drop or queue counters. Verified with `super_admin` on FortiOS 7.6.8. The tested read-only profile returned `-61`. Use a receiver-side check to establish end-to-end delivery. |
| `fortiguard_service_expiries`, `forticare_contract_expiries` | FortiGuard service expiries in device-local time and the FortiCare Firmware & General Updates (`FMWR`) expiry date when reported. Both commands were accepted by the tested FortiOS 7.6.8 read-only profile. |
| `extender_list` | Enable this query explicitly in the FortiGate's `enabled_queries`. It takes no parameters. In both `standard` and `strict`, `fortiextender_serials` lists only validated `set id` values from `show extension-controller extender`. Pass each value as `serial` to a separately enabled `extender_firmware` query. The configuration stays private. A successful empty listing returns `[]` and `complete: true`. A malformed or truncated listing returns `complete: false`. An unterminated quoted value makes the listing incomplete even if all serial numbers are valid. |
| `extender_modem_status` | Modem fields for one FortiExtender selected by its serial number through an enrolled FortiGate, including subscriber identifiers and the USB WAN MAC. The compatibility field `fortiextender_modem.identifiers_redacted` is always `false`. A modem's `index` comes from its heading (0 when absent). Device fields named `index` or `device_fields` appear under `device_fields`. Pass `modem` (`1` or `2`): the measured FortiOS 8.0.3 build0253 refused the serial number alone (`-333`) and a modem ID the unit does not have (`-89`); the error names the cause without relaying the device text. `connection_status` is `connected` or `disconnected` also for the FortiOS 8.0 form `CONN_STATE_CONNECTED`; `rsrp (dbm)`, `rsrq (db)` and `sinr (db)` carry a value and unit, and a field printed without a value is `null`. If `modem` is given, a `Modem N:` heading with a different number returns `complete: false`. FortiOS 8.0 output is complete only with both SIM sections (from `simN status` to `simN next billing date`). Earlier output without the heading and SIM fields cannot be compared and stays complete. Measured with modem 1 on two FortiExtender 101F 8.0.1 build058 through a FortiGate-80F with FortiOS 8.0.3 build0253. The result has no device text, so `strict` returns only its metadata; read it with the `standard` disclosure. |
| `extender_firmware` | Firmware of one FortiExtender selected by its serial number through an enrolled FortiGate, from `get extender sys-info`: `fortiextender_firmware.image` (for example `FXTE11F-v8.0.1-build058`), `version`, `build`, `model_code`, `hardware_version`, `modem_firmware`, `mac`, `ip_address` and all printed `fields`. The output does not print the serial number, so it does not prove which unit answered: the FortiGate selects the unit by the requested serial number. `identity_check` checks only the model: `model-matched` when the model code of the image equals the model code of the requested serial number (another unit of the same model also gives `model-matched`), `model-mismatch` with `error_code: identity_mismatch` for another model, and a missing field or an unrecognized image name returns `complete: false`. An empty `sw_version` or `hw_version` returns `complete: false`. A serial number without a FortiGate session is refused (`-56`). Measured on two FortiExtender 101F 8.0.1 build058 through a FortiGate-80F with FortiOS 8.0.3 build0253; `strict` returns the result as in `standard`. |
| `switch_module_dom` | Temperature and lane-level transmit and receive power for an enrolled `managed_switch` and `port`. The tested FortiOS 7.6.8 read-only profile accepted the command. Populated optical measurements are covered by vendor-derived fixtures. |
| `switch_poe_unit_temperature` | PoE unit temperature when a managed switch reports it. The tested FortiOS 7.6.8 read-only and `super_admin` profiles both reached the command and received device error `-7622`. Populated measurements are covered by a vendor-derived fixture. |
| `wifi_access_points` | Controller WTP state. The returned WTP count is verified against the controller record headers. An explicit zero-WTP answer returns `status: empty`. Populated FortiAP replies have fixture coverage. |
| `wifi_client_signal` | Enrolled station MAC, controller online state, signal and noise in dBm, and RSSI in dB when printed. Uses the same command and permissions as `wifi_client_detail`. Populated signal measurements have vendor-derived fixture coverage. |
| `sdwan_health` | Current SLA, latency, jitter and loss from configured health checks. The command reads existing measurements. The tested FortiOS 7.6.8 read-only profile accepted it and reported a stopped daemon, which returns `not_applicable`. Configured members have vendor fixture coverage. |

The SSH reads `wifi_access_points`, `wifi_client_signal` and
`wifi_client_detail` use `wifi read-write` with `cli-diagnose enable`.
FortiOS 7.6.8 accepted the WTP and station commands under `super_admin`
and returned `-61` with `wifi read` and `cli-diagnose enable`. Earlier measurements with those narrower grants covered the same station and WTP commands.
See [FortiOS account permissions](read-only-accounts.md#fortios).

The session, banned IP, firmware, certificate, LLDP, DNS, optics, revision,
licence, logging and client signal projections return allowlisted JSON lines in
`untrusted_device_output`. For certificate inventory, banned IPs, DNS proxy
and log daemon reads, multi-VDOM results are withheld until their ownership can
be verified. For the ban list, an unrecognized cause makes coverage incomplete.
The two BGP queries return `bgp_paths` when the complete capture fits in a single response page.
The coverage object describes how much of the device response was decoded.
For typed FortiOS monitoring projections, `coverage.unparsed_lines_text` holds
rejected lines after credential values are masked. The count `unparsed_entries`
also accounts for incomplete records and missing data, so it can differ from
the number of lines. LLDP contributes only rows attributable to the verified
VDOM in a multi-VDOM read. Station and managed-switch detail require verified scope.

Both FortiGuard firmware reads require explicit query enrollment. Check the
reported cache age and the number of records. A successful comparison requires
a complete reply from each source. `firmware_upgrade_paths` gives one shortest
chain from the running build to each destination reachable through matrix edges
with image IDs. Match each step's image ID, version and build against
`firmware_image_list` before using the path for planning. An edge without an
image ID remains matrix evidence only. The commands request metadata from
FortiGuard as needed. They do not download firmware images or start an upgrade.
FortiGuard entitlement, reachability and catalogue freshness govern the offers.
[Fortinet CLI reference](https://docs.fortinet.com/document/fortigate/7.6.8/cli-reference)

Current WAN health checks supply SLA evidence. The `speedtest` recipe measures
one three-second TCP stream from a FortiGate WAN to an operator-controlled iperf3
receiver at a target rate of 1 Mbit/s. This checks throughput at the offered rate.
The FortiGuard cloud speedtest, multi-stream tests and interface shaping are
outside this recipe. [FortiOS traffic test guidance](https://community.fortinet.com/fortigate-3/technical-tip-use-cases-for-the-diagnose-traffictest-command-99294)

Use `fortios_diagnostics` with `recipe: speedtest`, `address` for the
receiver, `interface` for the WAN, `source_address` for that interface's
local IPv4 address, and `destination_port` for the receiver's TCP port.
Enroll both addresses, the interface, the recipe and the port in `flow_ports`.
Use `count: 3` and a timeout from 5 to 10 seconds. The Helper verifies the
WAN role, local source and forwarding route before sending traffic.
This verifies the forwarding table route. Local-out policy routing or SD-WAN
can still affect the actual path. The tuple lookup expects an ingress interface,
and the iperf client chooses its own source port. A missing interface setting
causes the recipe to refuse before changing options. The Helper restores and
verifies the diagnostic options from before the call. If it cannot verify
restoration, the error shows the original `server-intf`, `client-intf` and `port`.
`termination_verified` requires a matching stream summary and completion
marker. A deadline sends an interrupt and returns `timeout`. An unverified
reply returns `speedtest_result_unverified` without a measurement.

The FortiGate 60F and 80F expose local hardware switch port membership through
the configuration view. For these switches the kernel bridge command reports a
zero-size hash. `switch_read(table="mac_entry")` reports `unsupported` with
`source_limit` for that reply. The built-in ASIC's learned MAC table has no
verified read source on those appliances. Managed FortiSwitch MAC tables have a
separate source. On FortiOS 7.6.8, `show system virtual-switch` showed port
membership, `diagnose netlink brctl list` listed zero software bridges, and
`diagnose sys swnet list` printed no entries. `diagnose hardware deviceinfo nic`
showed link information and `diagnose npu np6xlite port-list` listed NPU ports.
The help for `diagnose switch mac-cache show` and
`diagnose switch switch-info mac-table` identified managed FortiSwitch sources.
[FortiGate internal switch fabric](https://community.fortinet.com/fortigate-3/technical-tip-internal-switch-fabric-isf-explained-228053)

## FortiOS VPN triage (`triage_vpn`)

`triage_vpn(target, tunnel)` reads one named IPsec tunnel on a FortiOS target with four fixed catalogue reads and returns the facts, the rules that fired and what it could not check. Identity, platform and scope rules are the same as for `triage_health` (FortiGate-60F 7.6.8 build 3744 and 7.6.9 build 3752 and FortiGate-80F 8.0.2 build 0251 and 8.0.3 build 0253; `fortinet` platform with `system_status` enabled). `tunnel` must match `[A-Za-z0-9][A-Za-z0-9_.-]{0,34}`; the base reads never send it to the device, it only selects lines of the parsed output. The phase 1 name selects the tunnel and its dial-up or ADVPN instances `<tunnel>_<number>`. One call reserves its enrolled base reads (at most four) of the target's total budget and triage sublimit; with `ipsec_summary` enabled it also reserves the enrolled `ike_gateway_detail` and `ipsec_tunnel_detail` reads. With either detail query enabled, `tunnel` must be enrolled in `ipsec_tunnels`; the detail reads run only when the summary lists the tunnel under exactly that name, send that name in their CLI command and have their own firmware evaluation (FortiGate-60F 7.6.8 build 3744 and 7.6.9 build 3752 (on 7.6.9 build 3752 only a tunnel that was down), FortiGate-80F 8.0.3 build 0253); key material is withheld before parsing.

| Chain part | Query | What is taken from it |
|---|---|---|
| identity | `system_status` | model, version, build |
| tunnel | `ipsec_summary` | per instance: peer, selectors total and up, rx and tx packets and errors; an empty summary means no tunnels |
| routes | `routing_table` | prefixes whose interface (`via <tunnel> tunnel <peer>`, `via <gateway>, <tunnel>` or `directly connected, <tunnel>`) is the tunnel |
| ike | `ike_errors` | number of counters and the non-zero ones (`nonzero`; context only, no rule). Counters named `ha.*` describe the HA synchronisation, not IKE failures; they are listed apart under `context` |

| Rule | Fires when |
|---|---|
| F-VPN-NOT-FOUND | the summary has no instance of the tunnel |
| F-VPN-DOWN | no selector is up |
| F-VPN-PARTIAL | some but not all selectors are up |
| F-VPN-NO-RX | selectors are up but no packet was received (an SA alone is not data flow) |
| F-VPN-ERRORS | rx or tx error counter is above zero. Severity `fault` when the errors reach 1 % of the packets of their direction (or there are errors and no packet), otherwise `notice` |
| F-VPN-NO-ROUTE | the tunnel exists but no route in the routing table uses it (a policy-based tunnel has no routes) |

Every finding carries a `severity`. `verdict` is `incomplete` when any step is missing (refused, timed out, truncated, empty or not parsed), `fault_found` when at least one rule of severity `fault` fired, otherwise `no_fault_in_checked_data`; a `notice` finding (a few packet errors on a tunnel that carries traffic: measured 0.04 % and 0.2 % on a healthy tunnel pair) stays in `findings` but does not change the verdict. It never claims the tunnel is healthy. Rules that need a missing step do not fire. `hypotheses` and `next_steps` stay empty. Device output is redacted before it is parsed, and the result carries no raw output.

## Wi-Fi reads for a read-only account

On a read-only FortiOS account the five `diagnose wireless-controller` queries (`wifi_clients`, `wifi_client_detail`, `wifi_access_points`, `wifi_ap_detail`, `wifi_ssid_mapping`) are refused. They stay in the catalogue for `admin-bounded` accounts; the set below is their replacement for a read-only account. It was measured on FortiGate-80F 8.0.2 build 0251 with two FortiAP (see [the measurement](vendor-cli-references/fortinet-fortios.md#wi-fi-reads-for-a-read-only-account-measured)); each query is enabled per target.

| Query | Device command | Parameters | Result in `ssh_read` (`wifi`) |
|---|---|---|---|
| `wifi_ap_status` | `get wireless-controller wtp-status [<wtp-id>]` | optional `wtp_id` | per access point: serial, name, IP, state, version, `join_time` always `null` with `join_time_note` (the SSH wall clock has no timezone; use `wifi_aps_live` for the UTC join time), LLDP uplink, and per radio: channel, TX power, clients, channel utilisation, TX retries, rogue and interfering AP counters, antenna RSSI |
| `wifi_vap_status` | `get wireless-controller vap-status` | none | per SSID: name, state, online and offline clients, bridging flags |
| `wifi_neighbors` | `get wireless-controller scan` | none | per scan entry: SSID, BSSID, channel, rate, signal, noise, capabilities, flags, age; the table does not name the access point that heard the entry |
| `wifi_controller_status` | `get wireless-controller status` | none | access point sessions, clients, client peaks per quarter hour, hour and day |
| `wifi_controller_statistics` | `get wireless-controller statistics` | none | session, client, rogue AP and rogue client totals |
| `wifi_rf_analysis` | `get wireless-controller rf-analysis [<wtp-id>]` | optional `wtp_id` | per access point and channel: rssi total, rf score, overlapping and interfering APs, channel utilisation |
| `wifi_events` | `execute log filter category event`, `execute log filter field subtype wireless`, `execute log filter view-lines <lines>`, `execute log display` in one SSH session | `lines` (integer 1 to 200), optional `mac_literal` | per record: time, log description, event class, client MAC and IP, SSID, VAP, access point, radio, channel, signal, SNR, reason |

The result of each of these `ssh_read` calls carries the usual text and, beside it, `wifi`: `records` (the normalised records above), `unparsed` (line numbers of every output line the parser did not recognise, at most 20) and `unparsed_count`. A line of an unknown shape is reported, never guessed; all output measured on the 80F 8.0.2 parses without an unrecognised line. `wifi_rf_analysis` ends with a `Controller: <id>` block of the two columns `channel` and `rssi_total` (the sum over all access points); it is returned as a record with `scope: "controller"` and `controller_rows` (`channel`, `rssi_total`), next to the per-access-point records with `channels`. Not every field exists in every output: `wtp-status` reports neither a channel width nor an uptime (`width_mhz` and `uptime_s` are null), and a client's live signal is not in any of these reads.

**`wtp_id`.** The slot is optional for `wifi_ap_status` and `wifi_rf_analysis`. A value is sent to the device only if it matches `[A-Za-z0-9][A-Za-z0-9_-]{0,34}` and is either listed in `read_inventory.wtp_ids` or was returned by an earlier `wifi_ap_status` of the same target in this Helper process (remembered for an hour, at most 256 ids per target, never shared between targets). The proxy checks the syntax and the Helper engine checks the origin, so an id that the target never listed is refused as `not enrolled in target inventory`.

**`wifi_events`.** This is a separate template type: a fixed sequence of exactly the four `execute log` commands above, in this order, in one SSH session. The log filter is session state and is gone when the session ends; nothing is written to the configuration. No other `execute` command can be sent: the catalogue accepts only that sequence, and the engine checks the rendered commands again just before sending them. `lines` must be a canonical integer from 1 to 200. If a filter command prints anything, the device refused it and the call ends as `device_cli_error` without running `execute log display`. The log holds the newest records first; `view-lines` limits how many are read, and the optional `mac_literal` (lower-case `aa:bb:cc:dd:ee:ff`) keeps afterwards only the records whose client MAC or BSSID equals it. The Helper applies this filter to the redacted text of the returned lines, never on the device, so it cannot reach back beyond `lines` records; the device's own "N logs found" and "M logs returned" lines stay as they were. Records are untrusted device text (the `message` field is cut to 200 characters). Event classes are inferred from description, reason, status and action (`client_dhcp`, `client_connect`, `client_disconnect`, `client_roam`, `client_error`, `rogue_ap`, `other`); only the descriptions measured on the device (`Wireless client disassociated`, `Wireless client disconnected by WTP`, `Wireless station DNS process failed with no server response` and the `Rogue AP` events) are certain.

**Volume.** `wifi_vap_status`, `wifi_controller_status` and `wifi_controller_statistics` are about ten lines and not marked high-volume; `wifi_ap_status` (about 110 lines per access point), `wifi_neighbors`, `wifi_rf_analysis` and `wifi_events` (up to 200 records) can need continuation.

## Wi-Fi client triage (`wifi_triage`)

`wifi_triage(target, mac)`, `wifi_triage(target, ip)` or `wifi_triage(target, name=…)` follows one Wi-Fi client through the reads above and returns what the controller shows, the rules that fired and what no read-only path can show. Give exactly one selector: `mac` in lower-case `aa:bb:cc:dd:ee:ff` form or `ip` as a canonical IPv4 address, or an exact case-insensitive hostname `name`. An IP can be resolved through `arp_table` or a unique REST match; the canonical station MAC is sent as an exact REST history filter before the 200-row bound (SSH filters its returned batch locally). The target must use the `fortinet` platform with `system_status` enabled; `wifi_events` is optional; `arp_table` (for `ip`), `wifi_ap_status`, `wifi_vap_status`, `wifi_rf_analysis` and `wifi_neighbors` complete the chain, and a read that is not enabled or fails becomes a `missing` step (`permission_denied` and the other usual reasons). The first read is the device identity; it was tested on FortiGate-80F 8.0.2 build 0251 and 8.0.3 build 0253, and another model or build runs with `firmware_support.status: "untested"` (also in `summary`). The base plan reserves seven reads of the target's rate limit, plus eight when REST is enrolled (client/AP/identity once, two station-only snapshots, one station-filtered history GET and rogue/interfering GETs).

For [managed FortiAP uplinks](../../../docs/fortios-wifi-rest.md#managed-fortiap-uplink), enabling `switch_lldp_port` and `managed_switch_port_stats` with both `managed_switches` and `managed_switch_ports` populated adds two reads per page. Check `chain.switch_port.status` for `confirmed` or `unknown`. An unknown port or timeout sets `complete=false`. FortiOS triage has 55 seconds including cleanup.

Requests in the shared Helper worker are serialized, so a Wi-Fi triage taking about
25–30 seconds in the lab delays subsequent reads in that worker; device latency,
queueing and signal sampling can extend it. Schedule other polling after triage.
With REST enrollment and a resolved MAC, triage takes three client snapshots with
starts about three seconds apart (slow reads can lengthen the gap), within its
15- or 17-read reservation including eight REST GETs (client/AP/identity once, station-only samples 2 and 3, one log GET and rogue/interfering GETs). Both views show `chain.signal_samples` with RSSI/SNR
minimum, maximum and last value, actual fetch times, AP/radio context and gaps.
The minimum triggers weak-signal/SNR heuristics even if the final read fails; a weak-signal fault requires minimum and final RSSI below the severe threshold, otherwise warning. Every sampling gap remains visible and the finding states whether the last RSSI is weak, recovered or unavailable. No sample from another MAC is included.

A failed or empty last sample never erases the earlier ones, and never revives an old error. Its `chain.signal_samples.samples` entry has `status: unavailable` (REST read failed; the reason is in `error_code`) or `not_associated` (the station is not in the table), `rssi_dbm.last` and `snr_db.last` are null while `min`/`max` keep the earlier samples, and `missing` gains `client_rssi` with `rest_unavailable` (or `not_listed`). Current RSSI/SNR are null; association is `unknown` after failure or `not_associated` after a successful read without the client. `chain.association.last_observed_status` stays `associated` from the earlier sample. Failure leaves `rf_verdict` incomplete, but other faults can set `verdict: fault_found`; successful absence sets `client_not_associated`. A weak minimum RSSI is then at most a warning: its text says `last snapshot unavailable or client absent`, because a fault needs a last value below the severe threshold. An old `F-WIFI-CLIENT-ERROR` stays a historical notice when the last successful observation was authenticated and associated after it.

The proxy reserves the triage plan against the target `rate_limit`, shared with manual reads. The REST worker separately counts actual GETs under that policy (default 30 reads per 60 seconds). With REST enabled, the proxy reserves 15 reads per page without port checks and 17 reads per page with port checks. Two pages fit in an unused default window without port checks. With port checks only one fits. The next page is refused with `rate_limit` and `retry_after_seconds` until reservations expire. Manual reads consume capacity without shortening the window. A signal sample refused by the REST limiter is unavailable with `error_code: rate_limited`; it supplies no retry delay. A proxy-level `rate_limit` refusal supplies `retry_after_seconds` to wait before retrying.

`chain.client_state` describes this client's signal/link. `chain.radio_context`
describes utilization/retries shared by all clients on its radio; radio findings
say "radio-wide, shared by N clients, not specific to this client" and retain the
source, known utilization interval and unknown retry interval. `fetched_at` (and
the compatible `captured_at`) means retrieval time. Signal measurement age and
common radio measurement age are null when the source provides no measurement
time; `channel_utilization_age_seconds` uses only that metric's source timestamp.
A warning-level successful handshake is not an authentication failure. Both views
explicitly report "no authentication failure in retained history of this MAC"
when none is found, qualified by the retained history coverage.

| Chain part | Query | What is taken from it |
|---|---|---|
| client address | `arp_table` or enrolled REST station read | Resolve one client MAC; a unique REST match can resolve an IP absent or ambiguous in ARP. |
| events | `wifi_events` (200 lines, `mac_literal` set to the client) | the client's records; the newest one gives the access point, radio, SSID, channel and last logged signal |
| access point, radio | `wifi_ap_status` and enrolled REST station/AP reads | State and RF context of the current or last observed client AP/radio, falling back to retained events. |
| SSID | `wifi_vap_status` | State and client counts of the selected client VAP/SSID; exact VAP identity is preferred and ambiguous matches remain missing evidence. |
| RF | `wifi_rf_analysis` (with that access point's id, listed by the previous read) | the row for the radio's operating channel |
| neighbours | `wifi_neighbors` and enrolled REST rogue/interfering reads | CLI scans provide context; findings require a matching detecting AP, compatible band/channel overlap and that observer's signal. |

Every finding carries a `severity`. Fault findings decide the verdict unless the final REST read establishes `not_associated` (`client_not_associated`). Numeric thresholds are overridable `wifi_thresholds` defaults:

| Rule | Severity | Fires when |
|---|---|---|
| F-WIFI-CLIENT-ERROR | fault or historical notice | The newest event is an error, unless the last successful station observation has `authentication: pass` and a later association time. Errors before that authenticated association become historical notices, even if the newest event is no longer an error, a later sample failed or the client was absent. |
| F-WIFI-WEAK-SIGNAL | warning / fault | minimum RSSI below −70; fault only if minimum and last are both below −75 dBm |
| F-WIFI-LOW-SNR | warning | SNR below 20 dB |
| F-WIFI-AP-NOT-CONNECTED | fault | the selected client access point is not in connection-state `Connected` |
| F-WIFI-RADIO-NOT-OPERATING | fault | the selected client radio reports `oper-chan` 0 |
| F-WIFI-VAP-DOWN | fault | the selected client VAP is not `up` |
| F-WIFI-CLIENT-DISCONNECTED | notice | the newest event of the client is a disconnect |
| F-WIFI-RADIO-BUSY | notice | channel utilisation of the radio is 70% or more |
| F-WIFI-RADIO-RETRIES | notice | TX retries of the radio are 20% or more. FortiOS can report more than 100%; the finding then gives the value as reported, and it is not a share of all frames |
| F-WIFI-RADIO-INTERFERENCE | notice | the radio reports 5 or more interfering access points |
| F-WIFI-STRONG-COCHANNEL-NEIGHBOR | notice | a neighbor heard by the client's AP has matching band and possible channel-width overlap through wifi_relevance, with signal -60 dBm or stronger; controller-wide matches are context only |

The numeric limits are Helper heuristics, not vendor limits, and each finding says so in its `fact`. Hypotheses (`H-WIFI-CHANNEL-CHANGED`: the event was on another channel than the radio now uses; `H-WIFI-EARLIER-ERROR`; `H-WIFI-AP-LAST-FAILURE`) never change the verdict.

`verdict` is `client_not_associated` when the final successful REST snapshot does not list the selected MAC; history supplies a logged cause or `unknown`. Otherwise it is `fault_found` when a fault-level finding fires, otherwise it follows `rf_verdict` (`incomplete`, `no_rf_fault_found` or `rf_concern_found`; see the diagnostic evidence section below). When a deciding RF value is absent, `missing` holds the step `rf_data`, whose `detail` names the absent fields of the radio (`radio:<AP serial>/<radio number>`) and of the client. The verdict is never healthy: the triage does not follow the client to its switch port, so `missing` always holds `{"step": "locate_endpoint", "reason": "not_correlated"}` with a `detail`, and with a known client MAC `next_steps` holds a `locate_endpoint` call (`targets` this target, `endpoint` the client MAC) to which the enrolled switches of the path can be added. Without REST enrollment, `missing` holds `{"step": "client_rssi", "reason": "rest_token_not_enrolled"}`; its `detail` says that live RSSI and SNR need a read-only REST token for this target ([enrollment](../../../docs/fortios-wifi-rest.md)). With a unique live client and RSSI/SNR, this missing item is removed. Every `next_steps` entry carries the `target` (or `targets`) argument and can be called as it is. REST failure, no matching client or missing signal fields remain explicit missing evidence. A client without a record among the newest 200 wireless log records is `client_events` with the reason `not_in_window`: that is not proof that the client is absent. Output with an unrecognised line makes its step `unparsed` and nothing is concluded from it. `vantage` states the path (FortiOS CLI over SSH with a read-only account), what it sees and what it does not. Event times are the device's local time with the offset the device logs. Device output is redacted before it is parsed.

## FortiADC load-balancing triage (`triage_slb`)

`triage_slb(target, virtual_server, vdom="root")` follows one FortiADC virtual server through its configuration and runtime state and returns the chain, the rules that fired and what it could not check. The target must use the `fortiadc` platform with `read` in `config_access`, `virtual_server` must be listed in `adc_virtual_servers`, `vdom` in `adc_vdoms`, and the queries `slb_vs_stat`, `slb_load` and `system_performance` must be enabled. The first read is the device identity; it was tested on FortiADC 7.6.7 build 0676, another FortiADC model or build runs with `firmware_support.status: "untested"`, another product returns `ok: false` with `error_code: config_platform_not_supported`, and an unreachable, refused or unverifiable identity read returns its [transport class](#transport-classes) (for example `unreachable`, `timeout`, `host_key_mismatch` or `auth`), `device_cli_error` or `product_identity` (with `failed_step: "system_status"`, see [Triage read failures](#triage-read-failures-and-schema-availability)) before anything else is read. One call consumes 21 requests of the target's total budget and triage sublimit and is refused as a whole when fewer remain. The 21 requests are charged when the call is accepted and leave the window `window_seconds` later; a call can run longer than the default 60-second window (about 61 seconds for HTTP, 71 seconds with a DOWN member (including its configuration read), and 81 seconds for HTTPS with a TLS profile, measured on FortiADC-KVM 7.6.7 build 0676). The helper handles calls one at a time, so a `target_scope` sent during the call returns only after it finishes and no longer counts them; `triage_rate_limit.used: 0` then does not mean nothing was charged. The call reports progress after every device read (see [Triage budget and progress](#triage-budget-and-progress)).

| Chain part | Source | What is taken from it |
|---|---|---|
| virtual server | `config_read` `load-balance virtual-server <name>` | status, pool, client SSL, WAF and DoS profile names, `schedule-list`, `schedule-pool-list` (in the configured order), `content-routing`, `content-routing-list` |
| content-routing entries | `config_read` `load-balance content-routing <entry>` | only with `content-routing enable`: `type`, the pool it names and its `match-condition` rows (`object`, `type`, `content`, `reverse`, `ignore-case`), at most four entries |
| pool | `config_read` `load-balance pool <pool>` | members (id, real server, status, health checks) and pool health checks |
| schedule entries | `config_read` `load-balance schedule-pool <entry>` | only with `schedule-list enable`: schedule group and pool of each entry, at most four entries |
| schedule groups | `config_read` `system schedule-group <name>` | only with `schedule-list enable`: each `schedule-member` row (id and its fields `type`, `startdate`, `enddate`, `starttime-of-startdate`, `endtime-of-enddate`, `day-of-week`, `day-of-month` as configured) |
| health checks | `config_read` `system health-check <name>` | at most four, each enrolled in `adc_health_checks`; others are reported missing |
| TLS and WAF profile | `config_read` of the attached profile | profile presence only |
| runtime | `slb_vs_stat`, `slb_load` | availability, per-member health state and last change, load status and weight |
| TLS, DoS, WAF runtime | `tls_handshake_stats`, `dos_access_limit`, `dos_conn_limit`, `dos_req_limit`, `waf_signature_status` | only when the profile is attached |
| resources | `system_performance` | key/value counters (context) |

Fault rules: F-VS-DISABLED, F-VS-AVAIL, F-MEMBER-DOWN, F-POOL-ALL-DOWN, F-MISMATCH and F-TLS-FAIL. F-MEMBER-DISABLED, F-NO-HC, F-DOS, F-WAF, F-POOL-BY-SCHEDULE, F-POOL-BY-CONTENT and F-POOL-NOT-CANDIDATE are informative findings and do not make the verdict `fault_found`. Every finding names its source (`call`, `query` or `section`, `content_sha256`, `captured_at`). For a member that is not UP, `next_steps` names `fortios_diagnostics` with `health_check_verify` and `ping`, each only when the target would accept it: the recipe is in `diagnostic_recipes`, the health check in `adc_health_checks`, and for `ping` `allow_icmp` is true.

**Pool selected by schedule.** A virtual server with `schedule-list enable` has no `load-balance-pool` in its CLI configuration; FortiADC picks one of the pools of its `schedule-pool-list` by the schedule groups and the device clock. `triage_slb` then reads every entry of the list (`schedule_pool:<entry>`, at most four; further entries are `missing` with `truncated`) and each distinct schedule group once (`schedule_group:<name>`), all with the same full redaction. The result sets `chain.pool.selection: "schedule"`, `chain.schedule` (one item per read entry: `entry`, `schedule`, `pool` and its `sources`, the virtual server and the entry read) and `chain.schedule_groups` (`name`, `members`, `sources`). `chain.pool.references` qualifies every pool: `relation: "configured_candidate"` for a pool named by a schedule-pool entry (with its `entries` and `sources`) and `relation: "reported_by_vs_stat"` for a pool that `slb_vs_stat` prints (source `slb_vs_stat`); `chain.pool.candidates_complete` is `false` when an entry could not be read. No pool configuration, members, health checks or real servers are read for such a virtual server, and `pool_config` is not missing. The informative finding F-POOL-BY-SCHEDULE names the list and the candidates. The result never names an active pool: measured on FortiADC-KVM 7.6.7 build 0676 (standalone VM, 2026-11-14, with a later product check), `slb_vs_stat` and `slb_load` print `no rs for this vs` (kept as `no_rs: true`), and a `load-balance-pool` stored before `schedule-list` was enabled is hidden in the CLI configuration, yet `slb_vs_stat` names that stored pool even while the schedule selects another one, so `reported_by_vs_stat` is not evidence of the pool in use. A runtime pool among the candidates is not F-MISMATCH; with a complete candidate list, a runtime pool outside it is the informative F-POOL-NOT-CANDIDATE. Outside every schedule window the device reports `availability:DEAD` (F-VS-AVAIL) and the result adds the hypothesis that no schedule window may be active; whether a window is active is not computed, compare the schedule-group members with the device clock. The read plan of this case (at most 20 reads) fits the reserved 21.

**Pool selected by content routing.** A virtual server with `content-routing enable` chooses the pool per request by its `content-routing-list`. `triage_slb` reads each entry (`content_routing:<entry>`, at most four; further entries are `missing` with `truncated`) and sets `chain.pool.selection: "content_routing"`, `chain.content_routing` (one item per entry: `entry`, `type`, `pool`, `conditions` and `sources`) and in `chain.pool.references` one `configured_candidate` per pool with its `entries`. The informative finding F-POOL-BY-CONTENT names the entries and candidate pools; the device output does not name the pool of a request. With every entry read and exactly one candidate pool, that pool's configuration, members and health checks are read and evaluated like a static pool; otherwise no pool configuration is read and `chain.pool.candidates_complete` is `false` when an entry could not be read. An entry that itself selects its pool by `schedule-list` is `missing` with `reason: unsupported`, and `content-routing enable` without a list is `missing` with `reason: empty`. As with a schedule, `slb_vs_stat` may print the pool stored before content routing was enabled, so its members never stand for a candidate's; with a complete candidate list, a runtime pool outside it is F-POOL-NOT-CANDIDATE. The real-server addresses of DOWN members are not read in this mode. Measured on FortiADC-KVM 7.6.7 build 0676 with two content-routing entries naming one pool.

The `config_read` object views behind these steps are also available directly: `section` `load-balance schedule-pool NAME` and `system schedule-group NAME` (platform `fortiadc`, `redaction="full"`, same object-name grammar and section-only scope as the other FortiADC object views; `include_defaults=true` issues `show full-configuration`). In `standard` mode, the schedule group keeps its `schedule-member` rows with secret values masked. The default `strict` view can hide additional lines or values.

`verdict` is `incomplete` when any step is missing (timeout, truncated, empty, unsupported, permission_denied, device_cli_error, unparsed or not_applicable) or one of the required steps (virtual server, pool, `slb_vs_stat`, `system_performance`; for a schedule virtual server every schedule entry and schedule group instead of the pool) did not run, `fault_found` when a fault rule fired, otherwise `no_fault_in_checked_data`; it never claims the service is healthy. Configuration is read with full redaction and the result carries no raw output.

## FortiSwitch MCLAG state

For the FortiOS queries `switch_mclag_icl`, `switch_trunk_status` and `switch_mclag_consistency`, `ssh_read` adds a `mclag` object next to the bounded device text. It holds only grammar-checked values: port names `port1` to `port999`, switch serials and fixed state words, never MAC addresses. The `trunk` field repeats the enrolled `mclag_trunk` value; FortiLink trunk names can contain a FortiGate serial number or a MAC address, so treat that field as inventory data. A switch that answers `does not support MCLAG feature!` returns `ok: true` with `mclag.state` `not_supported` for all three queries. Any output the parser cannot read completely, including empty output, a missing or truncated row or a port token outside the grammar (for example a split port), gives `incomplete`, never `ok`.

| Query | What it shows | `mclag.state` |
|---|---|---|
| `switch_mclag_icl` | configuration only: ICL trunk name, ICL ports, local and peer serial, split-brain setting; it says nothing about whether the ICL link is up, read that with `switch_trunk_status` on the ICL trunk | `configured`, `not_configured` (the answer has the `Managed Switch` header, ends with an empty line and holds no MCLAG ICL), `not_supported`, `incomplete` |
| `switch_trunk_status` | trunk status, role (`icl`, `mclag`, `lag`) and every member port with its status | `ok` (trunk up, all members up), `degraded` (trunk up, some member not up, listed in `missing_members`), `down`, `not_found` (the listing is complete and the trunk is not in it), `not_supported`, `incomplete` |
| `switch_mclag_consistency` | peer configuration checks, LAG member state on both peers and STP state of the active LAG ports; it does not show link state, use `switch_trunk_status` for that | `ok`, `degraded`, `down`, `inconsistent`, `not_found`, `not_supported`, `incomplete` |

The peer consistency states are decided in this order: `not_found` (trunk not on the local switch); `incomplete` when no configuration check could be read; `inconsistent` when any configuration check is not `OK`; `incomplete` when a required LAG or STP row is missing or unreadable (named in `unreadable_fields`); `down` when the LAG state is not `UP`, or no LAG member is active on either peer, or neither peer has an active LAG port; `degraded` when a local or peer member is inactive (`missing_members`) or a side is in STP `LEARNING`, `LISTENING`, `BLOCKING` or `DISCARDING` (`stp_state`); otherwise `ok`. Any other STP state word is unreadable and gives `incomplete`. `stp_blocked` lists active LAG ports on a side that is not `FORWARDING`; a non-empty `stp_blocked` is a finding, because traffic on a working member is discarded.

Every complete answer seen from FortiOS 8.0.2 and 7.6.8 ends with an empty line, and the parsers use that as the end of the answer. A `switch_mclag_icl` answer that stops after the `Managed Switch` header without that empty line is `incomplete`, not `not_configured`. A `switch_trunk_status` answer is `not_found` only when it ends with that empty line and every trunk block in it is complete (status, port count and the same number of member rows); a header without any trunk block, a missing end or a cut block gives `incomplete`.

The trunk toward an HA secondary FortiGate in active-passive mode is normally inactive: one MCLAG peer reports its member as inactive, no active LAG ports and STP `DISCARDING`, and `switch_trunk_status` shows the trunk `down` with the member suspended. That gives `degraded` with an empty `stp_blocked` and is expected; compare it with the HA role before calling it a failure. The trunk toward the HA primary should be `ok` on both peers. These parsers were checked against FortiSwitchOS output managed by FortiOS 8.0.2 (FS-224E) and against the `not_supported` answer of an FS-108 managed by FortiOS 7.6.8; other output forms give `incomplete`.

## FortiSwitch DHCP snooping bindings

For the FortiOS query `switch_dhcp_bindings` (`dhcp-snooping status`), `ssh_read` adds a `dhcp_bindings` object next to the bounded device text. Each entry of `bindings` is one IPv4 row of the switch `Client db` table: `flags` (the `S`, `A`, `D` column, empty when not set), `mac` (lower case), `vlan`, `ip`, `lease` and `expiry` (as printed, `D:H:M:S`), `port` (the switch interface the client was learned on) and `server_ip`. The `Host Name`, `Domain Name` and `Vendor` columns are left out, because an empty column is not marked in the output and the values cannot be assigned reliably; they stay in the device text. The snooping settings (snooping VLANs, trusted ports, database limits) are read with `switch_dhcp_snooping` (`dhcp-snooping database`), which has no per-client row.

| Field | Meaning |
|---|---|
| `state` | `ok` (the answer is complete and holds at least one binding), `empty` (complete, the `Client db` table has no row; a switch without bindings prints the section names without the column header), `incomplete` (the `Client db` section, the following `Server db` section or the closing `Flags: S (Static), ...` legend is missing, a row comes without the `Client db` column header, or some row is unreadable) |
| `total_bindings` | readable IPv4 bindings in the whole answer |
| `bindings` | the bindings whose row starts on the returned page; read the next pages with `next_offset` and every binding appears on exactly one page |
| `unreadable_rows` | `Client db` rows outside the grammar (MAC address, VLAN 1 to 4094, IPv4 addresses, `D:H:M:S` times, port name); they are not returned and make the state `incomplete` |
| `ipv6_rows_present` | `true` when the `Client6 db` table has rows; IPv6 bindings are not parsed, read them in the device text |

The parser was checked against output of FortiOS 8.0.2 build 0251 (FS-224E managed by a FortiGate 80F) and 7.6.8 build 3744 (FortiGate 60F); other output forms give `incomplete`.

## Live Wi-Fi through RO REST

`wifi_clients(target, ssid=None, ap=None, mac=None, limit=100, offset=0, max_bytes=16000, name=None)` reads normalized live clients (MAC, IP, SSID, AP label and distinct serial or unresolved ID, radio/band/channel, RSSI/SNR, noise, Mbps PHY rates, association time in ISO 8601 UTC/duration, authentication/security/state). Exact local filters combine with AND; AP matches name, serial or ID. This public REST tool is distinct from the legacy `ssh_read` query named `wifi_clients`, which remains refused for read-only SSH accounts.

`wifi_aps_live(target, summary=false, limit=100, offset=0, max_bytes=16000)` combines managed AP records and controller counts; summary shows one AP name and existing radio measurements, source width, operating/traffic state and separate utilization age (common radio age is unknown). `tx_retries_percent` of a radio and `tx_retry_percentage` of a client in `wifi_clients` keep values above 100 as the device reports them. `wifi_rogue` defaults to a relevant neighborhood (four reserved reads), while `full=true` requests all grouped observations. Client reads reserve three requests, AP reads two. Unenrolled tools return `unsupported` without contacting the device and cost one slot. Both `wifi_triage` views retain deciding RF facts and explanatory findings, with separate RF and wired completeness. See [diagnostic evidence](#wi-fi-diagnostic-evidence-107) for fields, thresholds, timeline and relevance semantics.

All calls use the private `api-token` vault reference `helper.fortios_rest_credential`, mandatory certificate pin or CA, explicit TCP egress for `fortios_rest_port` (default 443), fixed root-VDOM GET endpoints, response/time/rate limits, redaction and mandatory auditing. Clients cannot supply a token, method, path, server filter or request body. [FortiOS Wi-Fi REST setup and security](../../../docs/fortios-wifi-rest.md) lists exact endpoints, measured 200/403 evidence, all returned fields, FortiGate provisioning and token rotation/revocation.

### Transport classes

Every Helper tool that reads a device over SSH (`ssh_read`, `schema_read`, `switch_read`,
`locate_endpoint`, `config_read`, `fortios_diagnostics` with its FortiADC recipes, and the triage tools) reports a
failed SSH transport with one fixed class in `error_code` and the fixed advice of that class in
`error`. The Helper audit records the same class in `detail` of the failed operation. Neither
field ever carries device text, SSH client text or a secret.

| `error_code` | Cause | First check |
|---|---|---|
| `unreachable` | no route to the target, or the host is down | power, address, routing |
| `timeout` | the target did not answer in time | reachability, firewall, SSH port |
| `dns` | the enrolled name did not resolve | host name, Helper DNS |
| `connection_refused` | the host answered and refused the SSH port | SSH service, trusted hosts |
| `host_key_unavailable` | the host answered, but no usable host key could be read | SSH service, `legacy_ssh` |
| `host_key_mismatch` | the offered host key does not match the pin | verify the key out of band |
| `negotiation` | no common SSH algorithm | `legacy_ssh` for this device |
| `auth` | the device refused the account or password after the pin matched | account, password, lockout; for a FortiOS target with `diagnostic_vdoms` the advice adds that a per-VDOM administrator must log in through an interface of its own VDOM |
| `auth_method_unsupported` | the device asked for a second factor or another prompt than the password | an account that logs in with its password alone |
| `disconnected` | the device closed the SSH connection | session limits, admin access |
| `output_limit`, `exit_status`, `transport_failure` | output over the limit, a failure exit status, or an unclassified failure | narrow the request; SSH access |

`ssh-keyscan` does not say why it obtained no key. The Helper then runs one SSH probe that
offers no credential and maps the client's own message to a class: only a host that answered
without a usable key is `host_key_unavailable`; a silent, unreachable or refusing host is
`timeout`, `unreachable` or `connection_refused`. Change the pin only for `host_key_mismatch`.
The class comes from the closing message of the SSH client; a device's pre-login banner, which the
client prints before it, cannot change the class.

### Triage read failures and schema availability

`triage_health`, `triage_routing`, `triage_flow`, `triage_vpn`, `wifi_triage` and `triage_slb`
return a structured result (not the JSON-RPC error `-32603`; at the HTTPS endpoint it is a tool
error, `isError: true`, like every Helper result with `ok:false`) with `ok:false`, `error_code`,
`failed_step:"system_status"`, `missing` and `verdict:"incomplete"` when the identity read
fails; an SSH connection failure names its transport class in `error_code` (the classes of
[normalized reads](#transport-classes)) with the fixed advice of that class in `error`, a
timeout uses `timeout`, and a local refusal before any connection keeps `ssh_unavailable`. A refused
identity (unreadable, another product or, for `triage_flow`, enabled VDOMs) returns `config_platform_not_supported` at `system_status`; an untested model or build is not refused (see [Untested firmware](#untested-firmware)); `triage_slb` also
returns `device_cli_error` for a refused identity read and `product_identity` for an
identity it cannot parse. Nothing after the identity is read. A later SSH connection failure or timeout
keeps `ok` as before and adds `error_code` and `failed_step`; partial facts and `missing`
remain available. A step that failed in the transport is in `missing` with `reason`
`transport_error` (or `timeout`), its class in `error_code` and the advice in `error`.
Disabled or refused optional reads stay in `missing` (`permission_denied`,
`device_cli_error`) without `error_code`; empty, truncated and unparsed steps retain their
documented reasons. No raw SSH exception is included.

On Ruckus Unleashed, `ssh_read` and `config_read` take the model and version in `firmware_support` from the last
`show sysinfo` of the target if it is at most five minutes old. The access point needs about five seconds for that
command. `firmware_support` then carries `read_at`, the UTC time when `show sysinfo` was read. Without `read_at`, the identity was
read together with the returned data. Later pages and stored snapshots keep the identity from that capture. The Helper keeps this identity only in memory, for one target, account and host key. A failed login
or read removes it and a newly read version replaces it. `config_backup`, `triage_health`, `wifi_triage`, `network_overview`,
`history_capture` and the query `system_info` always read `show sysinfo` themselves.

On Ruckus Unleashed the reads of one call share one login. If it is lost, the call does not log in again and the
remaining reads are missing. Unleashed admits one privileged CLI user at a time. While another session holds that place,
no read is sent and the call says so at once:

| Tool | Answer |
|---|---|
| `triage_health`, `wifi_triage`, `config_read` | `error_code` `privileged_user_active` (in the `missing` steps of `triage_health`) with an explanation in `error` |
| `config_backup` | `error_code` `privileged_user_active` |
| `network_overview`, `locate_endpoint` | reason `privileged_user_active` in `missing` |
| `ssh_read` | the same explanation in `error`, with `error_code` `ssh_unavailable` |
| `history_capture` | the unit fails with `timeout` and is listed in `pending`, so it can be captured again |

End the other session or repeat the call later. The rights of the account are not the cause.

On FortiOS, `permission_denied` also means that the access profile of the account denies the `get` or
`diagnose` command: the device answered only `Unknown action 0`. A refusal with `Return code -61` stays
`device_cli_error`, because FortiOS gives the same answer to a command that the model or the build does not have.
Check the access profile first; see [Accounts and least privilege](read-only-accounts.md#fortios).

`fortios_diagnostics` (FortiOS recipes and every FortiADC recipe, including the log, session and
persistence reads), `config_read` and `schema_read` return the same structured failure when the SSH transport
fails: `ok: false`, `target`, the recipe, section or query, the class in `error_code` and its advice in
`error`, instead of the JSON-RPC error `-32603`. A diagnostic returns it only when no diagnostic
state was left behind or its restoration was verified; otherwise the restoration error names the
check. The per-call audit `detail` holds the same class.

Every triage result, also a failed one, carries `vantage`: `kind` (`device_cli_read`, for
`triage_flow` `device_cli_lookup`), `device` (the target alias), `packets_sent: false`, and
`sees` and `does_not_see`, which say that the facts are what the target's CLI reports about
itself. A triage sends no probe packet: whether a client's new connections pass a virtual
server, a route or a tunnel needs a test from that client. The quick probes say
`vantage: "helper_host"` instead. The short form of `wifi_triage` (`summary=true`) leaves
`vantage` out, like the sources.

Without `NETOPS_SCHEMA_REGISTRY`, `schema_read` returns `ok:false`,
`error_code:unsupported`, `reason:schema_registry_missing` before any device contact.
Install a verified server-side registry to use this tool.

`tls_probe` keeps `ok:false` after a verification failure. It then attempts one
additional TLS 1.2+ handshake to the same allowed address and port, without HTTP
or credentials, to obtain **unverified** certificate diagnostics. The result has
`certificate_verified:false` and the diagnostics only under `unverified_certificate`:
`source`, `certificate_sha256` (DER SHA-256), `subject` and `issuer` (RFC 4514
strings), `san`, `not_before`, `not_after` (ISO 8601 UTC) and `pin_match`. The
verified result (`ok:true`) has the same names at the top level, with `subject` and
`issuer` as lists of objects. `pin_match` compares the observed certificate with the
target's `fortios_rest_certificate_sha256` and is only computed on the enrolled
`fortios_rest_port` with the target's own name as server name; for another port
or `server_name`, or without a pin,
it is null. `tls_probe` defaults to port 443; when REST uses 8443, pass `port=8443` explicitly. A matching pin does not change the chain/hostname verification result.
If the diagnostic handshake also fails, `certificate_details_error` reports that
details are unavailable.

`wifi_rogue(target, limit=100, min_signal=null, offset=0, max_bytes=16000, mac=None, ap=None, full=false)` bounds the shared neighbor page
(1–500 rows across both lists) and filters by minimum signal (-150–0 dBm). `counts` reports total,
matched and returned rows per list. Each list is ordered by the strongest signal
first (a row without a valid signal last), then by MAC.
Wi-Fi REST times, units and PHY fields are described in [Wi-Fi REST](../../../docs/fortios-wifi-rest.md#normalized-wi-fi-data).

Invalid Wi-Fi selectors return a tool error result containing `code: -32602` with `data.field` and `data.hint`.
`ssh_read`, `switch_read` and `locate_endpoint` do the same: `data.field` names the
argument (`target`, `platform`, `query`, `parameters`, `offset`, `max_bytes`,
`content_sha256`, `table`, `vlan_id`, `mac`, `ip`, `interface`, `targets` or `endpoint`) and
`data.hint` its rule, never the refused value. Their `inputSchema` publishes the
limits a client can check before the call: `ssh_read` `max_bytes` 1000–48000 and
`offset` 0–8000000, the `switch_read` `table` names as `enum`, and `locate_endpoint`
`targets` as 1–64 distinct aliases (`minItems`, `maxItems`, `uniqueItems`),
`icmp_probe` `count` 1–8, and `fortios_diagnostics` the widest bounds of its recipes:
`count` 1–50, `timeout` 1–60 and `max_bytes` 1000–16384, with the bounds per recipe in
the property description. `fortios_diagnostics` then checks the bounds of the named recipe
and answers with a tool error result containing `code: -32602` with `data.field` (`count`, `timeout` or `max_bytes`) and a hint such
as `count is a whole number from 1 to 8 for recipe ping`: `session_list` and
`persistence_list` take `count` 1–50, `system_event_logs` and `waf_attack_logs` 1–20,
FortiOS `traceroute` 1–3 and the other FortiOS recipes 1–8, FortiADC
`health_check_verify` 1–5 and the other FortiADC recipes exactly 3. The HTTPS
endpoint checks these limits first and names the field and the published limit in
`data.hint`, for example `max_bytes is at least 1000, as shown by tools/list`.
`wifi_triage` requires exactly one of `mac`/`ip`/`name`; MACs use lower-case
`aa:bb:cc:dd:ee:ff`. Missing prompt arguments also return a tool error result containing `code: -32602` before
rendering, without a render traceback. Prompts contain a short shared introduction
and only their selected scenario; Internet/VPN starts with `triage_routing`,
slow-network troubleshooting with `triage_health`, and Wi-Fi names REST
`wifi_clients` separately from the SSH query of the same name. Enrollment warnings
for refused SSH Wi-Fi queries explicitly name that REST alternative.

SSH AP status does not supply a timezone for its join wall clock. Its normalized
`join_time` is null with `join_time_note`; use REST `wifi_aps_live` for the exact
UTC value. Wireless events require a device offset or `eventtime` epoch; without
either, only that record is left out and counted (`undated` in the parsed result,
`undated_records` in the `wifi_triage` events window) rather than assigned the Helper
timezone; the other records stay usable.

## NX-OS path triage (`triage_nxos_path`)

`triage_nxos_path(target, interface, address)` correlates one enrolled NX-OS port and one IPv4 destination in the default VRF from existing catalogue reads: `version`, `interface_details` and `route_lookup` (required and checked before the first read), then `stp_interface_detail`, `lldp_neighbor_interface`, `forwarding_ipv4_route`, `ipv4_access_lists_summary`, `arp_table` and, for a port channel, `vpc_status` when they are enabled. The port must be in `interfaces` and the address in `addresses`. The result lists link, STP, LLDP, local vPC, RIB, FIB, next-hop ARP and ACL bindings with their sources; a read that is not enabled, refused, truncated or unparsed is in `missing` and makes `verdict` `incomplete`, otherwise it is `observed`. The tool sends no packet and makes no permit/deny decision. It was tested on NX-OS 9.3(12); other versions report `untested`.

## Port triage (`triage_port`)

`triage_port(target, interface, domain="s0")` reads the evidence of one port listed in `interfaces` and returns `evidence`, sourced `findings` and `missing`. On Switch Engine it reads the normalized `interface`, `port_vlan`, `interface_errors`, `lldp_neighbor`, `poe_port`, `optics_port` and `lacp_member` tables, `stp_port_detail` of the STP `domain` (which must be listed in `services`) and the MLAG peer and port reads; an MLAG read that the switch does not support is `not_applicable`, and a switch without an MLAG peer is described under [Extreme triage](#extreme-triage). Some Switch Engine commands end with exit status 250 after a complete answer; `triage_port` reports `exit_status_250` in the `warnings` of a table only when the table is incomplete. The Switch Engine reads share one login; when it is lost, the remaining reads are not sent and are listed in `missing`. Fabric Engine reads are described in [Extreme triage](#extreme-triage). On Arista EOS (including partly read MLAG evidence), Junos ELS and Cisco IOS/IOS XE it uses the enabled port reads of that platform, and on Cisco it reports interface and spanning-tree observations with source lines; `domain` applies only to Switch Engine. Each read must be enabled for the target; a read that is not enabled is `permission_denied`. Missing, denied and unsupported reads make the result incomplete (`ok: false`).

<a name="extreme-triage"></a>

## Extreme triage (`triage_health`, `triage_port`, `triage_routing`)

| | Switch Engine (EXOS) | Fabric Engine |
|---|---|---|
| `triage_health` | supported, reserves 10 reads | supported, reserves at most 15 reads |
| `triage_port` | supported, reserves at most 16 reads | supported, reserves at most 20 reads |
| `triage_routing` | VR-Default, reserves at most 6 reads | GlobalRouter, reserves at most 10 reads |

All three diagnostics read everything over one login on both systems. The host key is verified once, before the first command; without a verified key nothing is sent. When the login is lost on Switch Engine, the remaining reads are not sent and are listed in `missing`. A query that is not enabled for the target is not sent and is listed in `missing` as `permission_denied`. An entry in `missing` makes the verdict `incomplete`; findings from the completed reads stay in the answer. `unavailable` lists what the switch does not report and does not change the verdict.

**Verification.** All three diagnostics ran live on 2026-12-25 on Switch Engine 33.7.1.6 (X440-G2), Switch Engine 33.6.1.14 (virtual EXOS), Fabric Engine 9.3.1 (virtual 5520) and Fabric Engine 9.3.3 (5320 and 4220). [Results and limits](../../../docs/verified-support.md#helper-qualification)

**MLAG on Switch Engine.** When the switch lists no MLAG peer, `triage_health` reports `not_configured` in `mlag_peer.state` and `triage_port` in `evidence.mlag_peer.mlag.state`. This does not make the verdict `incomplete`. In `triage_port`, an MLAG reply that was read whole has complete `coverage` and lists the peers or MLAG ports in `normalized.records`; its `status` is `ok`, or `empty` when the switch lists none. A reply that was cut or not recognized is never reported as `not_configured`; both diagnostics then list `mlag_peer` in `missing`. `triage_port` also lists `mlag_ports` in `missing` when the list of MLAG ports was cut, not recognized or does not match its printed count.

**`triage_health` on Switch Engine**: a switch that does not support stacking, such as virtual EXOS, lists `stacking` in `missing`.

**`triage_health` on Fabric Engine** needs `version`. It uses ten more queries: `khi_performance_cpu`, `khi_performance_memory`, `khi_resource_scaling`, `sys_info_power`, `sys_info_fan`, `temperature`, `poe_main`, `port_state`, `port_errors_all` and `log_messages`.

| Rule | Fires when |
|---|---|
| `sustained_cpu_utilization_high` | the five-minute CPU average is at least 90 % |
| `memory_utilization_high` | current memory use is at least 90 % |
| `hardware_alarm` | a power supply is not `UP` or a fan is not `OK` |
| `temperature_warning`, `temperature_alarm` | a sensor reaches the warning or critical threshold that the switch prints |
| `poe_status_abnormal`, `poe_power_usage_high` | the PoE status is not `NORMAL`, or consumption reaches the threshold that the switch prints |

Table usage, port error counters and the newest 20 log lines are facts without a finding. The error counters are totals since they were cleared. `ntp.synchronized` is always `null`, because the switch refuses its NTP commands to a read-only account.

**`triage_port` on Fabric Engine** needs `version`, `port_state` and at least one query that takes the port, for example `port_name`. Without `port_state` or without such a query the call is refused with `-32009` and `data.field` `enabled_queries`, before any login and without using the rate limit. It also uses `port_name`, `port_l1`, `port_vlan`, `port_errors`, `optics_basic`, `optics_temperature`, `optics_voltage`, `optics_detail`, `lldp_neighbors_port`, `lag`, `lacp_actor_port`, `mac_table`, `poe_port` and `poe_power_measurement`; of these, `lag`, `mac_table`, `poe_port` and `poe_power_measurement` do not take the port. `spanning_tree_state` and `optical_power` are always in `unavailable`. The findings are `link_down`, `cumulative_errors_present`, `lacp_not_collecting_distributing`, `poe_fault` and `optical_alarm` (module temperature or voltage outside its thresholds). Error counters are totals since they were cleared and do not prove an ongoing fault. A disabled port is not a finding. `missing` can carry these reasons:

| Reason | Meaning |
|---|---|
| `port_not_found` | the switch does not list the port; the other evidence is not evaluated |
| `unknown_state` | the operating state is neither `up` nor `down` |
| `state_changed` | `port_state` and `port_name` report a different operating state |
| `lag_unverified` | the MLT membership was not read completely; `mac_entry` then holds only the addresses learned on the port itself and its `total` is `null` |

**`triage_routing`** needs `version` and `route_table`. It also uses `ospf_neighbors` and `bgp_summary`, and `ipconfig` and `arp_table` on Switch Engine or `ip_interfaces` and `arp` on Fabric Engine. The switch has no lookup of one address, so the answer is the longest matching prefix among the routes that the switch marks as used. Equal routes are all in `chain.routes`; matching routes that are not used are in `chain.inactive_routes`. A table that was not read completely is not used and is listed in `missing`.

| Rule | Fires when |
|---|---|
| `no_active_route` | the complete table has no used route to the address |
| `discarding_route` | the route drops the traffic |
| `interface_down` | the interface of the route is down, or an enabled interface without link holds the subnet of the address |
| `F-NEXTHOP-ARP-INCOMPLETE` | on Switch Engine, the ARP entry of the next hop has no answer |
| `ospf_adjacency_incomplete`, `bgp_peer_down` | the neighbor with the address of the next hop is not established |

A next hop without an ARP entry is the hypothesis `H-NEXTHOP-NO-ARP` and does not change the verdict. `egress_interface` in `missing` (`not_resolved`) means that the interface of the route could not be determined. `next_hop_arp` in `unavailable` means that the next hop is in no connected network, and `route_source_neighbor` that no OSPF or BGP neighbor has the address of the next hop. For an IS-IS route of Fabric Connect the next hop is a system name and the B-VLAN usually has no IP interface; `egress_interface` and `next_hop_arp` are then in `unavailable`. An OSPF or BGP command that the switch does not support is in `missing` only when the route comes from that protocol or the route table was not read; otherwise it is in `unavailable`.

## NX-OS vPC comparison (`vpc_compare`)

`vpc_compare(targets, vpc_id)` takes exactly two distinct enrolled NX-OS targets (different aliases and addresses), each with `vpc_status` and `vpc_member_consistency` enabled, and one vPC ID. It compares the domain ID, the member row of that vPC (status, consistency, active VLANs), each consistency parameter across the peers and against each device's own local and peer value, and the peer, keepalive and consistency status and roles. `state` is `matched`, `different` (with `differences`), `different_domain` or `incomplete`; `peers` keeps both observations with their sources.

## FortiOS REST overviews (`firewall_policy_hits`, `fortiswitch_overview`)

Both tools use the read-only REST token enrolled as `helper.fortios_rest_credential` with its certificate pin or CA ([enrollment](../../../docs/fortios-wifi-rest.md)); without it they answer that the token is not enrolled and contact no device.

`firewall_policy_hits(target, unused_only=false, limit=100, offset=0, max_bytes=16000)` reads `GET /api/v2/monitor/firewall/policy` of the root VDOM and returns per policy the hit, byte and last-use counters, sorted by policy ID, with `counts` (`policies`, `unused_candidates`, `incomplete`). `unused_only=true` lists zero-hit candidates only. Counters cover the device counter lifetime; reset, reboot and HA changes affect them, so a zero hit is a candidate for investigation, not proof that a policy can be deleted. Unknown counters make a row and the result `incomplete`; policy 0 is implicit. Every page rereads the live counters.

`fortiswitch_overview(target)` reads `GET /api/v2/monitor/switch-controller/managed-switch/status` and `…/health-status` and lists every FortiLink-managed switch of the root VDOM (serial, connection status and state, IP, version, join time, uptime, health, board temperature sensors) with a count of switches that are not connected; no serial is needed. `temperature_sensors` lists each reported sensor name with its reading in degrees Celsius. It is null when the health read fails or the device reports an unexpected sensor entry. The board sensors are separate from the PoE unit temperature of `switch_poe_unit_temperature`, which some models do not print. When the health read fails, the connection view is still returned with `health_missing`. `join_time_local` is the FortiGate wall clock without a time zone.

## Normalized tables (switch_read)


Extreme Fabric Engine (VOSS) uses the pinned interactive ACLI transport. The normalized views include port state,
VLAN membership and tagging, local and remote forwarding, LLDP, MLT and LACP, IP and VRF state,
routing neighbors, I-SID, and SPBM forwarding. A remote fabric entry reports the tunnel or B-MAC
and any separately identified egress. With `vlan_id`, `mac_entry` uses `mac_table_backbone_vlan`
when enabled for the target and otherwise uses `mac_table`. A scoped IP read verifies the device's printed VRF.
A Fabric Engine LLDP entry distinguishes supported and enabled capabilities. Its legend uses
uppercase `R` for repeater and lowercase `r` for router.
Use `ssh_read` for `snapshot` or `snapshot_vlan` with a snapshot-enabled account. See the
[Fabric Engine profile](vendor-cli-references/extreme-fabric-engine.md) for role and hardware scope.

### Cisco system state, routing and monitoring

Each table uses an enabled named query of the same name unless listed below. Use
`ssh_read` for the CLI output or `switch_read` for records and coverage.

| Scope | Normalized tables |
|---|---|
| IOS, IOS XE and NX-OS | `boot_variables`, `flash_capacity`, `eigrp_neighbors`, `eigrp_topology`, `multicast_routes`, `igmp_groups`, `igmp_snooping_groups`, `igmp_snooping_querier`, `span_sessions` |
| IOS and IOS XE | `boot_switch`, `license_detail`, `redundancy_states`, `stack_power_detail` |
| IOS XE | `license_summary`, `stackwise_virtual_links` |
| IOS autonomous Aironet | `dot11_associations` |
| NX-OS | `license_usage`, `redundancy_status`, `supervisor_reset_history`, `ip_interface_v6`, `ip_interface_addresses`, `ip_interface_v6_addresses`, `nd_neighbor` |

On NX-OS, the last three tables use `ip_address_inventory`,
`ipv6_address_inventory` and `ipv6_nd_state`, respectively. Each reads the
default VRF or, with the corresponding `_vrf` query, one enrolled `vrf`.
`interface` filters verified rows locally. IPv4 and IPv6 records represent
addresses printed by the include-secondary read, including link-local addresses.
Prefix lengths stay null when absent. The ND table reports the device's dynamic
ICMPv6 adjacency states. The separate `ip_interface_v6` table uses
`ipv6_interfaces` (`show ipv6 interface brief`) in the default VRF and returns
the standard IPv6 interface fields. Its local selectors include interface, IPv6
address and VLAN interface ID. A VLAN ID matches only the corresponding VLAN
interface. The brief output supplies no MAC addresses, so a MAC selector yields
no matches. Each printed address, including link-local continuations, gets its
own row. Helper rejects a brief response that reports a different VRF.

NX-OS `redundancy_status` reports each supervisor's observed state and mode.
When `reset_reason` is enabled, the proxy reserves both rate-limit slots before
dispatch, including requests whose primary reply is incomplete. This keeps the
maximum read cost within the target's budget before either command runs. The
engine reads reset history only when the first reply has complete supervisor
status and at least one record. `supervisor_reset_history` reads `reset_reason`
directly and indicates which modules the CLI identifies as supervisors.
Correlation requires the CLI to identify the module as a supervisor and its slot
to match the number in `sup-N`. When a present supervisor lacks either association,
the status includes the known supervisor state with incomplete coverage. When
the primary reply reports peer state `N/A`, local reset history suffices and
`peer_resets` is omitted. Verify slot mapping
with `show module` on modular Nexus, including slots 27/28 and Nexus 7000 slots
5/6. The reported timestamps describe reset events.

IOS and IOS XE `flash_capacity` reports byte counts for local and standby flash,
disks and slots, including member and supervisor filesystems and the IOL `unix:`
storage. It retains
recognized volumes with `incomplete` coverage when other rows are unknown.
Output without any recognized volume is `unparsed`.
IGMP snooping membership accepts wrapped lists of port names. Unrecognized
continuations stay visible as unparsed lines.

NX-OS `flash_capacity` lists the bootflash directory and byte totals. To use
`upgrade_impact`, explicitly add it to the target's `enabled_queries` and call
`ssh_read` with the basename of a staged local `.bin`. This installer precheck
verifies the image and module compatibility. It can notify services and use CPU
for several minutes. Cisco's CLI and upgrade documentation do not establish
whether this precheck stops or releases the installer lock when Helper times
out or loses SSH. The returned timeout reports the end of Helper's wait.
Keep the query out of routine polling.
[Cisco command reference](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/command-reference/show/b_n9k_show_commands_1063/m_i_showcmds.html)
[Cisco NX-OS 7.x precheck transcript](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/7-x/upgrade/guide/b_Cisco_Nexus_9000_Series_NX-OS_Software_Upgrade_and_Downgrade_Guide_Release_7x/upgrading_or_downgrading_the_cisco_nexus_9000_series_nx_os_software.html)

Fixture coverage includes Cisco documentation examples and recorded virtual
Nexus output. The CLI variant regressions use excerpts derived from Cisco's
examples to cover alternate headings, wrapped rows and explicit empty replies.
Catalyst stack, StackWise Virtual, StackPower and SSO, autonomous
Aironet, and a dual-supervisor Nexus with synchronized standby and an incident
history still require physical-device verification. NX-OS impact depends on the
target's modules and a staged image. SPAN syntax depends on the switch family and
feature set. IOS and IOS XE legacy licensing expose a remaining period where the
device reports it. Smart Licensing reports the entitlement's current usage state.

For EIGRP, `instance` is the named routing process shown in `VR(...)`.
`vrf` carries the routing context when the CLI reports one.

The NX-OS querier example comes from ACI, EIGRP neighbors from Nexus 6000,
IGMP membership and multicast routes from Nexus 7000, and bootflash capacity
from Nexus 3000 documentation. Shared parser tests include IOS fixtures and
adapted IOS XE documentation excerpts.

Live reads of 2026-12-02 on IOSv 15.9(3)M12, IOSvL2 15.2(20200924), IOL XE and
IOL-L2 XE 17.18.2 and Nexus 9000v 9.3(12) replay from anonymized captures
([capture record](../tests/fixtures/live_20261202/PROVENANCE.md)). They cover
the exact catalogue commands with nothing configured: no EIGRP, multicast
forwarding off, no snooping group or querier, no SPAN session and an unset
`BOOT` variable (an observed `boot` row with a null value). They also cover the
IOL `unix:` storage, a simplex IOSv redundancy state without configured or
operational mode, the NX-OS bootflash totals, a single-supervisor
`redundancy_status` with reset history and an `upgrade_impact` precheck of the
running image. NX-OS answers EIGRP reads with a syntax error while the feature
is disabled (`unsupported`). `show ip mroute` printed `initializing` shortly
after boot and stays incomplete until a complete table is read. A precheck that
exits non-zero, for example while modules are not yet in a terminal state, is
an error without device output. The read-only accounts were refused some of
these reads; see [privileged Cisco reads](../../../docs/helper-configuration.md#privileged-cisco-and-junos-reads).
Populated EIGRP, multicast, snooping, SPAN and licensing rows are verified only
against the documentation fixtures above.


`table="interface_errors"` returns `port`, `rx_errors`, `crc`, `tx_errors`,
`discards_in`, `discards_out`, `last_flap`, `link_flaps` and `carrier_transitions`.
Counters are cumulative since the device last cleared them, not rates or errors
in the last polling interval. Missing source fields are `null`, never inferred
zeroes or sums. `interface` selects one port; other table filters do not apply.
On Junos it is required and must be enrolled in `read_inventory.interfaces`.

| Profile | Catalogue sources | Scope |
|---|---|---|
| Cisco IOS / IOS XE errors | `interfaces_counters_errors`; on unsupported, denied or empty output, `interfaces_details` (`show interfaces`) | Both read all ports; `interface` is a local filter; fallback needs its own enabled query |
| NX-OS | `interfaces_counters_errors` | Existing singular `show interface counters errors`; discard columns where printed |
| Arista EOS errors | `interfaces_counters_errors`, plus `interfaces_counters_discards` when enabled | Joined by normalized port |
| Extreme Switch Engine (EXOS) | `ports_rx_errors`, `ports_tx_errors` | Joined CRC and TX Errors; no aggregate RX total in these sources |
| Junos / ELS | `interface_details` | Extensive errors, drops, Last flapped, Carrier transitions, receive CRC/Align |

Each source requires its own existing `enabled_queries` authorization; slotted
reads retain inventory checks. Missing Switch Engine TX authorization makes coverage
incomplete. Optional EOS discards without authorization stay `null`, with
`discards_query_not_enabled`. When two rows of the same port state one counter
with different values, including a dash against a number, the counter is `null`,
coverage is incomplete, `warnings` contains
`conflicting_counter_values: port <port> counter <counter>` and no
`counter_baseline` is issued; tables with different columns still complement
each other. Partial/failed reads retain their source statuses.
IOS syntax/view refusals cannot distinguish an unsupported image from a command
hidden by the view. The authorized `show interfaces` fallback retains the failed
counter source and `counters_unavailable_used_interfaces_details` warning. It
extracts input errors, CRC, output errors, input queue drops and total output
drops where printed. Last input/output and interface resets are not flaps;
unknown values stay null. Empty counter output or a filter with no ports has
`ok: false`, `coverage.complete: false`. Transport failures, truncation and
unrecognized counter output do not trigger a retry. Switch Engine/EOS joins and possible
IOS/XE fallback reserve two read slots, including requests without `interface`.


`switch_read(target, table, vlan_id=None, mac=None, ip=None, limit=100, offset=0, max_bytes=16000, interface=None, managed_switch=None, baseline=None, summary=None, vr=None, vrf=None, address_family=None)` uses the target SSH profile,
existing fixed query templates, the same device account and enabled-query policy
as `ssh_read`. It verifies the live OS before every read (never cached), unifies CRLF
line ends and redacts before parsing (see [SSH read pages](#ssh-read-pages-ssh_read-schema_read)) and
returns the identity envelope fields `schema_version`, `profile`, `captured_at`,
`status`, `sources` (query/hash/status), `coverage` and `warnings`, plus `table`,
`records` and `unparsed` (line number and redacted text). Identity is null for a
table response; no identity fields are inferred from unrelated output.

| table | Record fields |
|---|---|
| interface | name, description, admin_status, oper_status, speed, vlan_id, trunk, mac, mtu; Linux bonds add kind, bond_mode, members and bond members add master, member_state, member_mii_status |
| port_vlan | port, mode, access_vlan, native_vlan, tagged_vlans (integer list), oper_status |
| vlan | vlan_id, name, ports, routing_instance (MX bridge-domain source) |
| mac_entry | mac, vlan_id, port, type, vlan_name, remote_endpoint (Linux VXLAN entry with a printed destination) |
| neighbor_l3 | ip, mac, interface, vlan_id, vrf, type |
| cdp_neighbor | local_port, neighbor (full Device ID), neighbor_port, management_ip, platform, capabilities (CDP text) |
| lldp_neighbor | local_port, neighbor, neighbor_port, management_ip, capabilities; optional `management_ips` for multiple Cisco management addresses |
| route | prefix, next_hop, interface, protocol, vrf. IPv4 and IPv6 paths can also include `preference`, `metric`, `best` and (on Junos) `selected`. See [Route attributes](normalization.md#route-attributes). Linux also returns metric (non-negative integer or null), linkdown and dead (booleans), and weight when printed for a multipath next hop. |
| ospf_neighbor | neighbor_id, address, interface, state, role, vrf |
| bgp_peer | neighbor, remote_as, state, prefixes, vrf |
| lag | name, protocol, status, members (`[{port, state}]`) |
| stp_port | instance, port, role, state, cost |
| aggregate | name, member_count |
| ip_interface | interface, ip, prefix_length, vlan_id, admin_status, oper_status, vrf, mac, gateway |
| dhcp_binding | IP, MAC, interface and lease fields measured by the Cisco snooping or FortiOS per-interface table |
| ip_interface_v6 | interface, ip, prefix_length, admin_status, oper_status, address_family |
| port_rates | port, interval, rx_kbps, rx_percent, rx_pps, tx_kbps, tx_percent, tx_pps |
| stp_topology | instance, protocol, root_bridge, root_port, topology_changes, last_change_seconds, last_change_from |
| stp_port_counters | instance, port, role, state, cost, link_type, boundary, forward_transitions, bpdu_sent, bpdu_received, bpdu_tagged_errors, bpdu_other_errors, portfast, bpdu_filter |
| igmp_group | vlan_id, group, members |
| igmp_mrouter | vlan_id, port, learned |
| poe_budget | state, budget_w, power_w |
| poe_port | port, state, class, voltage, current_ma, power_w, fault |
| optics_port | port, state, temperature_c, tx_dbm, rx_dbm, voltage, tx_bias_ma, alerts |
| port_utilization | port, oper_status, speed_mbps, rx_percent, peak_rx_percent, tx_percent, peak_tx_percent |
| port_packets | port, oper_status, rx_pps, peak_rx_pps, tx_pps, peak_tx_pps |
| lacp_member | port, priority, rx_state, selection, mux_state, actor_flags, partner_port, actor_key, partner_key |
| lag_member | group, port, flags, mode, state, bundled, priority, admin_key, oper_key, port_number, port_state, port_state_flags, reason |

For Cisco IOS, IOS XE and NX-OS, `lldp_neighbor.management_ip` is the first advertised IPv4 management address (`IP:` or `Management Address:`). A neighbour that advertises only an IPv6 address (`IPV6:` or `Management Address IPV6:`) reports that address in compressed lower-case form. A value that is not an IPv6 address, or a further different IPv6 address of an IPv6-only neighbour, appears in `unparsed`.

This table lists Helper read results. Switch Engine VLAN renames (`name`), tagged and untagged port membership (`tagged-ports`, `untagged-ports`), VLAN Layer 3 attributes, static routes in `iproute` and VRRP in `vrrp` are Admin configuration plans; see the [Admin configuration guide](../../../docs/admin-configuration.md).

`port_vlan` accepts an optional local `interface` filter (short and canonical port
names compare equally). IOS/IOS XE/NX-OS/EOS combine `interfaces_trunk` with
`interfaces`; Junos ELS uses `ethernet_switching_interfaces`; Switch Engine uses the new
slot-free `vlan_detail` (`show vlan detail`) and, when enabled, `ports` for link
state. Every source needs its existing per-target `enabled_queries` permission;
no role or device permission is added. Missing secondary reads leave incomplete
coverage. Unknown lines from either capture survive filtering and paging.
For a trunk allowing the entire VLAN space, use `max_bytes=48000`: its expanded
integer list can exceed the default 16000-byte page, and a record is indivisible.
IOS/IOS XE `vlan` also joins enabled `interfaces_trunk` so a trunk-only VLAN has
member ports; without that read an otherwise empty `ports` is null with
`trunk_vlan_join_not_enabled`, never evidence of no ports.

Endpoint findings include `vlan_membership: {carries_vlan, tagging}` from the
enabled `port_vlan` reads: `tagged`, `untagged`, or `missing`; a known nonmember
has `carries_vlan=false` and `tagging=null`. On standalone switches, disabled
optional membership reads leave `carries_vlan=null, tagging="missing"` without changing the existing
MAC/LLDP location verdict. Failed enabled reads remain in `missing`. FortiLink
managed ports require an enrolled `managed_switch` serial and both enabled queries
`managed_switch_port_vlans` and `interface_vlan_ids`. Their numeric VLAN membership
is marked `source: configuration`; it describes configuration, not forwarding state.
Without those queries, locate reports `configured_vlan_reads_not_enabled`,
missing membership and incomplete coverage/verdict for the managed-switch edge.

MAC and port comparison keys use the shared normalizer; Junos logical units
remain distinct. Speed retains the vendor unit/auto-negotiation spelling.
Absent fields are null, not inferred from a hostname, VLAN name, or link state.
`coverage.missing_fields` and warnings expose absent columns. A recognized empty
table is `empty`; any unknown line makes status `unparsed`, even if locally
filtering records yields no match. Parse status and field coverage are separate:
a correctly parsed summary can have `status=ok` and incomplete field coverage.
Raw CLI error, pagination and transport states remain failures.

CLI classification follows 1.0.6 (`1fad86c`): device patterns search for refusal
lines anywhere in the complete output, for all profiles and all read paths.
`permission_denied`, `unsupported` and `not_applicable` are independent of the
optional `command` metadata. Existing refusal checks in identity reads, schema snapshots,
diagnostic shell answers/navigation and sequential reads use the same patterns.
Recipes that previously only parsed identity without checking refusal lines
retain that behavior.

The narrow table exception applies in `normalized_query`, `switch_read` and
`locate_endpoint` only to `permission_denied`, `unsupported` and `not_applicable`
when the parser returns data rows. It never overrides `transport_error` or a
nonzero rc that would fail without the refusal-like line (including Switch Engine 250
with an error marker). The parser treats that line as ordinary unknown data:
status is `unparsed` when unknown lines remain, otherwise `ok`. Coverage is
incomplete and `coverage.warnings` and `warnings` contain
`refusal_like_line_in_data`, without the line text. Unknown lines remain in
`unparsed`. Parsing precedes local filters and pagination; even a page or filter
returning no records retains the capture warning. The Junos ELS MAC/VLAN join
also retains warnings and unknown lines from `vlans`. `locate_endpoint` checks
read status and `refusal_like_line_in_data` rather than catalogue-only
`coverage.complete` gaps. The warning is reported in `missing` even at status
`unparsed`; it prevents `not_found_in_checked_data` and a confirmed MAC/LLDP/LAG
edge. See [Endpoint location](#endpoint-location-locate_endpoint). With no parsed rows,
the original refusal/rc status remains. Capture limits, terminal pagers and
timeouts take precedence. Identity checks and raw `ssh_read` have no table exception.

#### Non-ELS Junos switch tables

Use `ssh_platform: juniper_junos` and include `version` and one source per
table in the target's `enabled_queries`. Helper checks the live model against
the selected source before reading the table.

| Table | EX4200 and SRX240 enrollment | MX bridge-domain enrollment |
|---|---|---|
| `vlan` | `non_els_srx_vlans` | `non_els_mx_vlans` |
| `mac_entry` | `non_els_srx_mac` | `non_els_mx_mac` |
| `stp_port` | `non_els_stp_ports` | `non_els_stp_ports` |

The EX/SRX MAC source supplies VLAN names. A `vlan_id` filter requires the MX
source. `Persistent` entries retain normalized type `static`. `Replicated`
entries carry a null type because the row supplies no learning classification.
MX VLAN records include the routing instance of each bridge domain. Model
mismatch, ambiguous enrollment and unrecognized formats prevent a complete table.

Vendor examples cover the EX4200 VLAN layout, MX bridge domains and MAC rows,
and selected STP rows. SRX240 is covered by synthetic tests only. The
complete EX MAC path uses synthetic data, and the vendor MAC excerpt has more
entries in its totals than it lists.
Physical verification is pending.

#### Switch chassis and Routing Engine observations

Use `ssh_read` and enroll each required query. Switch Engine `stacking_detail`,
`stacking_ports` and `stack_slot_detail` include current and configured node
settings, port link state and per-slot image and configuration selections.
`Config Selected` names the configuration selected for the next boot.
`Image Booted` identifies the software image used on the current boot.

On modular EOS, `supervisor_redundancy`, `chassis_modules` and
`supervisor_file_replication` report supervisor roles and configured and
operational protocols, module state, and file synchronization. Configured SSO
and operational SSO are separate fields.

On Junos, `virtual_chassis` reports members and `virtual_chassis_ports`
reports ports and neighbors in the device's default member scope.
Use `routing_engine` for Routing Engine status and
`routing_engine_switchover` on an enrolled backup Routing Engine for
configuration and kernel replication. `mclag_iccp` reports ICCP sessions and
`mclag_interfaces` reports the device's local and peer observations for its
multichassis aggregate interfaces.

Parsed chassis queries include `chassis.records` and `chassis.complete`.
Helper parses the redacted snapshot and places each observed record on the page
that contains its first source line. Follow `next_offset` with `content_sha256`
to collect the remaining records. A recognized paged result reports
`status: incomplete` and `complete: false` on every page. Unrecognized or
device-truncated captures retain recoverable rows and report their capture status.
The hardware-specific formats were checked with fixtures. Physical verification is pending.
Live reads of 2026-12-02 on fixed or standalone virtual platforms cover only
their negative answers. cEOSLab 4.36.1F refuses `show redundancy status` and
`show module` as unavailable on its hardware platform (`unsupported`) and lists
its files as `Unsynchronized` in `supervisor_file_replication`. A standalone
EXOS-VM 33.6.1.14 reports `stacking_ports` as not implemented on the platform
(exit status 250), does not recognize `show slot detail` (`unsupported`) and
ends `show stacking detail` with exit status 250 and no output (an error, no
records).


The ReDoS fixes bound Wi-Fi key/value whitespace, Junos LACP/route age,
EOS/Junos LLDP, CLI diagnostic/pager matching and multiline refusal whitespace
(`^[^\S\n]*` keeps leading whitespace on its own line). A pager at the end of the
capture is `truncated`, including one appended to the final data line without a
newline, as in `1fad86c`. A standalone final prompt may have trailing blank lines. An appended marker followed by a newline, or any marker followed by later data, is not a terminal pager. The historical classifier matrix covers 1023 texts (1012 earlier texts plus five live OSPF, four FortiGate-local and two NX-OS port VLAN captures):
all real captures, FortiGate-80F files and HA responses, FortiADC export, Ruckus
transcript, identity, documentation and table fixtures. It checks all 11 profiles
plus no profile at rc 0/1/250, with three `command` variants. Linux network captures and their manual expectations are now included in the unified replay collection.

Refusal detection matches `1fad86c` on every capture. The retained pager rule
necessarily changes two complete Junos ELS logs (`log_messages` and
`log_interactive_commands`): `truncated` → `ok` at rc 0, and to `transport_error`
at rc 1/250, except Switch Engine rc 250 which is `ok` under its historical success rule.
These 72 raw status differences are separate from the parsed-table exception.
Raw `ssh_read` already removed this Junos artifact before classification; the
product correction now also removes its standalone line and following blank
erasure line. Both queries use `| last 200 | no-more`. Each of the two captures
retains all 200 messages returned by the device.
Table tests reproduce an IOS LLDP description containing `% Permission denied`
and check real refusal shapes on every profile.

| Profile | Interface | VLAN / MAC | ARP / ND | LLDP | Route |
|---|---|---|---|---|---|
| Linux | `links` (state, flags, MAC), or enrolled `overview_link_statistics` (adds MTU and bond kind, mode, members and member state); enrolled `interface_link` with `interface` adds MTU and bond fields | no VLAN table; `bridge_fdb` including multicast/local rows | `neighbors` for ARP and ND; NUD state in `type` | unsupported | `routes` (IPv4 whole table, optional local longest-prefix lookup); IPv6 routes unsupported |
| Extreme Switch Engine (EXOS) | `ports` (display string as description, speed, `trunk` = more than one VLAN); VLAN tag absent | summary VLAN lacks ports (tag 4095 of `Mgmt` included); FDB with VLAN name and tag | yes, with VR | `lldp_neighbors_detail`: capabilities and management address when the neighbour sends them | `route_table` for IPv4. An IPv6 `ip` selects `ipv6_route_table`. Both lookups select the longest matching prefix locally. For the full IPv6 table use `ssh_read`, as `switch_read` does not accept a whole-table IPv6 selector on Switch Engine. |
| IOS / IOS XE | status, name, speed, VLAN/trunk; admin may be absent | yes; CPU and SVI rows are not hosts | yes | detail | `route_table` (whole table without `ip`); `route_lookup` with `ip`, with whole-table fallback on empty IPv4 lookup |
| NX-OS | status | yes (`Legend:`, vPC peer-link) | yes | detail (`lldp_neighbors`) | existing address lookup, or the whole default-VRF table (`route_table`) |
| EOS | status | yes (Cpu is no port, PEt is the MLAG peer) | yes | `lldp_neighbors_detail`: capabilities and management address when the neighbour sends them | `route_table` (whole table without `ip`); `route_lookup` with `ip` |
| Junos (common catalogue) | terse incl. pseudo interfaces; description/speed/VLAN absent | unsupported by common catalogue | yes (`no-resolve` layout, flags such as `permanent published`) | detail (`lldp_neighbors_detail`: capabilities, management address) | existing address lookup (`detail` layout) or every routing table (`route_table`, VRF = routing instance) |
| Junos ELS | terse | yes (any release layout: Age, GBP Tag, NH Index columns); MAC VLAN name may lack numeric tag | yes | detail | as the common catalogue |
| FortiOS | FortiGate `physical_interfaces`, or FortiSwitch `managed_switch_port_stats` (serial required) | FortiGate VLANs via `interface_vlan_ids`; FortiSwitch MAC via `managed_switch_mac` | `arp_table` (`get system arp`), `ipv6_neighbors` | FortiGate `lldp_summary` or FortiSwitch `managed_switch_lldp` (no management IP) | `route_lookup` or `ipv6_route_lookup` with an enrolled `ip`. Without `ip` use `routing_table` for IPv4 or `ipv6_routing_table` with `address_family="ipv6"`. |

For FortiLink-managed `mac_entry`, `lldp_neighbor`, `interface`, `interface_errors` and `port_vlan`, supply `managed_switch`, for example

```python
switch_read(target="gateway", table="mac_entry", managed_switch="S000SSSS00000001", vlan_id="100")
```

The serial must be in the target's `read_inventory.managed_switches`; the target
must enable `managed_switch_mac` or `managed_switch_lldp`, respectively. Both the
proxy and worker enforce the existing catalogue slot and inventory policy, as for
`locate_endpoint`. The MAC/LLDP queries retain their existing permissions. The response echoes the
selected `managed_switch`; each page reads only that serial with the fixed catalogue
command. For these managed reads, missing serials and selectors on other tables/profiles are invalid arguments;
unlisted serials and disabled queries are refused before any device read.
MAC/VLAN filters and pagination work as for other profiles.

Enable `managed_switch_port_stats` for link state/speed (`interface`) and
cumulative RX/TX errors and drops (`interface_errors`). Both tables accept an
optional `interface="port3"` that must be enrolled under `managed_switch_ports`;
without it they read all ports of that serial. Unreported CRC/flap counters stay null.
For `port_vlan`, enable both `managed_switch_port_vlans` and `interface_vlan_ids`:
the two fixed `show` reads resolve configured `vlan`, `allowed-vlans` and
`untagged-vlans` names to numeric IDs. Results carry `source: configuration`,
including `locate_endpoint` VLAN findings; this shows configured carriage, not
forwarding state. A refused configuration read is `unsupported` with a reason.
`interface` filters `port_vlan` locally. Its `oper_status` remains null; location
reads actual link state separately. These RO outputs were captured on 2026-11-10
and replayed in parser/proxy/worker tests. Unsupported FortiOS tables return
`status: unsupported` with `data.field: table` and `data.supported_tables`,
without device contact.

The two FortiSwitch configuration queries expose a local projection of the VLAN fields also through `ssh_read`; unrelated fields are omitted, malformed configuration lines are reported by line number without their values, and source hashes describe this projected, redacted text.
The read-only captures of FortiGate 80F, FortiOS 8.0.2 build0251 (2026-11-09) include
MAC flags/trunks and the `Portname Status Device-name ... Port-ID` LLDP summary;
empty LLDP slots produce no neighbour. LLDP capabilities use canonical comma-separated
codes (`B,W,R,S`); the summary has no management address, so `management_ip` is null
and coverage reports that missing field. FortiSwitch firmware was not captured.


`ip_interface` has one record per IPv4 address on existing switch adapters or per IPv4/IPv6 address on Linux
(an interface without an address emits no record; its state is in `interface`). `prefix_length` is a number, `vlan_id` the VLAN of an SVI (`Vlan10`, Junos `irb.10`,
the Switch Engine VLAN), never derived from a subinterface number such as `Gi0/1.10`, whose dot1Q tag the output does not
print. `admin_status` is `up`/`down`; `oper_status` is `up`/`down` on existing switch adapters, while Linux preserves its additional printed states. Unprinted values stay null.

| Profile | Source of `ip_interface` | What it gives |
|---|---|---|
| IOS / IOS XE | `ip_interfaces` (`show ip interface brief`) + `route_table` | address, Status (administratively down → admin down) and Protocol (oper); the brief output has no mask, so `prefix_length` comes from the connected route (`C`) of the same interface that contains the address; without that route (interface down) or without `route_table` in `enabled_queries` it stays null (warning `route_table_join_not_enabled`) |
| NX-OS | `ip_interfaces` + `route_table` | as IOS (`direct` route), `admin-`/`protocol-` state and `vrf` from the VRF heading |
| EOS | `ip_interfaces` | address with prefix length, Status (`admin down` → admin down) and Protocol |
| Extreme Switch Engine (EXOS) | `ipconfig` (`show ipconfig`) + `vlan_summary` | the routed VLANs with address and mask, flag `E` (enabled) and `U` (up); `vlan_id` is the tag of the VLAN of the same name from `vlan_summary` (warning `vlan_summary_join_not_enabled` without it) |
| Junos, Junos ELS | `interfaces` (`show interfaces terse`) | every `inet` address of a logical interface, continuation lines included; an address printed without a mask (`lo0.0`) keeps `prefix_length` null; `inet6` is not part of this table |
| FortiOS | `system_interfaces` (`get system interface`) | every interface with an address other than `0.0.0.0`, mask as prefix length; `status` is the configured state (`admin_status`), the output has no link state and no VLAN ID, so `oper_status` and `vlan_id` stay null |

On FortiOS, `switch_read(table="ip_interface_v6")` uses the enabled
`ipv6_interface_addresses` query. It reports one record per kernel address
assignment and accepts a local `interface` filter. Administrative and link
states are null. In multi-VDOM mode the table uses the `interface_vlan_ids`
ownership check before returning rows for the session VDOM.

The `interface` filter also applies to `interface`, `port_vlan` and supported `interface_errors` reads (FortiGate-local tables reject it).
It uses the profile normalizer (`Gi0/1.10` → `GigabitEthernet0/1.10`; Linux preserves names). Enabled auxiliary reads are `route_table` (IOS/IOS XE/NX-OS), `vlan_summary` (Switch Engine), and Linux `links`/`routes`.
Sources and failures share the envelope. Linux route joins report unknown defaults as `routes_partial`
and leave gateways unknown when an unreadable multipath default can affect them. Raw unknown route
lines are available in `route`. An IOS or IOS XE target that declares `device_types` `router` without `switch` reads the
`interface` table from `ip_interfaces` instead of `show interfaces status`, which a router image refuses: name,
`admin_status` and `oper_status` only (`speed`, `vlan_id` and `trunk` stay null; only `vlan_id` and `trunk`
are listed in `coverage.missing_fields`).

`aggregate` exists for Switch Engine only (`lacp`: `show lacp`): the LAG master ports, which the Switch Engine FDB prints like
physical ports. `locate_endpoint` prefers enabled `lag_summary` (`show sharing`) on Switch Engine vantages,
which identifies both LACP and static master ports as transit. Without that permission it reads
`aggregate` to identify LACP transit ports, but cannot rule out static aggregation: an edge is not
promised (`aggregation_not_verified`). A failed or unparsed sharing read also leaves the edge unverified.

LLDP `capabilities` is one canonical string of the IEEE 802.1AB letters `O P B W R T C S`
("B,W" = bridge and WLAN AP), whatever spelling the OS prints; CDP `capabilities` stay as advertised text. `coverage.missing_fields` normally
lists a required field only when no row supplies it; empty values in some rows are normal.
The ELS MAC/VLAN join instead reports fields null in any returned row.

The rows are OS profiles; a switch, router or firewall running the same OS uses
the same row, and a table or command the box does not provide is reported as
`unsupported`. The L2 tables (`vlan`, `mac_entry`, `lldp_neighbor`) and routing
tables (`neighbor_l3`, `route`) are bound to catalogue templates only. A template
that carries a group is usable on a target only when its `device_types` declares
that type; templates without a group (all current ones) serve any type. No
permission or firmware support is implied by this table. Fixtures and their
[manufacturer sources](../tests/fixtures/tables/README.md) qualify selected text
layouts offline. Other layouts are retained in `unparsed` rather than discarded.

`vlan_id` is a decimal string 1–4094, `mac` is a strict MAC literal and `ip` is an
IPv4/IPv6 literal (no hostname, prefix, zone, whitespace or CLI metacharacters).
Filters run locally over the classified full capture. `neighbor_l3` selects
ARP by default, ND when `ip` is IPv6; Linux `neighbors` returns both families without an IP filter. `route` with `ip` uses the catalogue lookup (the address must
also be enrolled under `addresses`) or selects the longest prefix locally on Switch Engine (IPv4 or IPv6) and Linux (IPv4).
`route` without `ip` returns the whole table where supported (`route_table` on IOS, IOS XE,
NX-OS, EOS, Junos and Switch Engine; `routing_table` on FortiOS; `routes` on Linux). Elsewhere a missing `ip` returns a tool error result containing `code: -32602` with `data.field: "ip"`.
`ospf_neighbor`, `bgp_peer`, `lag` and `stp_port` exist for IOS, IOS XE, NX-OS and EOS (`ospf_neighbors`,
`bgp_summary`, `lag_summary`/`port-channel dense`, `stp_tree`) and for Junos (`ospf_neighbors`, `bgp_summary`,
`lacp_interfaces`; `stp_interfaces` on ELS only; the Junos spanning-tree `instance` is the instance number, `0` for RSTP/CIST); a
protocol that is not configured (`% BGP not active`, `% BGP inactive`, `! IPv6 routing not enabled`, Junos `BGP is not running`,
`Spanning-tree is not enabled at global level` and `warning: lacp subsystem not running - not needed by configuration.`) is
`not_applicable`, a valid response with `ok: true` and MCP `isError: false`. Triage tools retain it as missing evidence and an `incomplete` verdict when the protocol is required; it does not mean a healthy protocol. On NX-OS a feature that is off answers
`Syntax error while parsing`, which is `unsupported`; a whole-table read of BGP, OSPF, OSPFv3 or DHCP snooping whose entire
reply is this refusal of its own command with exit status 16 is `not_applicable`. IOS and IOS XE answer a command outside the account's view and a
command the image does not have (on a router image `interface`, `vlan`, `mac_entry` and `lag`) with the same
`Line has invalid autocommand "..."` or `% Invalid input` line, so such a read stays `permission_denied` and carries
`hint`: `The command was refused by the account or does not exist on this image (for example a router image without switching commands)`.
Check the image before the account's rights. OSPF neighbour `state` uses lowercase canonical names (`full`, `2way`,
`exstart`, etc.); EOS `2 WAYS`, NX-OS `TWOWAY` and Junos `2Way` become `2way`. Junos `role` is
absent (the summary prints no DR role).
`state` of an OSPF neighbour is the part before `/` (`full`, `2way`) and `role` the part after it (`DR`,
`BDR`, `DROTHER`, none on point-to-point links); a BGP `state` is `Established` for a numeric IOS
`State/PfxRcd` and `prefixes` holds that number; `stp_port` role and state are spelled out
(`designated`/`root`/`alternate`/`backup`, `forwarding`/`blocking`/`learning`/`discarding`) whatever
the OS abbreviates.
The shared [value names](normalization.md#operational-value-names) also apply to route protocols, BGP states and LACP protocols.
A route filter selects its containing route, not a fictitious per-record IP field.
For ELS MAC records, an enabled `vlans` query joins observed names to numeric tags; this additional source and any failure appear in the same envelope. No arbitrary query name or command is accepted by this interface.
The proxy reserves the read plan against the target `rate_limit`, including enabled joins, fallbacks and error adapters;
a simple read costs one, a joined ELS MAC or IOS/IOS XE/NX-OS/EXOS IP-interface read two.
Linux `ip_interface` consumes three reads when both `links` and `routes` are enabled
(`addresses` + `links` + `routes`). With `rate_limit.requests` below 3, this call is
always refused with `RateLimitError`; waiting for the rate window does not help.

### Managed FortiSwitch over FortiLink

Set `managed_switch` to an enrolled FortiSwitch serial on the FortiGate
target. The forms without a serial read the FortiGate's local tables.

| Table | Enroll in `enabled_queries` | Result |
|---|---|---|
| `stp_port`, `stp_bridge` | `switch_stp` | CST (instance 0). Port rows include role, state, cost and priority. The bridge row has bridge ID, root ID, root port and root cost. A root bridge has no root port. Root-port reporting on a non-root bridge is covered by synthetic replay. |
| `lag` | `managed_switch_port_vlans`, `switch_trunk_status` | Configured membership where reported, plus operational protocol, status, role and per-member status for up to eight enrolled trunks. `trunk_gaps` identifies unmapped trunks, unreadable replies and trunks beyond the read limit. |
| `transceiver` | `switch_modules` | An explicit empty-cage listing returns an empty table. Occupied optics and DOM measurements are unqualified and report `source_limit`. |
| `vlan` | — | Operation reports `source_limit` until a qualified operational source is available. Use `port_vlan` for configured membership. |

For LAG, enroll the serial under `managed_switches`, every permitted trunk
name under `managed_switch_trunks` and each pair under
`managed_switch_trunk_bindings` as `<serial>:<trunk>`. Enroll each switch
separately when it uses a shared trunk name. The port configuration can omit
automatic ISL and MCLAG trunks. Enroll those explicitly to read their status.
LAG coverage remains incomplete with `trunk_inventory_unverified` even when
every enrolled trunk was read. Configured trunks outside the enrollment appear
in `trunk_gaps` with `permission_denied`.

`interface_errors` reports received and transmitted octets alongside aggregate
error and drop counters. `source_limits` identifies unavailable CRC and
link-event counters. LAG member `link_failure_count` is scoped to the trunk.
Flap guard's count is scoped to the guard window.

Read-only CLI captures cover FortiGate-60F on FortiOS 7.6.8 with FortiSwitch
108E, and FortiGate-80F on FortiOS 8.0.2 with FortiSwitch 224E-POE.
The CST captures show root bridges. Qualified module summaries listed empty
cages on both models.

## Endpoint location (locate_endpoint)

To trace a MAC learned on a FortiSwitch trunk, enable
`managed_switch_mac`, `managed_switch_lldp`, `switch_trunk_status` and
`switch_lldp_port`. Enroll the managed switch serials, trunk pairs and
member ports on the same controller. The Helper follows up members when
LLDP provides a physical remote port and the detail record identifies
the enrolled peer by serial. `trunk_paths` reports observations up to
four hops within the locate budget. Loops and multiple branches yield
`ambiguous`. A dual-homed MCLAG trunk can reach two enrolled serials and yield
`ambiguous` even when one peer's forwarding table contains the MAC. Trunk
status and per-member LLDP detail share the existing locate read budget. Those
reads can exhaust the per-target or total read limit before four hops. Missing
evidence appears in `missing`. The reason `trunk_members_unverified` means
the status and LLDP responses did not establish enough evidence to follow
all eligible members of the enrolled trunk.

For Cisco LLDP neighbors, Helper retains the preferred `management_ip` and can match secondary addresses from `management_ips` during endpoint correlation.

Example: `locate_endpoint(targets=["lab-gateway", "lab-access"], endpoint="192.0.2.10")`.
The caller supplies 1–64 distinct, already enrolled target aliases and exactly one
strict IP/MAC literal. No inventory scan, DNS endpoint lookup, neighbor-driven
connection, VLAN change, packet generation or new command is performed.
The proxy authorizes all aliases before injecting their authentication over the
private worker pipe; clients cannot provide authentication contexts.

Reads of different devices run concurrently (at most eight), with one SSH connection per device at a time, including aliases sharing an address/port; tables on the same device stay sequential and every read retains catalogue authorization and mandatory audit. The shared deadline is 59.5 seconds from the parent call, including worker startup, leaving cleanup within the 60-second boundary, and 40 physical CLI reads for up to eight aliases or eight reads per alias for larger scopes (at most 64 aliases, including managed-switch vantage slots). MAC correlation starts as soon as an enrolled cache resolves the IP, while the remaining ARP/ND readers continue in parallel; one slow cache cannot hold up a fast edge. After all ARP/ND readers finish, any later resolved MAC is also correlated against every saved MAC capture, reusing auxiliary captures. Transport reads use the remaining time. The per-alias physical read caps are exposed as `limits.target_reads`. The result retains all collected findings with the existing edge/transit/own-interface rules; a missed deadline or read limit returns `incomplete` (or an already established ownership/ambiguity verdict), with `coverage.complete`, `requested_targets`, `completed_targets`, `unfinished_targets` and target-specific `missing` reasons, so partial coverage never claims a fully located edge.

Readers are chosen by the inventory attribute `device_types`, never by the SSH
profile. For an IP the tool reads the enabled ARP or ND cache of its address family
(`arp_table`, `ipv6_neighbors`) from targets declaring `router` or `firewall`; a MAC
starts without a cache lookup. It reads every enabled MAC table (`mac_table`) from
targets declaring `switch`. If a MAC has no confirmed edge and only transit findings
(or no switch reader), it then checks enabled IPv4 ARP caches for an enrolled
interface owner within the same budget.
Linux uses its existing `neighbors` query for either IP family on a `router` or
`firewall` target and `bridge_fdb` on a `switch` target. A host neighbor observation
provides IP, MAC and the host interface in `neighbors_l3`; it does not prove an edge.
When the host has the endpoint as a neighbor but no matching bridge port, the result
stays `incomplete` with `bridge_port_not_observed` (without any switch reader
`no_enrolled_switch_reader`) unless another enrolled switch independently locates the endpoint. A matching FDB row supplies the bridge port in `findings`, with the same
auxiliary evidence requirements as other profiles; missing LLDP evidence leaves it
`unverified`. No bridge, traffic or additional catalogue query is created.
A layer-3 switch declares `["switch", "router"]`. The proxy refuses the whole call with
`policy_scope` when any named target is no reader at all (no declared type, or none of
its types has the matching enabled query); the error data carries `target`, the alias that
failed the check, so the inventory entry to fix is named. A worker started without that proxy check reports such a target
as `device_type_not_declared` and does not read it. Among reader targets, one whose
type does not match a table is simply skipped, and a missing reader kind is reported as
`no_enrolled_l3_reader` or `no_enrolled_switch_reader`. FortiGate
(`firewall`) uses its existing ARP/ND queries;
FortiLink switches use `managed_switch_mac` and `managed_switch_lldp` through a
`firewall` target, only for serials in `managed_switches`. A managed switch also consumes a target slot.
Targets past the 64-vantage limit are reported missing. Auxiliary reads follow each device’s MAC table only on
switches whose MAC table holds the MAC; a switch without it is a branch away from the
endpoint and costs its MAC table only. There LLDP is read first. On native switches, a port with an LLDP
switch neighbour is transit, so its `interface` stays null and its `vlan_membership`
`missing` (not read, no `missing` entry). Only when a matched port has no LLDP switch
neighbour do the Switch Engine, IOS/IOS XE, NX-OS, EOS and Junos profiles read the enabled
interface summary, `port_vlan` membership and, on Switch Engine, `show lacp`. The VLAN table is
read only to turn a VLAN name of the MAC table into its tag (Junos ELS), joined when
unambiguous. On FortiLink-managed switches a MAC on a FortiLink/ICL trunk is transit without further
reads, the switch's own MAC on its `internal` port is `own_interface_of_target`, port state is read only
on a switch with an edge candidate and the configured VLAN membership only once, for a confirmed edge
port. Completion time depends on the selected switches, reads and latency. Every physical CLI read, including the
once-per-alias identity check, consumes the shared read budget. With all seven GNS3 lab
nodes enrolled (IOSv, IOSvL2, cEOS, EXOS-VM, NX-OS, vJunos, IOL XE; every switch also a
router, every locate query enabled), the offline replay of their read-only output needs
28 reads for either the router VLAN interface address or its MAC
(`own_interface_of_target`) and 25–28 for a host behind the NX-OS or vJunos access port (`located`);
the earlier read order stopped at 40 reads (`read_limit`). Each read keeps its
existing catalogue authorization and mandatory audit. Endpoint location reserves `min(40, helper.rate_limit.requests, 7 + exos + vlan_reads + managed_reads * managed_switches)` reads per alias. `exos` is 1 on Switch Engine, otherwise 0; `vlan_reads` is 1 when the profile's port-VLAN query is enabled, plus 1 on campus profiles (IOS/IOS XE/NX-OS/EOS) or Switch Engine for its join. `managed_reads` is 2 (MAC/LLDP), plus 1 with FortiOS `managed_switch_port_stats`, plus 2 when both `managed_switch_port_vlans` and `interface_vlan_ids` are enabled. The worker caps actual reads per alias at that reservation, including identity and joins; exhaustion returns incomplete coverage with `target_read_limit`. The reservation permits a call to start under the default 30-request limit, but does not guarantee completion. FortiOS connection starts on one FortiGate are at least five seconds apart; the number of reads completed within the 59.5-second deadline depends on transport latency and queueing. An IP lookup needs ARP, per-switch MAC reads and auxiliary evidence for edge candidates; the practical switch count depends on enabled queries, transport latency and the deadline. Larger sites, including twelve or thirty switches, return partial findings with incomplete coverage when the deadline or read limit is reached; startup time, latency and additional matched switches can reduce this capacity. Unused reservations are not refunded: a reservation of 30 blocks subsequent calls to that alias for the rest of its 60-second rate window, even if fewer reads run. Each alias uses its own total `rate_limit`, without the triage sublimit; if any alias lacks the reservation the whole call is refused with `rate_limit` and no alias is charged.

An LLDP neighbour is a *switch* when it is an enrolled target (alias or management
address) or advertises bridge/router capability. A neighbour that advertises no capabilities
(Switch Engine sends neither capabilities nor a management address) is an enrolled target too when its
system name equals the host name of another enrolled target already read in this call, compared
without case and without a domain: the host name of the identity check (`show version`), on Switch Engine
and EOS the identity supplement `switch` (sysName of `show switch`) or `hostname` when that query is
enabled, read once per such target and counted against the budget (it fits the existing per-alias
reservation). Two enrolled Switch Engine switches in a row then give `transit` on the link and `located` at the edge of
the other switch with `lag_summary` enabled on the Switch Engine vantage; otherwise the edge remains
`aggregation_not_verified`. The LLDP chassis ID is not part of the table and is not compared. A neighbour with telephone (T) or
WLAN AP (W) capability and no router capability is a *phone* or *ap*; a WLAN AP that is also a
station (FortiAP advertises `B,W,R,S`) or whose system name starts with FortiAP/FAP is an *ap* too. An aggregate,
trunk, known uplink/peer-link description or switch neighbor is transit, except that a
port with a phone or AP is the edge as far as the switch can see
(`role: edge_behind_phone` / `edge_behind_ap`, `behind` names it). A MAC seen only on
transit ports without evidence of an enrolled interface owner is never "not found":
the verdict is `incomplete` with
`{"table": "edge", "reason": "edge_beyond_enrolled_targets", "port": ...}`, because the
endpoint sits behind a switch that is not enrolled. Unknown LLDP capabilities of a neighbour
that is no enrolled target, or unreadable MAC/LLDP/LAG prevent a confirmed edge. An empty readable LLDP table is normal for an endpoint.
A read is complete for correlation when its status is `ok` or `empty` and neither
`coverage.warnings` nor `warnings` contains `refusal_like_line_in_data`.
Other statuses (including `unparsed`, refusal and transport errors) add their status
to `missing`. The protection warning always adds its own reason to `missing`,
even together with `unparsed`; it prevents a definitive `not_found_in_checked_data`
and prevents a confirmed edge when it affects MAC/LLDP/LAG evidence.
An incomplete read of any table, including auxiliary interface/VLAN summaries,
makes the verdict `incomplete` unless multiple MACs/edges make it `ambiguous`
or a successful read directly establishes an enrolled interface owner. Ownership
is reported as `own_interface_of_target` with `own_interfaces` (target, interface,
IP, MAC and source table). Several owners on different targets remain ambiguous;
several interfaces of the same target can share a MAC. Ownership uses explicit
local/interface ARP evidence or matching addresses already read from interface
tables; when nothing located the endpoint, the enabled `ip_interface` read of each target that
no complete ARP cache rules out (IOS/IOS XE list their own addresses there; a cache holding the endpoint
learned it) finds EOS, NX-OS, Junos, Switch Engine and FortiOS addresses, for a MAC those its ARP entries resolve to. Transit findings are preserved without `edge_beyond_enrolled_targets`;
failures of other reads remain visible in `missing`.

Catalogue field gaps (`coverage.complete: false`, `missing_fields` or
`fields_absent_in_catalogue_output`) alone do not make a read incomplete for
correlation. Decisions use the observed MAC/port and existing LLDP capability
rules; absent unrelated fields such as LLDP management IP do not block an edge.
Interface/VLAN field gaps alone also do not block it. A missing VLAN tag on a
matched finding is still reported as `vlan_id_absent`. Switch Engine, IOS router IP
lookups, FortiLink and Junos ELS with a successful VLAN join can therefore return
`located` despite unrelated catalogue gaps. Unsupported layouts are explicit;
LLDP advertisements remain
untrusted observations. The tool cannot detect a silent downstream switch from
an empty LLDP table alone and makes no claim about connectivity or health.

Results include `verdict` (`located`, `own_interface_of_target`, `ambiguous`, `incomplete`,
`not_found_in_checked_data`), `findings`, `missing`, ARP/ND observations,
`vantage` (target/profile/table/time/source hash/status), actual `reads` and limits.
A candidate edge can remain useful with `incomplete`; multiple edges or multiple
MACs for an IP remain ambiguous. The wall deadline is enforced by an isolated
worker; on expiration the last completed evidence is returned and SIGTERM
unwinds SSH cleanup (up to two seconds for cleanup, then forced termination).
No device reads continue in a background thread.

FortiGate Wi-Fi clients: with an SSID in tunnel mode (the default), traffic
travels inside CAPWAP from the access point to the FortiGate, so the client MAC
is expected not to be learned on the switches between them. The lab returned
`not_found_in_checked_data` for the client, consistent with this expectation,
but did not record the SSID mode or establish why its MAC was absent.
Use `wifi_clients` with the client MAC or `wifi_triage` to find the access point
and radio, then `locate_endpoint` or LLDP for the access point to find its
switch port. With a locally bridged SSID (`local-bridging enable`), the client
MAC is expected on the access point's switch port; this case was not tested.

## Bounded table and REST results

`switch_read`, `wifi_clients`, `wifi_aps_live` and `wifi_rogue` accept `limit`
(default 100, 1–500 records), `offset` (default 0, 0–8,000,000 records) and
`max_bytes` (default 16,000, 1,000–48,000 bytes). These bounds are published in
`inputSchema` and checked before device access; invalid bounds return a tool error result containing `code: -32602`
with `data.field`. The byte bound covers the JSON result serialized with ASCII
escapes, including metadata; the MCP text/structured copies stay below the IPC
cap. A record is indivisible: one record or metadata that cannot fit returns
`ok: false`, `error_code: result_too_large`, `failed_step`, and `next: null`.
Such an error has `has_more: false`; increase `max_bytes` or narrow the filter.

`page` reports `offset`, `limit`, `max_bytes`, `total`, `returned` and full list
`counts`; `coverage.returned` counts returned normalized records. `has_more`
means another page is available, and `next` is either null or the next `offset`, `limit`
and `max_bytes` arguments. Repeat the same tool, target, filters and summary
option with those arguments. `status: "truncated"` describes an incomplete
device capture independently of `has_more`: an incomplete capture can have
`has_more: false` when all captured rows fit on the page. These new 1.0.7 tools
use no top-level `truncated` paging flag; the existing 1.0.6 SSH page fields keep
their contract. Rows are ordered as `records` then `unparsed`
for switch tables and `rogue` then `interfering` for rogue observations; the
record budget is shared across these lists. No unparsed line disappears
silently. Capture classification and field coverage describe the full read,
not just the returned page. A page limit does not change a successful status.

Each page performs a fresh device read and consumes its normal rate budget;
these record pages are not cached SSH snapshots. Check source hashes and
restart at offset 0 if the table changes. Local filters, VLAN/AP joins, signal
sorting and the AP summary view run before paging. `wifi_triage` filters its
REST client evidence before selecting a client, so the public page limit
cannot hide a client beyond the first page. Rogue `counts` retain full totals
and signal-filtered matches and report the page's returned rows.

REST failure `error_code` distinguishes `tls_pin_mismatch`,
`tls_verification_failed`, `tls_error`, `authentication_failed` (401),
`authorization_failed` (403), `timeout`, `http_server_error` (5xx), `http_status`
(other non-200), `invalid_json`, `invalid_response` (nonfinite numbers),
`response_too_large`, `unsupported_encoding`, `unparsed_envelope`,
`configuration`, `rate_limited` and `egress_denied` from `transport_error`.
`failed_step` is the fixed GET endpoint and `http_status` is numeric when known.
The older coarse `error_subcode` remains available for triage compatibility.
No response body or raw exception text is returned.

`triage_flow` preserves session recipe refusals as `ok: false`,
`error_code: restore_unverified|scope_refused`, `failed_step: session`, an
`incomplete` verdict and the same reason in `missing` and `chain.session`.
`restore_unverified` instructs the operator to inspect `diagnose sys session
filter` and, if set, clear it with `diagnose sys session filter clear`.
`locate_endpoint` stops all further reads on audit persistence failure and
returns `audit_preflight_failed` or `audit_post_operation_failed`; a failed
worker returns `worker_failed` and a deadline returns `timeout`, all with
`ok: false` and a structured `failed_step`.

## Log result window

The Helper keeps every selected log line in device order and masks credential
values before caching and byte pagination. Some catalogue commands limit the
window on the device. Query filters select the requested time range,
interface, severity or count. The IOS and IOS XE `show logging` configuration
summary is returned along with the in-memory log buffer.


### Wi-Fi diagnostic evidence (1.0.7)

`wifi_clients(name="TabletExample")` and `wifi_triage(name="TabletExample")`
match exact case-insensitive hostname. Triage requires exactly one MAC, IPv4 or
hostname; ambiguous names are reported as missing identity. `wifi_events` is an
optional step: an enrolled REST token supplies the preferred bounded wireless
history GET filtered by canonical station MAC before its 200-row limit; otherwise an enrolled SSH display query remains available. A failed
history read does not discard live signal/AP observations.

Both triage views always include `chain.observation` with the client AP name,
radio/band/channel/width, RSSI/SNR, utilisation/retry, retrieval times, separate utilization age and unknown common measurement ages.
Findings carry explanatory `text` and configurable `helper.wifi_thresholds`.
`no_rf_fault_found` means RF evidence is complete with no triggered RF rule;
`incomplete` means deciding radio data (including noise and interference) is missing.
A missing background RF/neighbor scan alone does not block a verdict when
operating-radio measurements are complete; `chain.rf` names the REST fallback
source. Client history reports filtered totals, parsed/returned counts and
completeness. Neither verdict proves wired connectivity. AP
LLDP is context in the separate missing wired step. Summary includes coverage
and significant history events (failures, disconnects with reasons, AP changes,
last successful connection and last DHCP), while full detail retains the bounded client timeline and technical AP identities. Historical errors older than a successful
association at the last successful observation are notices, even if the final snapshot fails.

Link RX/TX Mbps are separate PHY rates, not throughput. Current source traffic
and retry/discard remain separate. `wifi_rogue` with `mac=…` and `ap=…` defaults to relevant
AP/band/channel-overlap observations with signal ≥−75 dBm; `full=true` requests
all grouped BSSIDs and their observations. Missing context is explicit; counts
retain source totals and deduplication is marked. See the complete [Wi-Fi REST
contract](../../../docs/fortios-wifi-rest.md#diagnostic-interpretation-in-107) for
thresholds, units, timestamps, overlap uncertainty and enrollment. REST calls
reserve three reads for clients, two for APs and four for relevant neighbors.


Name-selected Wi-Fi results carry `identity_trust: "client_supplied"`: DHCP/device
hostnames are not authenticated identity. `name` needs REST and, where needed,
User & Device identity permission. Identity read failures remain in `missing`;
MAC selection avoids dependence on hostname enrichment. Unicode control/format
characters are refused. Significant summary history is capped at 20 groups,
with repeated-event counts and explicit omitted totals; authentication failures
use bounded event-index references and a total. Reason/status auth detection is
heuristic without a measured bad-PSK fixture and is independent of disconnect
class. Summary omits source hashes; full detail retains them without the entire
managed AP row or duplicated recent events. Both views expose
`findings_max_severity` alongside `rf_verdict`, even for `client_not_associated`.
Triage requires an AP observer, matching band and channel overlap through
`wifi_relevance` before a neighbor finding; the current controller-wide SSH scan
is context only. Unknown own width retains exact primary-channel relevance and
reports `width_unknown`; failed rogue context reads retain fixed failure fields
and `context_read_failed`. SSH history advice appears only without REST history
and with enrolled `wifi_events`; otherwise enrollment advice uses `target_scope`.

REST-enrolled `wifi_triage` reads `rogue_ap` and `interfering_ap` once each,
reusing its already selected AP/radio context. Neighbor findings require a
matching detecting AP and the same band/channel overlap rules as `wifi_rogue`;
strength comes from the selected observer. Interfering observations join their
BSSID to rogue spectral facts; unmatched rows cannot establish RF relevance.
Without REST, `neighbors.relevance_status` is `observer_unavailable` and
`F-WIFI-STRONG-COCHANNEL-NEIGHBOR` does not run. SSH scan remains context only.
Full triage history uses `history_limit` (default 100, 1–500) and
`history_offset` (default 0, 0–8 000 000), returning `truncated`, `page`, `next`.
Its complete structured result is limited to 48 000 bytes; compact timeline
records add `source_sha256`. Each continuation rereads sources and reserves
seven target reads (nine with port checks) plus eight when REST is enrolled. Prefer `summary=true` when full history is unnecessary.

IOS / IOS XE IPv4 route lookups that return empty read the enabled `route_table` and select its longest matching prefix. The result has `source: longest_prefix_from_table` and retains both reads in `sources`; a missing permission or failed table read is reported instead of asserting that no route exists.

Failed normalized transport reads carry an allowlisted `error_code` (`unreachable`, `timeout`, `dns`, `connection_refused`, `host_key_unavailable`, `host_key_mismatch`, `negotiation`, `auth`, `auth_method_unsupported`, `disconnected`, `output_limit`, `exit_status` or `transport_failure`) and the fixed advice of that class in `error`, in the result and in locate `missing`, with the same class in per-read audit `detail`, without exception or device text; a host key that cannot be read is followed by one credential-free SSH probe, so a host that does not answer is `unreachable`, `timeout` or `connection_refused` and only a host that answered without a usable key is `host_key_unavailable`; an enrolled LLDP neighbor matched by alias, verified sysName/hostname or enrolled management address yields `endpoint_not_seen_on_neighbor_target` instead of `edge_beyond_enrolled_targets` when no endpoint edge is observed.

Device output drops ANSI escape sequences and C0 controls except newline and tab before hashing, paging and client delivery; other text is preserved subject to existing secret redaction.

FortiSwitch configured membership preserves `allowed-vlans-all enable`: it expands only VLANs whose interface configuration establishes the same FortiLink parent as the native VLAN. Missing parent context leaves membership unknown with `allowed_vlans_all_context_missing`. NX-OS direct and local routes have no IP next hop. Junos route detail and whole-table reads both return only the active route entry, retaining all its next hops.

### Linux system and Admin evidence (`system_support`)

Enroll the query `system_support` for the target, then read the table:

```python
switch_read(target="linux-lab", table="system_support")
```

It returns one record with the operating system, its exact version, the network manager and `tested_operations`. `tested` applies only
to the listed operations; `admin doctor` gives the complete overview. The read needs no Admin access and changes nothing.

### Linux normalized network tables

Linux uses the existing `switch_read` tool for `interface`, `ip_interface`,
`route`, `neighbor_l3` and `mac_entry`. A fresh `uname -a` verifies Linux before
every read; an internal `version` lookup aliases the preserved `kernel` query.
Clients use the public `kernel` query for identity. The internal alias is reserved for Helper.
The identity parser reads kernel version and hostname; hardware model, serial and uptime
remain null. Query permissions and inventory-bound interface slots still apply.

`links` supplies administrative UP from flags, operational state (including
`unknown`) and MAC. It does not print MTU. Use this call with `interface_link` enabled and `eno1` enrolled in `read_inventory.interfaces` to read
MTU, MAC and states from `ip -details link show dev eno1`. The adapter recognizes
IPv4 GSO/GRO limits, bridge-port metadata, VLAN protocol/id and `permaddr`:


```python
switch_read(target="linux-lab", table="interface", interface="eno1")
```

When the target also enrolls `overview_link_statistics`, the whole `interface`
table reads it instead of `links`: the same single read of `ip -s -d -j link show`
returns the shared fields with MTU and recognizes bonds from `linkinfo`. No other
command runs, and without that query `links` remains the source. A bond record
(`linkinfo.info_kind` `bond`) adds `kind: "bond"`, `bond_mode` (the printed mode,
for example `active-backup` or `802.3ad`) and `members` (sorted names of the links
whose `master` is the bond; an empty list for a bond without members). A bond
member (`info_slave_kind` `bond`) adds `master`, `member_state` (`active` or
`backup`) and `member_mii_status` (`up`, `down`, `going_down` or `going_back`).
The `interface_link` detail of one enrolled interface recognizes the `bond` and
`bond_slave` lines and adds the same fields except `members`, which the detail of
one link does not print. Other links keep only the shared fields. A malformed JSON
object, a duplicate name, a bond without a recognized mode, or a member without a
recognized state or with an absent bond is reported in `unparsed` and makes
coverage incomplete; the remaining links are still returned.

The shared `interface` selector also supports a local name filter on existing
summary reads, so Linux detail passes the unchanged proxy argument validation.
It does not add a device command or query permission on other profiles.
The new shared
`interface.mac` and `interface.mtu` fields are optional and null on adapters that
do not supply them. Linux interface names retain their spelling; display-only
`@peer` suffixes are removed.

`addresses` keeps its 1.0.7 command and description (`ip -brief address`) and
emits one `ip_interface` record per IPv4 or IPv6 address, retaining the printed
prefix length and operational state; unaddressed links emit no address record.
Secondary IPv4 addresses are included in the same brief row. With `links` enabled,
the same `switch_read` joins MAC and administrative state from `ip -brief link`
by the Linux interface name. Without this permission those fields remain null
and the result reports `links_join_not_enabled`; no link read runs. WireGuard/tun
links without a hardware address retain `mac: null`. VLAN and VRF are not inferred.
With `routes` enabled, the same call adds the IPv4 default `gateway` via the same
interface. Missing or ambiguous defaults and IPv6 gateways remain null; without
permission it reports `routes_join_not_enabled` and makes no route read. Shared `ip_interface.mac` and `gateway` are optional and null on other
profiles, preserving their coverage. Linux-only unavailable switch fields do not
make coverage incomplete. `routes` retains IPv4 default, network and host routes
with the printed gateway, device and protocol. Multipath produces one record per
expanded next hop with its printed `weight`, including headers with `nhid` and
next hops with `via inet6`. An ID without expanded paths, a malformed path and
unknown route forms such as blackhole appear in `unparsed`. The route table
preserves decoded next hops. Each path inherits the header's `metric` (`null`
when omitted, `0` for an explicit zero). Each of `linkdown` and `dead` is true
if printed on the route or on that specific next hop, and false otherwise.
For example, with `default metric 2 linkdown` and two next hops, only the
first marked `dead`, their `[metric, linkdown, dead]` values are
`[2, true, true]` and `[2, true, false]`. These flags report the kernel output.
The tool does no reachability probe. Longest-prefix lookups and gateway joins
use the same selection rules as before.

In `ip_interface`,
an unparsed line beginning with `default` adds `routes_partial`. If any such
line lacks a `dev` value, including a multipath header with unreadable hops,
IPv4 gateways become null and coverage for those rows is incomplete. If all
such lines name devices, coverage becomes incomplete when an affected IPv4
interface lacks a resolved gateway. The gateway field accepts an unambiguous
IPv4 gateway on the address's interface. Transport
failures in an auxiliary read remain failures.

`neighbors` retains unresolved entries with null MAC and exposes the printed
NUD state in `type`. `bridge_fdb` retains each recognized entry, including
multicast and self entries and duplicate MAC/port entries with different VLANs
or VXLAN endpoints. It exposes a printed `dst` address as
`remote_endpoint`. Permanent and static entries have type `static`. Dynamic,
stale and entries without a printed state have type `dynamic`. VLAN stays null
when absent. An IP link address in brief output, such as `0.0.0.0` on
`sit0@NONE`, yields `mac: null`. Unknown line shapes leave coverage incomplete.

Read-only CLI captures collected on 2026-11-13 cover Ubuntu 24.04.5
(kernel 6.8.0-147-generic), a clean Debian 13.7 cloud VM
(kernel 6.12.111+deb13-cloud-amd64), and a Proxmox VE host running Debian 13.7
(kernel 7.0.14-28-pve). The three `linux_*_batch_b.json` scenarios in
`tests/fixtures/real/scenarios` contain 23 captures and 168 independently
transcribed records. Their replays exercise the real proxy request/response
paths and engine, including one joined address read per host (26 tests).
The Proxmox captures include a bridge and bridge-port metadata. No VLAN or bond
was present there; VLAN metadata has only unit tests. On the clean Debian VM the
bare name `bridge` was not in the PATH of the account: its FDB capture preserves
rc 127 and the expected `transport_error`, rather than claiming FDB coverage. The
query now names `/usr/sbin/bridge`. No package was installed for the capture. These new captures do not record an iproute2 version. Bonds are covered by a 2026-12-04 capture on a
Debian 13 VM (kernel 6.12.111, iproute2 6.15.0) in `tests/fixtures/real/linux-bond-20261204`: an
active-backup bond with an active and a down backup member, an 802.3ad bond and a bond without
members, read with `ip -s -d -j link show` and `ip -details link show dev`. The Helper records
matched a manual `ip -d link` and `/proc/net/bonding` before and after an active-backup failover.

The earlier Ubuntu capture (kernel 6.8.0-147-generic, iproute2 6.1.0)
is retained in `linux_ubuntu_24.04.5.json`: eight captures and 45 independently
transcribed records in `netops-replay/1` format. The new
scenarios use the project importer and preserve address/link/route relationships
while mapping all IP and MAC addresses to documentation ranges; Docker prefixes
are mapped consistently to documentation /24s. These are captured-output
replays, not qualification of a rebuilt release image.
