# Extreme Fabric Engine (VOSS) audits

<a name="fabric-engine-audits"></a>

Use the `fabric_engine` Auditor catalog and `fabric_engine` in the shared
device inventory. Core also accepts `fabric_engine` in inventory. The file input takes
a full ACLI configuration capture from `config terminal` through `end`.

```sh
docker compose exec -T netops netops auditor run --platform fabric_engine --device switch-example \
  --config - --json < switch.conf
docker compose exec netops netops auditor collect --device switch-example --json
```

These commands run in the running instance. While NetOps is stopped, use
`docker compose run --rm netops auditor ...` with the same arguments (`-T`
for the `run` example); a second container started with `docker compose run`
next to the running instance is refused.

NetOps supplies the tenant, store, inventory and vault from its configuration
([operator workflow](../../../docs/quickstart-1.0.md#auditor-operator-workflows)).
The `run` command also supports SARIF. To collect an existing configuration
file through inventory, select the `file` channel and provide the path as
`source`. A file can prove explicit settings. Live identity and role data
are required to apply defaults that are implicit in a normal capture. A
truncated capture, unsupported form or missing readback appears in rule
coverage as `not-evaluated`.

## SSH and delegated collection

Enroll the public host key and its SHA-256 fingerprint, and configure an
SSH credential authorized for the configuration view. The collector opens
one pinned interactive SSH session, identifies the platform in User EXEC,
then uses `enable` on the same session if Privileged EXEC is needed. It
runs fixed reads, uses the `no-more` suffix on configuration queries and
closes the session. A request for additional enable credentials ends
collection. The configured credential is the only one used.

Identity, active software, role, security mode and session mode appear in
the JSON collection metadata. A missing boot flag remains `unknown`.
A confirmed Enhanced Secure Mode returns an unsupported configuration
view. A `ro` account cannot read `show boot config flags` (`% Invalid input`
on 9.3.1.0 and 9.3.3.0). The collector then reads
`show running-config verbose` once: the measured line
`no boot config flags enhancedsecure-mode` proves classic mode, and the same
read supplies the defaults. Any other form of that line leaves the security
mode `unknown`, and the collector leaves defaults unproven. On a physical
5320-48T-8XE with 9.3.3.0 the verbose output continues after a second
`configure terminal` block, and on a physical 4220-12P-4X with 9.3.3.0 it has
many lines outside the configuration grammar, so on both the parse is
incomplete and the collection reports `defaults` as `truncated`. The default
values measured in that verbose read on these builds (the same six as on the
virtual 9.3.1.0 image) then apply from the built-in profile of the build.

The optional synchronization check uses `show ntp`. On a physical
5320-48T-8XE with 9.3.3.0, `ro` received `% Invalid input` for `show ntp`,
while the `rwa` account read it. With a `ro` collection account the
`ntp status` readback stays `command-rejected` and the synchronization rule
remains unevaluated; the configured NTP rules still use the configuration.
The 5320 and the 4220 have no `show virtual-ist` command, so their `vIST status`
readback is `command-rejected`; on the 4220 `ntp status` is `command-rejected`
for `ro` as on the 5320.

For gateway delegation, use a dedicated read-only credential in the delegated
profile and configure that Auditor instance with the `fabric_engine` catalog.
Delegation also requires an enrolled public key, the modern SSH profile and
the `ro` role returned for the logged-in account. The gateway authorizes the
device before opening SSH and rechecks the grant before storing the run.
Delegated callers receive a run receipt and can read their profile's findings
through the standard Auditor tools.

## Rule coverage

- Management checks cover the SSH and Telnet boot flags, cleartext web
  access, idle timeout, expected login role, explicit role lockout and an
  allowlist of enabled management VLANs. SSH source policy uses the ordered
  IPv4 rules in `show access-policy` when `management_prefixes` is configured.
- SNMP checks report configured legacy communities and SNMPv3 notification
  targets with an explicit security level below authPriv. Findings contain
  a rule code and location. The community, target identity and authentication
  material stay inside the collection.
- NTP checks cover global client state, configured sources and explicit
  authentication settings. Optional synchronization checks use `show ntp`.
  Syslog rules check global forwarding and enabled configured targets.
- Port rules cover administrative state on protected and unused physical
  ports and the configured PVID on ports with Auto-sense explicitly disabled.
  Static MLT membership uses exact physical-port membership lists. Routing
  intent checks both the global enable setting and explicit IPv4 static-route
  state in the global routing table or a named VRF.
- Fabric checks validate local SPBM B-VID and primary membership,
  I-SID ranges and B-VLAN binding conflicts, and local vIST/SMLT
  consistency. `show virtual-ist` provides independent evidence of
  operational state. A missing static B-VLAN is inconclusive because
  Auto-sense can create it dynamically.

Example policy for the file or SSH channel:

```json
{
  "version": 1,
  "platform": "fabric_engine",
  "protected_ports": ["1/1", "1/2"],
  "management_vlans": [10],
  "audit_intent": {
    "login_role": "ro",
    "management_prefixes": ["192.0.2.0/24"],
    "minimum_lockout_seconds": 300,
    "ntp_auth_required": true,
    "ntp_synchronization_required": true,
    "routing_required": true,
    "mlt_members": {"5": ["1/5", "1/6"]},
    "static_routes": [
      {"vrf": "example", "prefix": "192.0.2.0/24", "next_hop": "198.51.100.1"}
    ],
    "ports": {
      "1/3": {"role": "edge", "native_vlan": 20},
      "1/4": {"role": "unused"}
    }
  }
}
```

For global static routes omit `vrf`. The route must have an explicit
administrative state in the configuration. The MLT check handles explicit
static member lists. LACP partner negotiation requires separate evidence.
Use `audit_intent.vist_required` on switches where a vIST adjacency is
expected. Operational data requires SSH. Evidence currently covers local
configuration and state. Peer agreement, forwarding, saved-config drift,
PoE, IPv6 or trusted-host ACL variants, and effective SNMP user authorization require
additional evidence.

## Defaults and firmware

The collector accepts explicit values from a complete, interpretable verbose
read with the same credential. A separately measured profile for the virtual
5520-24T build `FEGNS3.9.3.1.0.GA` covers the Telnet flag, the web listener
and secure-only state, the CLI idle timeout, global syslog and global IP
routing. The normal capture must positively identify the relevant section
before those omitted values can be applied. An explicit configuration takes
precedence. Per-port PVID and Auto-sense settings require their own evidence.

Live Auditor collection on virtual 9.3.1.0 evaluated a pinned ACLI snapshot
with normal and verbose configuration, identity, roles, NTP, vIST and access
policy. The default profile and its limits are described in the
[release evidence](../../../release/support-evidence.json). Physical 9.3.3.0
remains unverified.

## References

- [NTP client configuration and operational output](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommonntpenablegloballycli.shtml)
- [NTP server options](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommonadding_an_ntp_server_using_cli.shtml)
- [SNMP notification targets](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/configuring_an_snmp_host.shtml)
- [SMLT interface configuration](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/vspcommoncreatingansmltfromanexistingmlt.shtml)
- [SPBM and IS-IS configuration](https://documentation.extremenetworks.com/Fabric%20Engine%20v9.3%20User%20Guide/fe_9.3_ug_revacdev/content/documents/Switch_Operating_Systems/VOSS_and_Fabric_Engine/fabric_engine_user_guide/configuring_minimum_spbm_and_is_is_parameters.shtml)

## L1 integration contract

The Auditor calls `parse(text)` on the `audit.l1_fabric_engine` plugin layer.
It returns a `Configuration`
with Core's line-numbered `snapshot`, section evidence, physical and
logical context identities, and a separately attributed management VLAN
operand. Section presence is independent of `complete(section)`, which
also requires verified collection and evidence that the section is intact.
An unrecognized command makes the sections it affects inconclusive. An
unrecognized command with no attributable section makes all configuration
sections inconclusive. A configured vIST peer with no proven VLAN type is
also inconclusive.
`switch` and `scalar` return the typed value and source line. A sourced
implicit value has line zero, and an unavailable value is `None`.
The `audit.fabric_engine_collect` layer puts this projection in `SnapshotMetadata.tree`
with identity and bounded operational results. Callers use Core for all
ACLI session transport and context parsing.
