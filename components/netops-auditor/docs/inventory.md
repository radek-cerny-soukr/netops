# The inventory file

The inventory is the list of devices the family may reach. It is **the shared document of
`netops-core`, file version 2**: the common part of a device - its name, platform, address, role,
credential name, host key pin and legacy SSH exception - is read by `netops_core.inventory` and is
documented in [`../../netops-core/docs/inventory.md`](../../netops-core/docs/inventory.md).
That page is the schema of everything this one does not repeat.

What each component needs for itself lives in a section of its own name. The auditor owns the
`auditor` section, and this page is its schema. **A device is the auditor's when its `auditor` field is
an object**; a device whose `auditor` is `null` belongs to another component, and the auditor neither
validates nor reads it.

Both loaders are **fail-closed**. Every field below must be present in every `auditor` section, even
when its value is `null`, an unknown field is an error, and a wrong value is an error - never a
default. Every refusal names the device and the field: the common loader names the device by its
index in `devices`, the `auditor` section by its `name`.

## A document with one device of each channel

```json
{
  "version": 2,
  "devices": [
    {
      "name": "fw-a.example.invalid",
      "platform": "fortios",
      "address": "192.0.2.10",
      "port": 22,
      "role": "perimeter",
      "credential": "fw-a-audit-ro",
      "host_key": "<OpenSSH public host key matching host_key_fingerprint>",
      "host_key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "legacy_ssh": null,
      "auditor": {
        "channel": "ssh",
        "source": null,
        "required_sections": ["system global", "system interface", "firewall policy"],
        "tls_fingerprint": null
      },
      "helper": null
    },
    {
      "name": "fw-b.example.invalid",
      "platform": "fortios",
      "address": null,
      "port": null,
      "role": "internal",
      "credential": "fw-b-audit-ro",
      "host_key_fingerprint": null,
      "legacy_ssh": null,
      "auditor": {
        "channel": "fortios-rest",
        "source": "https://192.0.2.20",
        "required_sections": ["system global"],
        "tls_fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      },
      "helper": null
    },
    {
      "name": "fw-c.example.invalid",
      "platform": "fortios",
      "address": null,
      "port": null,
      "role": "perimeter",
      "credential": null,
      "host_key_fingerprint": null,
      "legacy_ssh": null,
      "auditor": {
        "channel": "file",
        "source": "/var/lib/netops/auditor/inputs/fw-c.conf",
        "required_sections": ["system global"],
        "tls_fingerprint": null
      },
      "helper": null
    }
  ]
}
```

FortiOS SSH collection checks the enrolled OpenSSH public host key against its SHA-256 fingerprint before connecting. Replace both example values with those of the enrolled device. Extreme Switch Engine (EXOS) SSH collection uses the fingerprint to verify the key obtained by the SSH probe.

Inventory examples describe the accepted input structure; validate each source against the documented schema before use. See [compatibility boundaries](../../../docs/compatibility-boundaries.md#catalogue-and-parser-coverage).

`version` is `2`. A legacy version `1` document is refused, naming
the version found and the one expected:

```
inventory file inventory.json: unknown inventory file version 1, expected 2
```

The old per-device fields `channel`, `source`, `required_sections` and `tls_fingerprint` moved into
the `auditor` section, `consumer` is gone (the section itself says whose the device is), and the
target of the `ssh` channel is now the common `address` and `port`.

For a file-channel snapshot, stop NetOps and run `docker compose run -T --rm netops auditor import-snapshot --name fw-c < snapshot.cfg`. Use the printed private destination as `source`. The import is create-only, runs as the Auditor UID and preserves raw UTF-8 bytes up to 64 MiB (a Linux snapshot is validated and stored masked like a collected one, a Ruckus snapshot as its validated projection); `collect` still evaluates `required_sections`. See the [input import workflow](../../../docs/quickstart-1.0.md#private-snapshot-and-policy-files).

## The `auditor` section

| field | value | note |
|---|---|---|
| `channel` | `file`, `fortios-rest`, `ssh` | one channel per device, no fallback - see [`channels.md`](channels.md) |
| `source` | text, or `null` | a path for `file`, `https://host[:port]` for `fortios-rest`, and **`null` for `ssh`**, which is reached by the common `address` and `port` |
| `required_sections` | non-empty list of texts | section names the dump must hold, written without the header its platform puts around them - see below |
| `tls_fingerprint` | 64 hex characters, or `null` | required for `fortios-rest`, optional for FortiADC `ssh`, `null` otherwise |
| `fortilink` | object, only for platform `fortiswitch` | `{"controller": "<device name>", "serial": "<serial>"}` - see [FortiSwitch through FortiLink](#fortiswitch-through-fortilink) |

## What a channel requires of the common part

The channel decides what the shared fields must hold. Each of these is checked when the inventory is
loaded, and the refusal names the device and the field:

| | `file` | `fortios-rest` | `ssh` |
|---|---|---|---|
| `source` of the section | path to a dump | `https://host[:port]` | `null` |
| `credential` | `null` | required | required |
| `address` / `port` | may be `null` | may be `null` | **required** |
| `host_key_fingerprint` | - | `null` | **required** |
| `host_key` | - | omitted | **required for FortiOS, FortiADC, Extreme Fabric Engine (VOSS) and the `ruckus` catalog (Unleashed and ZoneFlex)**; optional for Linux and Switch Engine, which are not scanned when it is set |
| `tls_fingerprint` of the section | `null` | **required** | optional for FortiADC, `null` otherwise |
| `legacy_ssh` | `null` (it needs a host key pin) | `null` (it needs a host key pin) | `null` or a profile |

The two fingerprints are pins: there is no trust on first use anywhere in this tool.

An `ssh` device without `host_key` is scanned for its host key before the collection: one `ssh-keyscan` connection per key type (ed25519, ECDSA, RSA), and the offered key must match the pin. A Linux or Switch Engine device with `host_key` is not scanned (Switch Engine since 1.0.18): the known-hosts line is the enrolled key. A Switch Engine switch with only an RSA host key logs each scan of another key type as a failed key exchange (`exsshd.RejctConnKeyExchgFail`, measured on X435-8P-4S). Take them with
`ssh-keygen -lf` for a host key and from the certificate for TLS, over a path you trust.

For FortiADC SSH, a TLS pin enables a supplemental read on the same management address at port
443. Pin the SHA-256 digest of the leaf DER certificate. The read uses the Auditor's password
credential and verifies the HTTPS device identity against the SSH identity.

A credential is a **record name**, never a secret. What the record must be per channel is decided when
the credential is resolved, not when the inventory is read: `fortios-rest` takes a credential of kind
`api-token`, `ssh` takes `password` or `ssh-key`, and the login of an `ssh` session is the `login` of
that record. The credential store is in [`../../netops-core/docs/vault.md`](../../netops-core/docs/vault.md).

## `required_sections`: the section name, never the header line

A section is named the way the auditor names it, not the way the dump wraps it. FortiOS opens a
section with `config system global`, so the entry says `system global`. Switch Engine marks a module with
`# Module vlan configuration.`, so the entry says `vlan`. Which header belongs to which platform is
in [`channels.md`](channels.md).

The name is paired whole - `system` does not match `system interface` - and the indentation of the
line in the dump plays no part.

**A section written as a header line is refused, not returned as missing.** A header never matches
itself, so such an entry would come back as a hole that is not there, and an audit tool that lies
about what is on the device is worse than one that stops:

```
completeness: required section 'config system global' is written the way platform fortios opens a
section in the dump (config <section>); the check needs the section alone, so write 'system global'
instead
```

The refusal comes from the completeness measurement, which runs **after** the snapshot has been
taken, not when the inventory is loaded. A typo here therefore ends a collection that has already
reached the device, and until then the same entry loads without a word.

## `legacy_ssh`: old algorithms are an exception, named per device

The field is part of the common device, so the whole family reads it the same way; the rules and the
options behind a profile name are in
[`../../netops-core/docs/inventory.md`](../../netops-core/docs/inventory.md) and
[`../../netops-core/docs/ssh.md`](../../netops-core/docs/ssh.md).
What matters here:

- The `ssh` channel talks with the algorithms a current OpenSSH client offers by default. Some
  switches that are still in service offer only `ssh-rsa` - RSA with SHA-1 - and with that default the
  collection stops before the credential is used.
- **The default does not move.** There is no global option, no environment variable and no command
  line flag; the only way is `"legacy_ssh": "rsa-sha1"` in the entry of the one device that needs it,
  and the field requires a pinned host key.
- The value is a **profile name**, not a list of algorithms, so no string from the inventory reaches
  the command line of `ssh`.
- **The exception is visible while it is used.** The collection report carries the profile name,
  or `none` when the session ran on current algorithms: `collection-legacy_ssh` in the text report,
  `collection.legacy_ssh` in the JSON report.
- When a device needs the exception and does not have it, the failed call says so and names the field,
  the profile list, and that there is no global switch.

## What the inventory refuses

From the common loader: a missing or unknown device field, a duplicate `name`, a `version` other than
`2`, a field whose name looks like a secret (`password`, `token`, `psk`, `private_key` and others), an
address that is not a canonical IPv4 literal or a lowercase DNS name, an IPv6 target, a `platform`
outside the closed list, a `role` outside `perimeter`, `internal`, `lab`, a host key pin that is not
`SHA256:` plus 43 base64 characters, a `legacy_ssh` profile that is not named in the family or has no
host key pin to go with it, and a device that no component consumes.

From the `auditor` section: a missing or unknown section field, a `channel` outside the three, a
`source` on `ssh` or a missing one elsewhere, an empty `required_sections` or an entry in it that is
not a non-empty string, a `tls_fingerprint` that is not 64 hexadecimal characters or one on a channel
that has no use for it, and every cross-check of the table above. A device the auditor reads is also
refused when its `name` holds U+001F, the separator the auditor puts between the components of a
finding fingerprint (rule, rule version, tenant, device, object key); a device of another component
is neither read nor checked.

## Auditor catalog and platform keys

Keep the inventory's platform key to preserve the device variant. IOS and IOS-XE share the
`cisco-ios` catalog. The collection and catalog mappings are:

| Inventory platform | Catalog | Channels |
|---|---|---|
| `fortios` | `fortios` | `file`, `ssh`, `fortios-rest` |
| `exos` | `exos` | `file`, `ssh` |
| `fabric_engine` | [`fabric-engine`](fabric-engine.md) | `file`, `ssh` |
| `cisco_ios`, `cisco_xe` | `cisco-ios` | `file`, `ssh` |
| `cisco_nxos` | `cisco-nxos` | `file`, `ssh` |
| `arista_eos` | `arista-eos` | `file`, `ssh` |
| `juniper_junos`, `juniper_junos_els` | `juniper-junos` | `file`, `ssh` |
| `linux` | [`linux`](linux.md) | `file`, `ssh` |
| `ruckus_unleashed`, `ruckus_zoneflex` | [`ruckus`](ruckus.md) | `file`, `ssh` |
| `fortiadc` | `fortiadc` | `ssh`; an exported file only with offline `auditor run` |
| `fortiswitch` | [`fortiswitch`](fortiswitch.md) | `ssh` through the FortiLink controller; the controller configuration file with offline `auditor run --serial` |

The parser uses names such as `line vty`, `interface`, `ip access-list` and `management ssh`
for indentation-based configurations. Junos uses top-level hierarchy names such as `system`,
`interfaces` and `firewall`. `required_sections` records the operator's expected scope.
Evidence for section visibility comes from the collector and parser.

Fabric Engine recognizes `management`, `accounts`, `snmp`, `ntp`, `logging`,
`ports`, `vlan`, `mlt`, `routing`, `isis`, `i-sid` and `vIST` for
`required_sections`. Inventory entries using SSH require the enrolled
public host key in addition to the fingerprint.

Linux uses the source names of [the Linux audit](linux.md#sources), such as `sshd`, `nft` or
`passwd-status`, for `required_sections`; a source that answered without complete content is
reported missing.

[Ruckus SSH collection](ruckus.md#collection-and-import) uses the enrolled public host key and the normalized snapshot section names.

## FortiSwitch through FortiLink

A FortiSwitch managed through FortiLink is its own device with `platform: "fortiswitch"`, so history,
baseline and status stay per switch. It is read through its controller and carries no target of its
own:

```json
{"name": "fsw-a", "platform": "fortiswitch", "address": null, "port": null, "role": "lab",
 "credential": "fsw-audit", "host_key_fingerprint": null, "legacy_ssh": null, "helper": null,
 "auditor": {"channel": "ssh", "source": null, "required_sections": ["switch-controller managed-switch"],
             "tls_fingerprint": null,
             "fortilink": {"controller": "fgt-a", "serial": "S000SSSS00000003"}}}
```

- `helper`, `address` and `port` are null. Otherwise the configuration is refused with
  `inventory.devices[].platform: is read only by the Auditor through its FortiLink controller; helper and
  address must be null` (diagnostic code `auditor-only`). The fields the switch inherits from its controller
  (`address`, `port`, `host_key_fingerprint`, `host_key`, `legacy_ssh`) must be null; the Auditor reports a
  value there with code `inherited` (`must be null; a FortiSwitch is reached through its FortiLink controller
  and inherits its address and pin`).
- A missing or incomplete `fortilink` object is refused at `inventory.devices[].auditor.fortilink`
  (code `fortilink`), a malformed serial at `inventory.devices[].auditor.fortilink.serial` (code
  `fortiswitch-serial`).
- `fortilink.controller` names a device of platform `fortios` in the same inventory with an address,
  a host key fingerprint and a public host key. The switch inherits that address, port and pin.
- `fortilink.serial` is the switch serial as the controller prints it (`S` and 11 to 15 upper-case
  letters or digits); a serial can belong to one device only.
- `address`, `port`, `host_key_fingerprint`, `host_key`, `legacy_ssh` and `helper` must be `null`;
  the channel is `ssh` only. `credential` names the switch's own vault record, which may hold the
  same account as the controller.
- `required_sections` names collection steps, such as `switch-controller managed-switch` or
  `switch-info status`; a step that did not answer completely is reported missing.
- The serials of the other switches behind the same controller are known switches: an LLDP
  neighbour with one of them proves an inter-switch link.

[FortiSwitch Auditor](fortiswitch.md)
