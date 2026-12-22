# Collection channels

The auditor reads a device configuration through exactly one channel per device. The channel is
pinned in the inventory (`channel`), together with the fingerprint that channel needs
(`tls_fingerprint` for `fortios-rest`, `host_key_fingerprint` for `ssh`). There is no fallback
ladder: if the chosen channel fails, the collection fails and says why. Choosing a channel is the
operator's decision, so this page describes what each channel does and - more importantly - what it
does not do and what that costs.

Both device channels share the same rules:

- the answer is never logged; a `ChannelEvent` carries the request, the sha256 and the length of
  the answer,
- every command sent to a device is one `ChannelEvent`, with the request written down verbatim,
  also when a later step fails or the run is refused after the collection (an unparsable dump,
  a mandatory policy rule, a policy history mismatch): with `--store` those events are kept without a run
  (`run_id` empty); a recorded run and the events of its collection are written in one
  transaction, so a run is never stored without them,
- the credential never appears in the request, in the audit trail, in a `repr` or in an error text,
  and neither does anything the device wrote on standard error: an error names a classified reason,
  never the peer's words,
- the peer is verified before the credential is sent,
- the timeout is mandatory and finite,
- the answer is bounded in bytes as well as in time: `fortios-rest` holds its own budget (see
  below), `ssh` inherits the bounded receive of `netops_core.ssh`, and neither channel grows a
  buffer until the host runs out of memory,
- the transport is injectable, so the test suite never touches the network,
- the auditor never changes a device. Not a policy, not an interface, not even a console setting.

For Ruckus SSH, event hashes and lengths describe the
[normalized projection](ruckus.md#collection-and-import).

## Two things are called a profile

The word turns up on this page in two unrelated meanings, and mixing them up costs a collection:

| what | where it lives | what it is |
|---|---|---|
| an access profile | on the device, on the account or on the token | how much of the configuration comes back - the auditor neither sets it nor sees it |
| `legacy_ssh` | the common part of the inventory entry | a named set of SSH algorithm options, expanded by the transport - see below |

Neither is the auditor's to set. The third meaning is gone: the option `--profile` of `collect` was
removed; the login of an `ssh` session is now the `login` of the credential the
inventory names. The report says which account was used in `collection-profile` and which kind of
record opened the session in `collection-credential-kind` (in the JSON report, `profile` and
`credential-kind` inside the `collection` object); on `file` and `fortios-rest`, which log in as
nobody, the profile is `unknown`.
Ruckus Unleashed reports `enrolled-account` and ZoneFlex standalone reports
`ruckus-zoneflex-standalone` for the SSH profile.

## Channel `fortios-rest`

### What it does

- Sends `POST https://<host>/api/v2/monitor/system/config/backup?scope=global` and takes the answer
  as the configuration text. The API token travels in the `Authorization: Bearer` header, never in
  the URL: a token in a query string ends up in the device log and in every proxy log on the way.
- Never sends the token to an unverified peer - but the two ways it verifies are not the same
  thing. **Without a pin** the call runs on the default context: the chain is validated against the
  system CA store and the hostname is checked. That path is reachable only by calling the collector function
  directly; the inventory refuses a `fortios-rest` entry without `tls_fingerprint`, so `collect` always runs with a
  pin. **With a pin** in the inventory the context is opened
  with `check_hostname = False` and `verify_mode = CERT_NONE`, so the chain is not validated at all;
  the trust rests entirely on the sha256 of the certificate the device presented, which is compared
  against the pin before the request is sent, so a mismatch drops the connection with the token
  unused. A pin is not "TLS plus a fingerprint", it is a fingerprint **instead of** a chain.
  Measured against a local server with a self-signed certificate: without a pin the connection ends
  in `CERTIFICATE_VERIFY_FAILED`, with a pin it is established and the fingerprint decides.
- Default timeout 30 s, and it is **one** deadline: the request, the response headers and every
  block of the body are measured against the same moment, so a peer cannot hold the collection open
  by answering slowly in small pieces. The deadline reaches the socket itself: every receive is
  given only the time that is left, so the budget bounds the **sum** of the waits and not the idle
  time of one read, and an error status is read under the same clock. Measured against a local peer
  that answered one byte every 50 ms on a 0.2 s budget: the call ended after 0.201 s for a slow
  body, a slow error status and slow headers alike.
- **Bounded body, measured before a block is kept.** The answer is assembled block by block, and the
  running total is compared against `--max-response-bytes` of `collect` before each block is added,
  so a body that will not fit is refused while it is still arriving. The default is `8388608`,
  8 MiB - sized for a configuration export rather than copied from the 2 MB cap of `netops-helper`:
  the largest dump measured on this page has 57,258 lines, and
  even at a generous hundred bytes per line that stays under 6 MB. The refusal names the limit and
  nothing of the peer's words. To raise it, pass a positive whole number of bytes to `collect`, for
  example `docker compose run --rm netops auditor collect --device <name> --max-response-bytes N`.
- **An error status ends the call without a body.** When the HTTP status is not `200` the collector
  reads at most a small head of the answer, throws it away and reports the status alone. An error
  page is never assembled, never hashed and never anywhere near a log, and the channel event of such
  a call therefore records zero bytes - which is exactly what was taken from it.

### What it does not do, and what it costs

- **The export is not byte-stable.** Every PEM envelope of a private key is salted on its own, so
  two exports of an untouched device differ by hundreds of lines (~574 lines measured). A diff of
  findings over an unchanged device is therefore not empty unless those blocks are ignored.
- **The export carries private key material** (22 occurrences of `set private-key` measured), so
  more secrets pass through the tool than an audit needs.
- **The content depends on the access profile of the API user, not on the protocol.** With the
  `api_migration_rw` profile the answer misses the `super_admin` scope (the built-in `admin` account
  is absent). With the `super_admin` profile the same endpoint returned a superset of the CLI dump
  (17,323 lines against 16,115). A weaker profile gives a quietly incomplete picture.
- **The method does not separate reading from writing.** The backup endpoint is a `POST`, and the
  `/api/v2/cmdb/` branch can write. The boundary between read and write is the profile of the token,
  not the HTTP verb.
- Devices usually carry a self-signed certificate, so without a pinned fingerprint there would be
  nothing to verify the peer against; the inventory therefore requires `tls_fingerprint` for this
  channel.
- Only the `monitor/.../config/backup` endpoint is used. The `/api/v2/cmdb/` branch, which returns
  the configuration as JSON and would need no parser at all, is not used here.
- FortiOS only. There is no REST channel for any other platform.

### Tested against

**Verified live on 20 September 2026.** This collector used an `api-token` credential and a pinned
certificate against a FortiGate 80F, fetched the configuration backup and ran the six FortiOS rules
the catalogue held on that date: zero findings. Requiring an absent section produced
`fortios.snapshot.incomplete`, confirming that the live dump was parsed. The configuration was not retained. The earlier export-size and
access-profile comparisons above remain measurements from a different tool, not from this run.

## Channel `ssh`

The transport is `netops_core.ssh`, shared with the rest of the family: the client call,
the hardening options, the workspace and the two kinds of authentication are described in
[`../../netops-core/docs/ssh.md`](../../netops-core/docs/ssh.md) and measured there against real
devices.
What the auditor adds is the step table of the platform, the platform framing checks and the `ChannelEvent` of
every command; the prompt cleaning is `netops_core.prompt`. It adds **nothing** to the options of
the client.

### What it does

- Uses pinned, encrypted SSH. The primary response supplies the configuration. Supplemental
  commands provide evidence for specific rules.

  | Catalog | Primary read | Supplemental reads |
  |---|---|---|
  | `fortios` | `show` in one retained session | `get system status`, diagnostic `get system console`, targeted `show system admin` and `show log syslogd setting`, and targeted `show full-configuration <section>` |
  | `exos` | `show configuration` | `show version` and, if needed, `show switch` identify the model for the completeness proof. Both commands are read-only. If a required supplemental read fails, the snapshot remains incomplete and findings do not advance. |
  | `cisco-ios` | `show running-config` | `show privilege`, `show parser view` after the privilege read, `show snmp user`, and `show ip ssh` when `ip ssh version` is absent |
  | `cisco-nxos` | `show running-config` | `show snmp user`, `show user-account`, and `show nxapi` when NX-API is enabled with an unspecified HTTP listener |
  | `arista-eos` | `show running-config` | `show users detail \| json`, and `show snmp user` when an SNMP user or group is configured |
  | `juniper-junos` | `show configuration \| display set \| no-more` | `show cli authorization`, and `show configuration \| display inheritance \| display set \| no-more` when configuration groups are present |
  | `linux` | none: one fixed read-only command per source, listed in [the Linux audit](linux.md#sources) | each command's exit status and the class of its standard error, never its text |

- Cleans the device prompt out of the answer with `netops_core.prompt`, the rule the family
  shares - see below.
- Configures the client from arguments only, never from a system or user configuration file:
  `-F /dev/null`, `BatchMode=yes`, `StrictHostKeyChecking=yes`, `IdentitiesOnly=yes`,
  `ClearAllForwardings=yes`, `ProxyCommand=none`, `PermitLocalCommand=no`, `ControlMaster=no`,
  `ControlPath=none`. `ssh` is a binary that can start other processes, so it is kept on a short
  leash. The child gets a minimal environment (`PATH`, `HOME`, `LC_ALL`) with no agent socket.
- Adds the options of a named legacy profile, and only for the device whose inventory entry names
  one - see below.
- Checks the enrolled FortiOS public key `host_key` against `host_key_fingerprint` before connecting. For exec platforms, the SSH key probe supplies the key to compare with the fingerprint. OpenSSH uses a temporary `known_hosts` and `StrictHostKeyChecking=yes` for the authenticated connection.
- **Authenticates with a key or with a password.** A record of kind `ssh-key` is written into a file
  with mode 0600 in a private temporary directory and passed as `-i <path>`; a record of kind
  `password` is written into a file of the same mode that an askpass script reads, and the client is
  called with `BatchMode=no`, `PreferredAuthentications=password,keyboard-interactive`,
  `KbdInteractiveAuthentication=yes`, `NumberOfPasswordPrompts=1` and `PubkeyAuthentication=no`; the askpass script
  answers only a `Password:` prompt, once per connection, and refuses OTP and other questions, so there is no prompt
  loop or fallback to a key. Known limitation: a device offering both password and keyboard-interactive may count two
  failed attempts for one wrong password. Either way the credential never reaches `argv`, where `ps`
  would show it to every user on the machine, and never reaches a value in the environment: only the
  path of the file that holds it does. The directory is removed when the call ends, on every path.
- Default timeout 120 s per command. The FortiOS session also has a separate bounded login. Extreme Switch Engine (EXOS) bounds the key probe and the configuration read.
- **Limits of an SSH collection.** A FortiOS command and an IOS, NX-OS, EOS or Junos read end
  after 15 s without output (`SSH_IDLE_TIMEOUT_SECONDS`); the wait for the first output counts
  too. All commands of one collection share one byte budget, by default 8 MiB
  (`SSH_MAX_RESPONSE_BYTES`); `--max-response-bytes` of `collect` sets it for every remote
  channel, SSH included, and a Switch Engine configuration read is bounded by it as well. Both
  defaults come from a measured dump, not from the REST body cap: on 25 November 2026 one
  collection of a FortiGate 60F, read in one session opened with 120 s idle and 16 MiB, kept
  759,611 bytes in 27 commands over 8.6 s, of which `show` was 644,174 bytes (25,944 lines,
  3.3 s); the longest wait for the next chunk of any command was 0.59 s. The unqualified
  `show full-configuration` of the same device, read only for this measurement, was 1,416,988
  bytes (49,059 lines, 3.5 s). The budget is about eleven times the measured collection and the
  idle limit about twenty-five times the longest gap. A larger configuration needs a larger
  `--max-response-bytes`; the refusal names the command that exceeded it.

### Old algorithms, one device at a time

Switches that are still in service offer a single host key algorithm, `ssh-rsa`, which is RSA with
SHA-1. A current client refuses it and the collection ends before the credential is used:

```
Unable to negotiate with <host> port 22: no matching host key type found. Their offer: ssh-rsa
```

Turning SHA-1 back on for the whole tool to reach those boxes would be the wrong trade in an audit
tool: every other device would silently accept it too. So the weakening is a field of the device
entry in the inventory, `legacy_ssh`, and it is a **named profile**, not a list of algorithms:

| `legacy_ssh` | what the transport adds behind the bound options |
|---|---|
| `null` | nothing, the session stays on current algorithms |
| `"rsa-sha1"` | `-o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa` |
| `"rsa-sha1-dh14"` | the same two and `-o KexAlgorithms=+diffie-hellman-group14-sha1` (no auditor platform needs it today) |

The profile name is a key into a table in `netops_core.legacy_ssh`; the options themselves are written
down in that module. No string from the inventory ever reaches `-o`, so an inventory file cannot
smuggle an option into the command line of `ssh`. The field needs a pinned host key, so it cannot be
named for a device the client has nothing to recognise - the inventory is fail-closed and refuses
anything else, including a free-text algorithm list.

The name says what it costs: `rsa-sha1` is SHA-1, for that device, for the host key and for the
public key of the client. It is not a compatibility switch to set on a whole fleet. The full schema
of the entry, and how the exception is written down, is in [`inventory.md`](inventory.md).

The exception is visible in the run that used it: the text collection report carries
`collection-legacy_ssh` (the JSON report `collection.legacy_ssh`) with the profile name, or `none`
when the session ran on current algorithms.
The channel event, which is what the database keeps, does not carry the profile today.

Two details that measurement decided rather than reasoning:

- **The host key scan needs nothing for `rsa-sha1`.** The scan of `netops-core` asks for
  `ed25519`, then `ecdsa`, then `rsa`, one connection at a time, so it reads the `ssh-rsa` key of
  those switches and the pin is verified the usual way. The collector nevertheless passes the
  profile to the scan as well as to `ssh`, because `rsa-sha1-dh14` changes how the key is read:
  `ssh-keyscan` offers no SHA-1 key exchange, so for such a device the scan is one `ssh` connection
  that authenticates with nothing - see [SSH transport](../../netops-core/docs/ssh.md).
- **Only the two options above.** With them the negotiation gets past the host key and on to
  authentication; the key exchange picked `diffie-hellman-group16-sha512` and the negotiated cipher
  was the OpenSSH `chacha20-poly1305`, so no legacy key exchange or cipher profile is needed. If a box
  turns up that needs one, it gets its own named profile, measured first.

### When the client fails, it says why - in its own words, not the device's

`ssh` reports a failed negotiation on stderr and exits with 255. An answer of the exit code alone
would leave an operator with `failed with exit code 255` and no way to see that a legacy profile was
missing, so the message names a reason. That reason comes from the closed list in `netops_core.ssh`,
matched against what the client wrote; the raw stderr itself never reaches the message, because
stderr is written by the other side and a device can put a secret - or an instruction addressed to an
agent - into it. A failure whose text matches nothing in the list is reported as one this transport
does not recognize.

The raw text is not thrown away: it stays on the exception as `said`, where an operator-side log can
take it. What leaves the auditor - a `CollectError`, a CLI message, a report - carries the classified
sentence. The answer itself, stdout, is never logged at all.

When the client refused to negotiate and the device has no profile, the message also names the
device and says how the exception is written down - the field, the profile names, and that there is
no global switch. With a profile already named the remedy is not repeated, and it never appears for
a failure that is not a negotiation, such as a rejected credential.

### Primary FortiOS snapshot and targeted readbacks

The two commands, measured over this channel
(FortiOS v8.0.0 build0167):

| | `show` | `show full-configuration` |
|---|---|---|
| lines | 20,521 | 57,258 |
| `config` sections | 2,163 | 2,525 |
| `set private-key` | **0** | **22** |
| `set certificate` | **0** | **14** |

The unqualified `show full-configuration` includes defaults and can expose private key
material. The Auditor hashes the cleaned output of the primary `show` snapshot.
It requests `show full-configuration <section>` only for a fixed list of sections
used by the FortiOS rules, to establish effective values and compare table coverage.
Readbacks can contain sensitive fields. Channel events retain response sizes and hashes.

### The pager, and why it is not one universal command

FortiOS pages long output over this channel, and Switch Engine does not, which is where the two platforms
differ in a way the tool has to respect:

- **FortiOS** uses a bounded pager in the pinned interactive SSH session. The Auditor
  reads `get system console` for diagnostics. With `output: more`, it advances the
  pager in the existing session. A missing or refused console diagnostic allows the
  primary read to proceed. Collection issues a configuration read only after the prompt
  is established, and leaves the device's console settings unchanged.
- **Switch Engine**: no pager command is sent, and none is needed. Measured on
  19 September 2026 against Switch Engine 33.7.1: `show configuration` returned 10,728 bytes with zero
  `--More--` markers and a complete final module, and the byte count was identical across three
  shapes - with no preamble, in a fresh session after `disable cli paging` had been sent in a
  separate session, and with both commands sent in one session. `disable cli paging` used to be sent
  as its own step before the snapshot, on the reasoning that it was at worst a harmless property of
  the session rather than of the configuration (verified on the switch, where
  `show configuration | include "paging"` returned nothing after it was sent). The measurement above
  shows it was also unnecessary: the switch never paged over this channel regardless. The auditor
  sends nothing for Switch Engine now.

One universal "turn the pager off" command would still have to be a write on FortiOS, which is why
FortiOS keeps its own preflight command; Switch Engine needs no command at all.

### A one-shot command needs no PTY

The earlier one-shot measurement used the native SSH client and key authentication with no terminal allocated on FortiOS v8.0.0 build0167:

- `ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=... -o
  IdentitiesOnly=yes -i <key> <login>@<device> "get system status | grep Version"` - exit 0, 0.9 s,
  correct output, no PTY.
- the same invocation with `show full-configuration` - exit 0, 7.7 s, 57,258 lines, `config` 2,525 =
  `end` 2,525, so the dump is complete.

The one-shot measurement returned the dump without paging. The current FortiOS collector uses an interactive session with bounded framing for both collection steps.

### The prompt in the output, and the two hashes

The answer of `get system console` over the exec channel, measured on a
FortiGate 80F, `cat -A`, `$` marks the end of a line:

```
FortiGate-80F # output              : standard $
login               : enable $
fortiexplorer       : enable $
$
FortiGate-80F #
```

The prompt is **glued to the first line** and hangs at the end as a line of its own. The
configuration dump has it too:

```
first line:   FortiGate-80F # #config-version=FGT80F-8.0.0-FW-build0167-260420:opmode=...
last line:    FortiGate-80F #
```

Left alone, this breaks two things: the preflight never finds its field (the key on the first line
reads `FortiGate-80F # output`, not `output`), and the snapshot carries the hostname of the device
and a prompt instead of being only the configuration.

The prompt depends on the profile of the account. Measured on FortiOS over the
exec channel: the `super_admin` account answers with `<hostname> # `, and an account with a read-only
profile answers with `<hostname> $ `. A cleaner that knew `#` alone would leave the prompt of a
read-only account in the snapshot - and in its hash.

So the answer is cleaned by [`netops_core.prompt`](../../netops-core/docs/prompt.md), which the
helper uses as well, by a rule that is deliberately narrow:

- **only the first line** can lose a prefix, and only when that line starts with a prompt shape: at
  least one character that is neither `#` nor `$`, a space, then `#` or `$` and a space. A first line
  that begins with `#` - such as `#config-version=...` - is therefore never touched.
- **only trailing lines** can be dropped, and only when they are exactly the same prompt that was
  found on the first line. If the first line carried no prompt, nothing is dropped at the end.
- **the middle is never touched at all.** A `#` inside a value (`edit "net # 42"`, a comment line,
  even `set alias "FortiGate-80F #"`) survives byte for byte, because the cleaner never looks there.

That is why the rule is anchored on the prompt found at the beginning rather than on "a hash
somewhere": a configuration line that happens to contain `#` must not be at risk, and here it cannot
be by construction.

**Two hashes, on purpose.** `ChannelEvent.response_sha256` and `response_bytes` describe the **raw
answer** - what really came back over the channel, prompt and all. That is the trace of the channel
and it has to stay honest. `Snapshot.sha256` and `size_bytes` describe the **cleaned text**, which is
what the auditor evaluates and stores. So **the hash of a snapshot is not the hash of the raw
answer**, and on a device that prints a prompt the two differ. If you compare a snapshot hash against
a dump you took by hand, compare it against the cleaned text, not against the raw session output.
When the device prints no prompt the cleaner does nothing and both hashes are equal.

### What it does not do, and what it costs

- **The configuration of a FortiGate cannot be restored from it.** `show` carries no certificate and
  no private key material (0 occurrences of either, see the table above). That is an advantage for
  an audit and a disqualification for a backup.
- **The content depends on the profile of the account that logs in.** A weaker profile returns a
  quietly incomplete view, and the counts of `config` and `end` still match, so nothing looks wrong.
  Measured on FortiOS: an account with a read-only
  profile (every group `read`, `cli-show enable`) collects the full `show` with the same 2,165
  top-level sections as a `super_admin` account, but `system admin` and `system api-user` list
  **only the account's own entries**, `system accprofile` leaves out `super_admin` and
  `system automation-action` is shorter, 20,493 lines against 20,574. Read-only accounts on
  FortiOS 7.6.8 and 8.0.2 showed the same: their own administrator entry only, and the custom
  access profiles without `super_admin`. Nothing in the answer says so; the auditor therefore
  leaves `fortios.mgmt.default-admin-account` and `fortios.mgmt.admin-no-trusthost` `not-evaluated`
  (`admin-visibility-unproven`) unless
  the snapshot lists a `super_admin` administrator, and the run ends with exit code 3. **The auditor account on
  FortiOS is therefore a `super_admin` administrator** (decision of 17 September 2026): it is the
  only profile whose `show` carries every administrator, API user and access profile, and rules
  over `system admin` need exactly those. The auditor then holds an account that could write.
  The channel limits the pinned session to the fixed `get` and `show` steps in the table
  above. Restrict the account with `trusthost` to the collector and log its sessions on the
  device. The accounts of all roles
  are compared in the [device account model](../../../docs/account-model.md).
- **A Switch Engine snapshot is audited by four base rules and five configuration-management rules.** The
  catalogue `exos.json` exists, `run --platform exos` and `collect` over an `exos` entry both work;
  what the four base rules do and do not see is [below](#what-the-switch-engine-catalogue-reads), and the five
  `exos.management.*` rules are described in [`management-policy.md`](management-policy.md).
- Terminal replay tests exercise `output: more` and the bounded pager in the retained session.
- **Switch Engine prints no prompt into the answer.** Measured over the
  exec channel: 0 occurrences in the dump. The same cleaning stays declared for `exos` in the step
  table - it is a no-op there, and it keeps one path for both platforms.

### What it gives you for free

The configuration of a FortiSwitch and of a FortiAP managed over FortiLink is part of the FortiGate
configuration (29 `edit` entries under `switch-controller managed-switch` in the measured dump), so the
auditor does not have to visit the switch and the access point separately.

A pipe works: `show full-configuration | grep -c "^config"` walks the whole output, so long output
can be processed on the device side.

### Why OpenSSH as a subprocess and not a library

`paramiko` does not connect to the Extreme switches in this fleet at all: it ends with
`IncompatiblePeer` because of the old host key algorithm they offer, while the system `ssh` connects
without a complaint. That is a real case from production, not a preference. The system client also
brings its own host key handling, its own algorithm negotiation and its own maintenance, and the
auditor binds it with arguments instead of trusting a configuration file.

### SSH collection and command boundaries

FortiOS reads `get system status`, diagnostic `get system console`, and the primary
`show` in one pinned interactive SSH session. It then reads `show system admin`,
`show log syslogd setting`, and targeted `show full-configuration <section>`. The
terminal advances pagination within configured limits without changing the device
configuration. Switch Engine uses one-shot SSH exec for `show configuration` and sends
no paging command. Prompt cleaning runs before snapshot hashing.

Full Switch Engine configuration collection requires administrator privilege. When a target offers only `ssh-rsa`, configure the explicit per-target legacy profile. Sequential host-key-type probing follows the same configured timeout and host-key pin policy. Apply configured input and response-size limits; no measured collection duration is a product guarantee. Documented Switch Engine examples include firmware `33.7.1.6`, `33.6.1.14`.

A failed collection step is not a successful complete capture. Snapshot comparison does not promise byte-identical encrypted fields.

### FortiSwitch through the FortiLink controller

A `fortiswitch` device has no address and no pin of its own. Collection opens one interactive SSH
session on its FortiLink controller with the controller's address, port and host key pin, and sends
only this allowlist for the validated serial of the inventory entry:

- `get system status`, `get system ha status`;
- `show full-configuration switch-controller managed-switch <serial>`, eleven controller tables and
  `show full-configuration system interface`;
- exactly five diagnose reads: `diagnose switch-controller switch-info status <serial>`,
  `stp <serial> 0`, `port-stats <serial>`, `lldp neighbors-summary <serial>` and
  `lldp neighbors-detail <serial>`.

There are no free arguments and no `execute` command. The account needs `cli-diagnose` for the five
diagnose reads; without it they are `permission-denied` and the configuration is still evaluated.
The session never answers a `--More--` marker: FortiOS 8.0.3 relays the switch's pager inside the
diagnose answers and erases it itself, and a marker that stays last until the idle limit ends the
session as `pager`. Each step is complete only with its closing prompt and the documented format of
its answer. [FortiSwitch Auditor](fortiswitch.md#collection)
## Channel `file`

Reads a configuration snapshot from a local file. No credential, no fingerprint, no network. It is
the channel for a dump that somebody else collected, and the only channel that says nothing about
the device being reachable or about the moment the configuration was true.

## What "a complete view" means, per platform

`required_sections` of an inventory entry says which sections a snapshot must hold, and `collect`
measures it once the snapshot is taken. A section is recognized by the header its platform writes
around it, and the platform of the entry decides which header that is - nothing is guessed from the
text of the dump:

| platform | header | measured on |
|---|---|---|
| `fortios` | `config <section>` | FortiOS v8.0.0 build0167, the `show` dump measured in [Tested against](#tested-against) |
| `exos` | `# Module <section> configuration.` | Extreme Switch Engine (EXOS) 33.7.1.6; parser recognizes the documented module-header format |

The two are not one shape with a different keyword. A Switch Engine configuration is a flat list of commands
- `create ...`, `configure ...`, `enable ...` - not a tree of `config` and `end`; what divides it into
modules is a single comment header per module. A check that looked for `config ` in every dump
therefore found nothing on Switch Engine, because no Switch Engine line begins with it (`configure ` is a different
word), and every section such an entry asked for came back missing. Measured again with the header of
the platform: 49 of 49 present.

A missing section is one finding, `<platform>.snapshot.incomplete`, class `fakt`, severity high. It
carries the names and the count, and nothing else - never a line of configuration. It is a presence
check: an empty section counts as present, because the question is whether the dump reaches that far,
not what stands inside.

**A truncated Switch Engine dump is detected only as far as `required_sections` reaches.** A FortiOS dump
closes every block with `end`, so a dump that stops inside a block is reported with
`unterminated_line`. A Switch Engine `show configuration` has no such structure: it is a flat list of
commands under module headers, and the measured output (Switch Engine 33.7.1, 19 September 2026) simply
ends with the last module - no closing line or marker was recorded that a cut-off dump would lack, and
the auditor does not invent one. A dump cut off before the header of a required module is reported as
incomplete; a dump cut off after the last required header, inside the last module or between two
commands, looks complete and is evaluated as it stands. The one exception is a cut inside a UPM
profile body, which leaves the catalogue `not-evaluated` (`unterminated-upm-profile`). Listing every
module header of the platform in `required_sections` narrows the gap to the last module; it does not
close it.

<a name="what-the-exos-catalogue-reads"></a>

## What the Switch Engine catalogue reads

**Switch Engine has an audit rule catalogue.** `exos.json` holds four base rules, listed below, and five
`exos.management.*` rules described in [`management-policy.md`](management-policy.md). The four
base rules are all class `fakt`, and all of them read the flat list of commands the L1 parser
builds out of `show configuration` - a record per command carrying its line, the module declared above it and its
tokens. There is no normalized model between the rules and the text; a rule asks whether a command is
there and what stands in the positions the vendor documentation gives that command.

| rule | severity | what silences it |
|---|---|---|
| `exos.time.no-sntp-client` | medium | `enable sntp-client`, `enable ntp`, or a `configure sntp-client primary` or `configure ntp server add` entry carrying a host |
| `exos.logging.no-syslog-target` | medium | a `configure syslog add` entry carrying a target |
| `exos.snmp.default-community` | high | no community entry whose plainly written index, name or string is in the dictionary `public`, `private` |
| `exos.mgmt.telnet-enabled` | medium | `disable telnet`, as the last of the Telnet commands in the dump |

Every rule cites the commands it rests on in its `refs` - document, chapter and command entry of the
*Switch Engine v33.7.1 Command References*, the release running on the switches this catalogue was
written for. `rule_detail` over MCP and `known_false_positives` in the catalogue carry the limits of
each rule; three of them are worth repeating here, because they are properties of Switch Engine rather than of
the rule:

- **`enable syslog` does not appear in `show configuration`.** Remote logging in 33.7.1 needs both a
  target and that command, whose entry reads `Default: Disabled` - but only the targets are in the
  dump, so the rule rests on the targets alone. A switch with a target that never enabled the export
  is therefore silent.
- **Telnet is enabled by default** (both the `enable telnet` and the `disable telnet` entry read
  `Default: Enabled`), so the absence of any Telnet command is a finding, not silence. A dump that
  was truncated before the `telnetd` module is reported the same way, which is the fail-closed side
  of that choice.
- **The SNTP client and the NTP client are two features, and the time rule reads both.** Version 1 of
  the rule read the SNTP client alone and reported a switch that holds its clock over `enable ntp`
  and `configure ntp server add` - the one false positive seen over a real dump. Version 2 accepts
  either client: the rule asks whether the switch synchronizes from some server, not which of the two
  features it uses. It still does not judge whether that server is the right one, or reachable.

A community string never reaches a finding. The evidence of `exos.snmp.default-community` says which
field of the entry matched - `community index`, `community name` or `community string` - the fixed
first four words of the command, and that the value is in the dictionary. The value itself is not in
the evidence, not in the object key and not in the report; an entry written with the `hex` or the
`encrypted` keyword is not compared at all, because the rule reads plain values only.

<a name="exos-parser-finding-boundaries"></a>

### Switch Engine parser finding boundaries

The `exos.time.no-sntp-client` rule accounts for the documented NTP-client form; an older SNTP-only check could incorrectly flag an NTP client. Configuration findings also cover missing SNTP or syslog configuration, public SNMP communities, and enabled Telnet, within the documented parser inputs.

These finding rules and unit fixtures describe parsing supplied configuration. They do not establish end-to-end device collection through SSH; channel access still requires the documented permissions and connection policy.
## Choosing a channel

- `fortios-rest` if you want the configuration exported over the API (as CLI text), you accept
  that two exports of an untouched device differ, and you accept that private key material passes
  through the tool. Pin the certificate fingerprint, and remember that the completeness of the
  answer is decided by the profile of the token.
- `ssh` if you want a stable diff over an unchanged device and the smallest possible amount of
  secrets inside the tool, and you can live with a console that has to be set to standard output
  and with a dump that cannot restore the device. Pin the host key fingerprint. It is also the only
  channel that speaks Switch Engine at all.
  On FortiOS enrol a `super_admin` account (see above); on Switch Engine enrol an administrator account,
  because a user-level account is refused `show configuration` (`This user does not have
  permissions for this command.`, measured 17 September 2026 on Switch Engine 33.7.1).
- `file` if the collection happens somewhere else entirely.

Neither remote channel is a fallback for the other. Pick one per device and pin it.

Compatibility is limited to the documented protocol, platform, and configuration boundaries; validate each target independently. See [compatibility boundaries](../../../docs/compatibility-boundaries.md#deployment-verification).

## Section visibility

IOS, NX-OS and EOS configuration families use command tokens and indentation. Junos uses
`display set` paths and excludes deactivated statements. A usable complete frame can still cover
only part of the configuration. An observed section is `visible`. A positive privilege and root
view check can also prove visibility of an empty IOS section. A complete SSH snapshot proves its
families as `verified-profile`, so that a rule can apply a documented default the device does
not print, only when three facts are read. The software version is known from the NX-OS `version`
line, the EOS `! device:` header and the Junos `set version` line, and for Switch Engine the
`Image` line of one extra `show version` read (`ExtremeXOS version`, or `Extreme Networks Switch Engine
version` on the 5320 and 4220). The end of the output is printed. NX-OS
ends with at least two empty lines after `line vty` and the sections behind it. EOS ends with
`end`. A Junos switch ends with the `vlans` hierarchy. Junos output with any `ACCESS-DENIED`
mark gives no proof, and a cut inside `vlans` can still look complete, so that hierarchy stays
without the proof.

The Switch Engine collector reads module headers outside UPM profiles. The terminal header depends on
the exact model. The firmware column lists the captures used to verify each layout.

| Model | Measured firmware | Terminal header |
| --- | --- | --- |
| X435-8P-4S | 33.7.1.6-patch1-11 | `upm` |
| X440G2-12p-10G4 | 33.7.1.6-patch1-11 | `vpex` |
| X670G2-48x-4q | 31.7.1.4-patch1-56 | `vpex` |
| EXOS-VM | 33.6.1.14 | `vpex` |
| 5320-48T-8XE | 33.7.1.6-patch1-32 | `vpex` |
| 4220-12P-4X | 33.7.1.6-patch1-32 | `vsm` |

These are the recognized end formats. Other model variants, including other X435,
X440G2, X670, 5320 and 4220 models, yield `unknown-end-format`.

The collector reads the model from `show version` when available and uses `show switch`
when the version output omits the model. The dump must
start with `devmgr` and carry no stray, error, pager or control output. Only modules before the
terminal header are proven. A missing expected terminal header yields `truncated`. A sound
configuration frame with a failed or unreadable version read or an unknown model yields
`unknown-end-format`. Both reasons mark the snapshot incomplete. Module defaults
remain unproven and rules that depend on them are `not-evaluated`.

The device also reports the full role of the session. NX-OS `show user-account` lists
`network-admin` or `vdc-admin` for the login, and Junos `show cli authorization` gives the
login class `super-user`. EOS `show users detail | json` must identify a unique SSH virtual
terminal record for the login with state `established` and role `network-admin`. If that record
is missing, ambiguous or reports a restricted role, the collector leaves EOS families
`content` or `unproven`. A session authorised through AAA can have a narrower role than the
local account under the same name. A file snapshot never carries this proof.

Explicit permission failures are `hidden`. An inconclusive view or unresolved group inheritance
is `unproven`. Pager output, timeouts, byte limits, malformed framing and invalid UTF-8 give an
`incomplete` read. Explicitly unavailable supplemental commands are `not-supported`. A failed
supplemental command changes coverage for the rules that need it. A primary refusal stops
collection. The exec collector reports `permission-denied` for command authorization failures
and `authentication-failed` when OpenSSH rejects the login credential or the device asks for
more than the one password answer, as the transport classifies the client's closing line.
A truncated or paginated primary exec produces the platform's incomplete snapshot
marker. `ACCESS-DENIED` identifies a hidden Junos path. `SECRET-DATA` identifies a masked value.
The SSH response body stays in memory during the audit. Events and findings carry only bounded
metadata and evidence.
