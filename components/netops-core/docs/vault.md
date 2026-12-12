# Credential store

The vault is one JSON document holding the credentials the family uses to reach a device. It is read
by `netops_core.vault` and is fail-closed: a document that does not match this page is refused as a
whole, and no credential from it is used. A key repeated within one JSON object - a second `value`
in a record, a record name written twice - is refused too, and the message names neither the key
nor a value.

`FILE_VERSION = 2`. A document whose `version` is missing is refused as a missing document field;
one whose `version` is different is refused naming the expected version, `2`; the value found is
not repeated.

## The file itself

NetOps encrypts each role vault at rest with AES-256-GCM (header `NETOPS-SEALED`) using a key derived from the [state key](../../../docs/architecture-1.0.md#state-encryption) outside the volume. A standalone vault supplied to a role CLI can be plain JSON with mode 0600 or 0400.

Before the document is parsed, the file is opened once, with `O_NOFOLLOW` and without blocking, and
everything is judged on that open descriptor (`fstat`), never on the path:

A symbolic link substituted at the vault path before that open is refused too.
The resulting `VaultError` is the specified refusal; the loader does not follow
the substituted link to obtain credentials.

| Check | Refusal |
|---|---|
| the path is a symbolic link | refused, saying the vault path is a symbolic link; `O_NOFOLLOW` refuses the open itself, so a link - to a world-readable file or to anything else - is never opened |
| the file type | must be a regular file; a directory, a pipe or a device is refused |
| the owner | must be the effective user of the process; a file of another user is refused, naming both user ids |
| the hard links | the file must have exactly one name; a second hard link is refused, naming the count |
| the file mode | must be `0600` or `0400`; any other mode is refused, naming the mode that was found and the two that are accepted |

The document is then read from the same descriptor, allowing for the header, nonce and authentication tag of a sealed file. The JSON after decryption or a plain JSON input must fit in `VAULT_MAX_BYTES` (1 MiB, 1048576 bytes). Because nothing is looked up by name a second time, a file that replaces the vault path
before the open is the one that is judged, and the replacement of a file after it was opened is never
read: the opened file then has no name left (0 hard links) and is refused as well.

## Document

| Field | Type | Rule |
|---|---|---|
| `version` | integer | must be `2` |
| `credentials` | object | keys are record names; an empty object is allowed |

## Entry

| Field | Type | Rule |
|---|---|---|
| `kind` | string | one of `KINDS = ("password", "ssh-key", "api-token", "snmpv3-authpriv")`; the former `snmp-community` is in `LEGACY_KINDS`, still loads, and cannot be used for SNMP; SNMPv1, SNMPv2c, noAuthNoPriv and authNoPriv are not supported |
| `login` | string | **required** for `LOGIN_KINDS = ("password", "ssh-key")` and **forbidden** for `api-token` and `snmp-community`; for `snmpv3-authpriv` it is the required USM user name of 1 to 32 UTF-8 bytes. Both cases are refusals naming the credential and its kind |
| `value` | string | non-empty. For `ssh-key` it must begin with a private key header line, `-----BEGIN ` plus optional upper-case words plus `PRIVATE KEY-----` and a line break (`OPENSSH PRIVATE KEY`, `RSA PRIVATE KEY`, `EC PRIVATE KEY`, `PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`, ...), so a public key (`PUBLIC KEY`, `SSH2 PUBLIC KEY`, an `ssh-ed25519 ...` line), a certificate or a path pasted by mistake is refused |

An unknown field in an entry is refused, naming the credential and the field.

`login` is a plain user name: no leading `-`, and no `@`, `:`, `/` or whitespace anywhere. Whitespace
is every character Python's `str.isspace()` answers true for - space, tab, line breaks, vertical tab,
form feed, `\x1c`-`\x1f`, NEL, no-break space and the Unicode spaces and separators - not only space,
tab, CR and LF. Leading and trailing whitespace is stripped before the check. A name that
breaks the rule is refused naming the credential and the rule; the value is not repeated. The rule
exists because the login becomes an argument of the SSH client, and a name starting with `-` would be
read as an option.

## Credential

`load(path)` returns a `Vault`; `names()` lists the record names and `credential(name)` returns a
frozen `Credential` record: `name`, `kind`, `login` (`str | None`), and the value behind a `_Secret`
wrapper. The `repr` of a credential prints the name,
the kind, and the login - never the value - and the `repr` of the wrapper prints a fixed placeholder,
so a credential that reaches a traceback, a log line, or a debugger prompt carries no secret.

## Example document

```json
{
  "version": 2,
  "credentials": {
    "fw-a-ro":  {"kind": "password",       "login": "audit-ro", "value": "replace-me"},
    "sw-a-ro":  {"kind": "ssh-key",        "login": "audit-ro", "value": "-----BEGIN OPENSSH PRIVATE KEY-----\nreplace-me\n-----END OPENSSH PRIVATE KEY-----\n"},
    "fw-a-api": {"kind": "api-token",      "value": "replace-me"},
    "fw-a-snmp":{"kind": "snmpv3-authpriv", "login": "usm-reader", "value": "replace-me", "priv_value": "replace-me", "auth_protocol": "sha256", "priv_protocol": "aes128"}
  }
}
```

Every value above is the placeholder `replace-me`. The `snmpv3-authpriv` kind is the only SNMP credential: `value` is the auth key and `priv_value` the priv key (each at least 8 UTF-8 bytes, may be equal), `auth_protocol` is `sha256` and `priv_protocol` is `aes128` (`netops_core.snmp`); `priv_value`, `auth_protocol` and `priv_protocol` are refused on other kinds. A legacy `snmp-community` record still loads so SSH access keeps working, but `snmp_get` refuses it before any network access and `check_operator_config` reports it. Replacement: create a `snmpv3-authpriv` record and point `helper.snmp_credential` to it; communities cannot be converted into keys. The document is an example, not a template to ship:
a real vault is never committed, never copied into an image, and never read by anything but the
component that needs it.

## What is refused

| Situation | Refusal |
|---|---|
| the path is a symbolic link | named before the mode check |
| not a regular file | names the path |
| owned by another user than the effective user of the process | names both user ids |
| more than one hard link | names the count |
| mode other than 0600 or 0400 | names the mode found and the accepted ones |
| `version` missing | names the missing document field |
| `version` not 2 | names the expected version (2); the value found is not repeated |
| unknown `kind` | names the credential and lists the four kinds |
| `login` missing for a login kind | names the credential and the kind |
| `login` present for a non-login kind | names the credential and the kind |
| `login` with `@`, `:`, `/`, whitespace, or a leading `-` | names the credential |
| empty or non-string `value` | names the credential |
| `ssh-key` whose value does not begin with a private key header line | names the credential |
| unknown field in an entry | names the credential and the field |
| unknown record name asked for | names where the reference came from and lists the known names; the requested value is not repeated |


## Selecting credentials

`load(path, names=(...))` returns handles only for the named records present in the store. Unknown names remain unavailable through `credential(name)`; they never select a fallback. Omitting `names` retains full validation and loading. The JSON document is parsed in full before filtering, so this API reduces retained handles rather than establishing a process isolation boundary.

Selection validates the selected records, not every unselected record. An empty selection yields no handles. Malformed selections (including a string instead of a collection or empty/non-string names) are refused. Requesting a missing record with `credential(name)` fails; callers must request each required handle explicitly.
