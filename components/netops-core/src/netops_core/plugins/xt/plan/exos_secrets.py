"""The vault secrets of an ExtremeXOS write (1.0.16): ``ExosSecrets``.

The FortiOS ``secret-ref`` path (``fortios_secrets``) generalized to the ExtremeXOS CLI. A request never holds a secret:
a profile attribute of type ``secret-ref`` (``password-ref``, ``shared-secret-ref``, ``auth-password-ref`` ...) names a
vault entry of kind ``api-token``. The plan holds only

- the placeholder ``<vault-secret:NAME>`` as one whole word of a command line, and only in a line the table module
  declares for that attribute (``secret_words``), never in a predicted state;
- ``exos_secret.refs`` ({device attribute: vault entry}) and ``exos_secret.tags`` (HMAC of each value with the
  ``secret-tag.key`` of the state directory), so a vault entry that changes between the preview and the apply changes
  the plan_sha256;
- for the timed return of a change that replaces or removes an existing secret (an account password rotation or an
  account delete): the placeholder ``<device-secret:ATTRIBUTE>`` in the inverse (the UPM safeguard) and
  ``exos_secret.device_tags`` (HMAC of the encrypted value the switch shows in ``show configuration``). The encrypted
  value is taken from the snapshot of the write account in the same operation, kept only in memory and written
  only into the safeguard profile on the switch (where ``show configuration`` already shows it); a value that
  differs from the tag refuses the write.

The values are read once per operation (``load``, kept on the held access) and put into a line only in the
transport (``access.DeviceAccess.apply`` calls ``spec.resolve`` right before the line is sent); every answer of the
switch, also the echo of a refused line, is cleaned of them (``spec.answer_secrets`` -> ``access._hide_values``)
before it is kept, passed to ``line_answered`` or named by an error (tests
``test_exos_secret_transport.py``, on the real ``DeviceAccess.apply`` with an emulated ExtremeXOS session).

The check answers of a secret table hold the encrypted value of the switch (measured on the X440-G2: ``show radius``
and ``show tacacs`` print ``shared secret : #$<base64>``, never the plain value): ``exos_aaa._read`` and
``exos_netlogin._read`` replace it (``redact_values``) right after the read, before a parser, an error or anything
else sees the answer. The readback keeps only the parsed state, which has no secret field.

Nothing of a secret, plain or encrypted, is written to the plan, the journal, the audit, a preview or a readback:
tests ``test_exos_aaa.py::test_secret_value_never_stored`` (also the encrypted value of the check answers) and
``test_exos_aaa.py::test_a_check_answer_is_redacted_when_read``. ``hide`` and ``redact`` are helpers for a text
kept whole (no caller of the ExtremeXOS path keeps one today); since redaction version 2 (1.0.18,
docs/security/secret-classes.md) they replace only the value of a secret with the dialect rules that the Helper
configuration capture uses (``secret_syntax_exos`` of the Extreme plugin): the server address, the user, the key id and the
rest of the line stay.
"""
from __future__ import annotations

import hashlib
from hmac import new as hmac_new
import re

from netops_core.api import AccessError, Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from ..disclosure import secret_syntax_exos as exos_syntax

PLACEHOLDER = re.compile(r"<vault-secret:([A-Z][A-Z0-9_]{0,63})>")
DEVICE_PLACEHOLDER = re.compile(r"<device-secret:([a-z][a-z0-9-]{0,31})>")
ANY_PLACEHOLDER = re.compile(r"<(?:vault|device)-secret:[^>]*>")
REDACTED = "<redacted-secret>"
REF_UNUSABLE = "secret_ref_unusable"
VALUE_UNSUPPORTED = "secret_value_unsupported"
CHANGED = "secret_object_changed"
# the encrypted forms ExtremeXOS 33.7 prints: "#$<base64>" (shared secrets, SNMPv3 keys as hex of it) and the
# crypt form "$5$salt$hash" of an account; a "shared secret" field of show radius / show tacacs
ENCRYPTED = re.compile(r'#\$[A-Za-z0-9+/=]+|\$[0-9]\$[^\s"]+|(?:[0-9a-f]{2}:){15,}[0-9a-f]{2}')
_TAG_CONTEXT = "exos-vault"
_DEVICE_CONTEXT = "exos-device"


class SecretUnusable(Exception):
    """A line cannot be resolved; the message names no value."""

    reason_code = REF_UNUSABLE


def placeholder(entry: str) -> str:
    return "<vault-secret:%s>" % entry


def device_placeholder(attribute: str) -> str:
    return "<device-secret:%s>" % attribute


def names_placeholder(value) -> bool:
    if isinstance(value, (list, tuple)):
        return any(names_placeholder(item) for item in value)
    return isinstance(value, str) and ("vault-secret" in value.casefold() or "device-secret" in value.casefold())


def value_tag(key: bytes, attribute: str, value: str) -> str:
    return hmac_new(key, ("%s|%s|%s" % (_TAG_CONTEXT, attribute, value)).encode("utf-8"), hashlib.sha256).hexdigest()


def device_tag(key: bytes, attribute: str, token: str) -> str:
    return hmac_new(key, ("%s|%s|%s" % (_DEVICE_CONTEXT, attribute, token)).encode("utf-8"),
                    hashlib.sha256).hexdigest()


# a "NAME : VALUE" field of a check answer that carries a secret (show radius "shared secret", show tacacs "Shared
# secret"); only the value is replaced, so the readback still sees that the field is set
SECRET_VALUE = re.compile(r"(?im)^([ \t]*(?:shared secret|[a-z-]*encrypted)[ \t]*:[ \t]*)(\S[^\r\n]*?)([ \t]*\r?)$")


def redact_values(text: str) -> str:
    """The answer of a switch with the value of every secret field and every encrypted value (``#$...``, ``$5$...``,
    a long hex key) replaced by <redacted-secret>; the rest of the answer, also the field names, stays as it is.
    exos_aaa._read and exos_netlogin._read pass every check answer through it right after it is read, so the raw
    answer of show radius / show tacacs never leaves the read (test_exos_aaa.py::test_a_check_answer_is_redacted_when_read)."""
    if not text:
        return text
    return ENCRYPTED.sub(REDACTED, SECRET_VALUE.sub(lambda match: match[1] + REDACTED + match[3], text))


def redact(text: str) -> str:
    """A check answer or a configuration text kept by Admin with the value of every secret replaced by
    <redacted-secret>: the dialect rules of the configuration commands (also typed or logged without
    ``encrypted``), private key blocks, then the secret fields and encrypted values of redact_values. The rest of
    each line stays (test_privacy_canaries_matrix.py)."""
    if not text:
        return text
    masker = exos_syntax.Masker(REDACTED)
    return redact_values("\n".join(masker.line(line) for line in text.split("\n")))


def check_plan(module, table, plan) -> None:
    """A plan of a secret table: no placeholder in a predicted state; a vault placeholder only as a whole word of a
    line the module declares for its attribute (``module.secret_words(table, line)`` -> {word index: attribute}) and
    naming the entry of that attribute; a device placeholder only in the inverse and only for a declared device
    attribute. Otherwise secret_ref_unusable before anything is read or written."""
    secret = plan.get("exos_secret") or {}
    refs, device = secret.get("refs") or {}, secret.get("device_tags") or {}
    for side in plan["predicted"].values():
        if any(names_placeholder(value) or ENCRYPTED.search(str(value)) for value in (side or {}).values()):
            raise Rejected(["a predicted state names a secret"], reason_codes=[REF_UNUSABLE])
    for field in ("commands", "inverse"):
        for line in plan[field]:
            if "<redacted-" in line:
                raise Rejected(["a plan line holds a redacted text"], reason_codes=[REF_UNUSABLE])
            if not names_placeholder(line):
                continue
            words = line.split(" ")
            declared = module.secret_words(table, line)
            for index, word in enumerate(words):
                if not names_placeholder(word):
                    continue
                # a device value stands quoted where show configuration quotes it
                vault, own = PLACEHOLDER.fullmatch(word), DEVICE_PLACEHOLDER.fullmatch(word.strip('"'))
                attribute = declared.get(index)
                if vault is not None and attribute is not None and refs.get(attribute) == vault[1]:
                    continue
                if (own is not None and field == "inverse" and own[1] == attribute and attribute in device):
                    continue
                raise Rejected(["a secret placeholder stands outside its declared position in %s" % words[0]],
                               reason_codes=[REF_UNUSABLE])


_HEX64 = re.compile(r"[0-9a-f]{64}")
_REFERENCE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_ATTRIBUTE = re.compile(r"[a-z][a-z0-9-]{0,31}")


def valid_plan_field(plan) -> bool:
    """The form of exos_secret: refs {attribute: entry}, tags {attribute: HMAC} of the same attributes (empty before the
    vault is read), device_tags {attribute: HMAC or empty}; only on an ExtremeXOS plan."""
    secret = plan.get("exos_secret")
    if plan.get("platform") != "exos" or not isinstance(secret, dict) or set(secret) != {"refs", "tags", "device_tags"}:
        return False
    refs, tags, device = secret["refs"], secret["tags"], secret["device_tags"]
    if not all(isinstance(item, dict) for item in (refs, tags, device)):
        return False
    return (all(isinstance(name, str) and _ATTRIBUTE.fullmatch(name) and isinstance(entry, str)
                and _REFERENCE.fullmatch(entry) for name, entry in refs.items())
            and (not tags or set(tags) == set(refs))
            and all(isinstance(value, str) and _HEX64.fullmatch(value) for value in tags.values())
            and all(isinstance(name, str) and _ATTRIBUTE.fullmatch(name) and isinstance(value, str)
                    and (value == "" or _HEX64.fullmatch(value)) for name, value in device.items()))


def bind(runtime, access, plan, snapshot_text, profile) -> None:
    """In the preview and the apply alike, after the plan: the vault values are read once (kept on the held access
    for the write), the encrypted device values the safeguard restores are taken from the snapshot of the write
    account, and the plan binds the tags of both (a changed entry or device value changes the plan_sha256)."""
    from . import exos_aaa

    engine = current_host(Role.ADMIN).engine

    secret = plan["exos_secret"]
    attributes = {attribute.writes: attribute for attribute in profile.attributes.values()
                  if attribute.type == "secret-ref"}
    refs = {name: (entry, attributes[name]) for name, entry in secret["refs"].items()}
    device = exos_aaa.device_secret(snapshot_text, plan["table"], plan["key"]) if secret["device_tags"] else {}
    bundle = ExosSecrets.load(access, refs, device)
    if any(value in line for line in plan["commands"] + plan["inverse"] for value in bundle._secrets()):
        raise Rejected(["a vault value would be written outside its placeholder"], reason_codes=[REF_UNUSABLE])
    key = runtime.store.secret_tag_key()
    secret["tags"] = bundle.tags(key)
    secret["device_tags"] = bundle.device_tags(key)
    plan["plan_sha256"] = engine.plan_digest(plan)
    access.exos_secret_bundle = bundle
    plan["prechecks"].append("the secrets are written from the vault in the transport only; the plan holds their "
                             "references and tags, never a value")


class ExosSecrets:
    """The values of the vault entries and the encrypted device values one operation writes, held in memory for that
    operation only. ``repr`` names the attributes only."""

    def __init__(self, refs: dict, values: dict, device: dict | None = None):
        self._refs = dict(refs)          # {device attribute: (vault entry, profile attribute)}
        self._values = dict(values)      # {vault entry: value}
        self._device = dict(device or {})  # {device attribute: encrypted value of the switch}

    def __repr__(self):
        return "ExosSecrets(%s)" % ", ".join(sorted(set(self._refs) | set(self._device)))

    @classmethod
    def load(cls, access, refs: dict, device: dict | None = None) -> "ExosSecrets":
        secret_value_valid = current_host(Role.ADMIN).profiles.secret_value_valid

        values = {}
        for name, (entry, attribute) in sorted(refs.items()):
            try:
                value = access.secret_value(entry)
            except Rejected as exc:
                raise Rejected(["For %s, the vault entry %s cannot be used (%s)"
                                % (name, entry, "; ".join(exc.reasons))],
                               reason_codes=[REF_UNUSABLE]) from None
            except Exception as exc:
                raise Rejected(["For %s, the vault entry %s cannot be read (%s)" % (name, entry, type(exc).__name__)],
                               reason_codes=[REF_UNUSABLE]) from None
            if not secret_value_valid(attribute, value):
                low, high = attribute.length
                raise Rejected(["For %s, the value of the vault entry %s is not %d to %d characters of the alphabet %s"
                                % (name, entry, low, high, attribute.alphabet)], reason_codes=[VALUE_UNSUPPORTED])
            values[entry] = value
        if len(set(values.values())) != len(values):
            raise Rejected(["two vault entries of one write hold the same value"], reason_codes=[VALUE_UNSUPPORTED])
        return cls(refs, values, device)

    def tags(self, key: bytes) -> dict:
        return {name: value_tag(key, name, self._values[entry]) for name, (entry, _attribute) in self._refs.items()}

    def device_tags(self, key: bytes) -> dict:
        return {name: device_tag(key, name, token) for name, token in self._device.items()}

    def value(self, attribute: str) -> str:
        """The vault value of a device attribute (only for the fresh login of a managed account)."""
        return self._values[self._refs[attribute][0]]

    def _secrets(self) -> list:
        return sorted(set(self._values.values()) | set(self._device.values()), key=len, reverse=True)

    def resolve(self, line: str) -> str:
        """The line with each placeholder replaced by its value (a device value quoted, as show configuration prints
        it); SecretUnusable for an entry or attribute the operation did not load, or a leftover placeholder."""
        if not names_placeholder(line):
            if any(value in line for value in self._secrets()):
                raise SecretUnusable("a secret value would be written outside its placeholder")
            return line
        entries = {entry for entry, _attribute in self._refs.values()}

        def vault(match):
            if match[1] not in entries or match[1] not in self._values:
                raise SecretUnusable("a placeholder names a vault entry the operation did not load")
            return self._values[match[1]]

        def device(match):
            if match[1] not in self._device:
                raise SecretUnusable("a placeholder names a device value the operation did not read")
            return self._device[match[1]]

        resolved = DEVICE_PLACEHOLDER.sub(device, PLACEHOLDER.sub(vault, line))
        if names_placeholder(resolved) or "<redacted-" in resolved:
            raise SecretUnusable("a resolved line still holds a placeholder")
        return resolved

    def resolve_all(self, lines) -> list:
        return [self.resolve(line) for line in lines]

    def answer_secrets(self, text: str) -> set:
        return {value for value in self._secrets() if value in text}

    def hide(self, text: str) -> str:
        if not text:
            return text
        for value in self._secrets():
            text = text.replace(value, REDACTED)
        return redact(text)

    def mask(self, text: str) -> str:
        """A text read back from the switch with every device value replaced by its placeholder (the UPM profile
        comparison of the safeguard)."""
        for name, token in sorted(self._device.items(), key=lambda item: len(item[1]), reverse=True):
            text = text.replace(token, device_placeholder(name))
        return text


class SecretSpec:
    """The ExtremeXOS prompt spec with the secrets of the write: the generic transport resolves every line with
    ``resolve`` right before it is sent and hides ``answer_secrets`` in every answer."""

    def __init__(self, base, bundle: ExosSecrets):
        self._base = base
        self.secret_bundle = bundle

    def resolve(self, text, _access):
        try:
            return self.secret_bundle.resolve(text)
        except SecretUnusable as exc:
            raise AccessError("the line was not sent: %s (%s)" % (exc, REF_UNUSABLE), 0) from None

    def answer_secrets(self, text):
        return self.secret_bundle.answer_secrets(text)

    def __getattr__(self, name):
        return getattr(self._base, name)


def spec(base, access, plan):
    """The write spec of a plan: the plain adapter spec, or SecretSpec with the bundle read for this operation."""
    if not plan.get("exos_secret"):
        return base
    bundle = getattr(access, "exos_secret_bundle", None)
    if bundle is None:
        raise Rejected(["the vault values of the write were not read"], reason_codes=[REF_UNUSABLE])
    return SecretSpec(base, bundle)
