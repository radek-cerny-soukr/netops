"""The vault secrets of a FortiOS write: ``SecretBundle``.

A request never holds a secret. A profile attribute of type ``secret-ref`` (``psksecret-ref``) names a vault entry of
kind ``api-token``; the plan renders the device attribute it writes (``psksecret``) with a placeholder
``"<vault-secret:NAME>"`` and binds only the HMAC tag of the value (``secret_tags``, key ``secret-tag.key`` of the state
directory), so a vault entry that changes between the preview and the apply changes the plan_sha256 (the vault has no
revision of an entry). The value is read once per operation (``SecretBundle.load``) and put into the line only in the
transport, right before the line is sent (``access.DeviceAccess._fortinet_apply``):

- every line of the block is resolved before the first one is sent (``resolve_all``); a placeholder is replaced only
  in the line ``set <attribute> "<vault-secret:NAME>"`` of a secret-ref attribute of the bundle that names its own
  entry; a placeholder (or a part of one) in any other line, a resolved line that still holds a
  placeholder or a ``<redacted-*>`` text, a value outside the length and the alphabet of its profile attribute, or a
  value of the bundle in any line but the secret-ref line of its attribute refuses the whole write with
  ``secret_ref_unusable`` and nothing is sent;
- every answer of the device is cleaned right after it is decoded, before it is kept, passed to ``line_answered`` or
  named by an error: the comparison runs on a copy without CR, LF, ANSI and backspace sequences, and every
  line that such a copy shows holding a value of the bundle (also wrapped over several lines), the name of a secret
  attribute or an ``ENC`` word becomes ``<redacted-secret>`` as a whole.

``confirmed`` of a secret attribute means only "an encrypted value is set" (the check accounts read ``marks == enc``);
the value itself is proved only by a live test (for example IKEv2 up), never by Admin.
"""
from __future__ import annotations

import hashlib
import hmac
import re

from netops_core.api import Rejected
from netops_core.host import AdminProfiles

# a vault entry name of a secret reference (the reference is no secret and may be shown)
REFERENCE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
PLACEHOLDER_PREFIX = "<vault-secret:"
PLACEHOLDER = re.compile(r"<vault-secret:([A-Z][A-Z0-9_]{0,63})>")
# The only line a placeholder may stand in (as render writes it for a secret-ref attribute)
SECRET_LINE = re.compile(r'(?P<indent>[ ]*)set (?P<name>[a-z0-9-]+) "<vault-secret:(?P<entry>[A-Z][A-Z0-9_]{0,63})>"')
# a placeholder or a part of one (also another case): never a value of another attribute or of a key
PLACEHOLDER_MARK = "vault-secret"
REF_UNUSABLE = "secret_ref_unusable"
VALUE_UNSUPPORTED = "secret_value_unsupported"
# the context of the vault tag of a value (never the tag of a device read: those carry the object path)
_TAG_CONTEXT = "vault"
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]")
_ENC_WORD = re.compile(r"(?<![A-Za-z0-9_-])ENC(?![A-Za-z0-9_-])")


class SecretUnusable(Exception):
    """A resolved line cannot be sent; the message names no value."""

    reason_code = REF_UNUSABLE


def placeholder(reference: str) -> str:
    return PLACEHOLDER_PREFIX + reference + ">"


def reference(value, name: str) -> str:
    """The canonical vault reference of a secret-ref attribute of a request (the name of an api-token entry)."""
    if not isinstance(value, str) or REFERENCE.fullmatch(value) is None:
        raise Rejected(["attribute %s must name a vault entry (A-Z, 0-9 and _, starting with a letter)" % name],
                       reason_codes=[REF_UNUSABLE])
    return value


def names_placeholder(value) -> bool:
    """Whether a value (a text or a list of texts) holds a placeholder or a part of one."""
    if isinstance(value, (list, tuple)):
        return any(names_placeholder(item) for item in value)
    return isinstance(value, str) and (PLACEHOLDER_MARK in value.casefold() or PLACEHOLDER_PREFIX in value)


def value_tag(key: bytes, attribute: str, value: str) -> str:
    return hmac.new(key, ("%s|%s|%s" % (_TAG_CONTEXT, attribute, value)).encode("utf-8"), hashlib.sha256).hexdigest()


def references(profile) -> dict:
    """{device attribute: profile attribute} of the secret-ref attributes of a profile."""
    return {attribute.writes: attribute for attribute in profile.attributes.values() if attribute.type == "secret-ref"}


def _normalized(text: str) -> str:
    text = _ANSI.sub("", text)
    while "\x08" in text:
        index = text.index("\x08")
        text = text[:max(index - 1, 0)] + text[index + 1:]
    return text.replace("\r", "").replace("\n", "")


class SecretBundle:
    """The values of the vault entries one operation writes, held in memory for that operation only.

    ``refs``: {device attribute: (vault entry, profile attribute)}. ``values`` never leaves the object except into a
    line in ``resolve``; ``repr`` names the attributes only."""

    def __init__(self, refs: dict, values: dict, *, profiles: AdminProfiles):
        self._profiles = profiles
        self._refs = dict(refs)
        self._values = dict(values)

    def __repr__(self):
        return "SecretBundle(%s)" % ", ".join(sorted(self._refs))

    @classmethod
    def load(cls, access, refs: dict, *, profiles: AdminProfiles) -> "SecretBundle":
        """Read every referenced vault entry once (access.secret_value: only an api-token entry); a value outside the
        length and the alphabet of its attribute is secret_value_unsupported, an entry that cannot be read
        secret_ref_unusable. The refusals name the entry and the attribute, never a value."""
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
            if not profiles.secret_value_valid(attribute, value):
                low, high = attribute.length
                raise Rejected(["For %s, the value of the vault entry %s is not %d to %d characters of the alphabet %s"
                                % (name, entry, low, high, attribute.alphabet)], reason_codes=[VALUE_UNSUPPORTED])
            values[entry] = value
        return cls(refs, values, profiles=profiles)

    @property
    def attributes(self) -> tuple:
        return tuple(sorted(self._refs))

    def tags(self, key: bytes) -> dict:
        """{device attribute: HMAC tag of the value}: the plan binds these (never the value)."""
        return {name: value_tag(key, name, self._values[entry]) for name, (entry, _attribute) in self._refs.items()}

    def value_for(self, attribute: str) -> str:
        """Return the value for an in-process credential check."""
        return self._values[self._refs[attribute][0]]

    def _secret_line(self, line: str):
        """(device attribute, vault entry) of a secret-ref line of the bundle, or None."""
        match = SECRET_LINE.fullmatch(line)
        if match is None or match["name"] not in self._refs or self._refs[match["name"]][0] != match["entry"]:
            return None
        return match["name"], match["entry"]

    def _check_public_line(self, line: str) -> None:
        if names_placeholder(line) or "<redacted-" in line:
            raise SecretUnusable("a line other than a secret attribute holds a placeholder or a redacted text")
        self.check_public_values((line,))

    def check_public_values(self, values) -> None:
        if any(secret in value for value in values if isinstance(value, str) for secret in self._values.values()):
            raise SecretUnusable("a vault value would be written outside its secret attribute")

    def check_public_lines(self, lines) -> None:
        """Refuse a plan that exposes a loaded value before it is published or journaled."""
        for line in lines:
            if self._secret_line(line) is None:
                self._check_public_line(line)

    def resolve(self, line: str) -> str:
        """The line with the placeholder of its secret-ref attribute replaced by the value; a line
        of any other attribute is returned unchanged and must hold no placeholder, no part of one and no value of the
        bundle; SecretUnusable otherwise."""
        own = self._secret_line(line)
        if own is None:
            self._check_public_line(line)
            return line
        name, entry = own
        if entry not in self._values:
            raise SecretUnusable("a placeholder names a vault entry the operation did not load")
        value = self._values[entry]
        if not self._profiles.secret_value_valid(self._refs[name][1], value):
            raise SecretUnusable("the value for %s is outside the length or the alphabet of the profile" % name)
        resolved = line[:line.index('"')] + '"' + value + '"'
        if PLACEHOLDER_PREFIX in resolved or PLACEHOLDER_MARK in resolved.casefold() or "<redacted-" in resolved:
            raise SecretUnusable("a resolved line still holds a placeholder or a redacted text")
        return resolved

    def resolve_all(self, lines) -> list:
        """Every line of a write resolved (resolve), then checked once more as a whole: every
        value of the bundle stands only in the secret-ref line of its own attribute, and every secret-ref attribute
        of the bundle is written at most once."""
        resolved = [self.resolve(line) for line in lines]
        owners = [self._secret_line(line) for line in lines]
        written = [own[0] for own in owners if own is not None]
        if len(written) != len(set(written)):
            raise SecretUnusable("a secret attribute is written more than once")
        for line, own in zip(resolved, owners):
            for name, (entry, _attribute) in self._refs.items():
                value = self._values.get(entry)
                if value is not None and value in line and (own is None or own[0] != name):
                    # a value that is a part of the value of another secret attribute stays in that line only
                    if own is not None and value in self._values[own[1]]:
                        continue
                    raise SecretUnusable("a vault value would be written outside its secret attribute")
        return resolved

    def needles(self) -> tuple:
        return tuple(sorted(set(self._values.values()) | set(self._refs), key=len, reverse=True))

    def hide(self, text: str) -> str:
        """Every line whose normalized copy holds a value of the bundle (also wrapped over adjacent lines), the
        name of a secret attribute or an ENC word becomes <redacted-secret> as a whole."""
        if not text:
            return text
        lines = text.split("\n")
        flat = [_normalized(line) for line in lines]
        hit = [any(needle in item for needle in self.needles()) or _ENC_WORD.search(item) is not None
               for item in flat]
        joined, owners = "", []
        for index, item in enumerate(flat):
            joined += item
            owners.extend([index] * len(item))
        for value in self._values.values():
            start = joined.find(value)
            while start >= 0:
                for index in set(owners[start:start + len(value)]):
                    hit[index] = True
                start = joined.find(value, start + 1)
        from ..disclosure import fortios_redact

        return "\n".join(fortios_redact.SECRET if marked else line for line, marked in zip(lines, hit))


class SecretSpec:
    """A prompt spec of the FortiOS adapter with the bundle of the write: access._fortinet_apply resolves and hides
    with it; every other field is the one of the adapter spec."""

    def __init__(self, base, bundle: SecretBundle):
        self._base = base
        self.secret_bundle = bundle

    def __getattr__(self, name):
        return getattr(self._base, name)


def render(profile, op, key, assign, remove, order=()):
    """The CLI lines of a table with secret attributes (the render hook of its registration): a secret-ref
    attribute is written as its device attribute with the quoted placeholder of its vault entry (resolved only in the
    transport); every other value as the generic FortiOS rendering writes it. ``order`` names the attributes FortiOS
    needs first (a type before the values it enables)."""
    from . import fortios

    head = ["config " + profile.table]
    if op == "delete":
        return head + ["    delete " + fortios._quoted(key), "end"]
    lines = head + ["    edit " + fortios._quoted(key)]
    names = [name for name in order if name in assign] + sorted(name for name in assign if name not in order)
    for name in names:
        attribute = profile.attributes[name]
        if attribute.type == "secret-ref":
            lines.append("        set %s %s" % (attribute.writes, fortios._quoted(placeholder(assign[name]))))
        else:
            lines.append("        set %s %s" % (name, fortios._value(profile, name, assign[name])))
    lines.extend("        unset %s" % name for name in sorted(remove))
    return lines + ["    next", "end"]


def renderer(order):
    def hook(profile, op, key, assign, remove):
        return render(profile, op, key, assign, remove, order)
    return hook
