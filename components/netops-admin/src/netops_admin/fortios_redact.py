"""Redact FortiOS configuration before parsing, planning, hashing or publishing it.

Whole secret fields use the same placeholder for encrypted and plain values. Free-form values retain their text
with each credential replaced in place. The returned marks describe whole secret fields, and keyed tags bind
redacted attributes to their configuration path without storing their original values.

Only the supported configuration headers are published. Malformed commands, ambiguous ENC representations and
unbalanced blocks are refused. Diagnostics outside configuration blocks pass through the value masker.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import hmac
import json
import re
from functools import lru_cache
from logging import getLogger
from urllib.parse import unquote

from netops.redaction import SECRET_FIELDS
from netops_auditor import l1_fortios as core_fortios
from netops_admin.errors import SNAPSHOT_INCOMPLETE, SNAPSHOT_UNREADABLE, Rejected, SnapshotRejected
from netops_core.secret_classes import (ADMIN_SNAPSHOT_INPUTS, SECRET_CLASS_REDACTION_VERSION, URL_USERINFO,
                                       _AUTHORIZATION_SCHEMES, mask_url_userinfo, mask_webhook_path_secrets)
from netops_helper import config_fortios, configuration

SECRET = "<redacted-secret>"
TEXT = "<redacted-text>"
# the public value of every secret attribute, whatever its form on the device (plain, ENC, several words or lines): the
# ENC word keeps it a secret for every reader of the public text (schema_checks treats an ENC value as one)
PLACEHOLDER = "ENC " + SECRET
# the value of snapshot_input of a FortiOS plan whose hashes were computed over the public text
SNAPSHOT_INPUT = ADMIN_SNAPSHOT_INPUTS[SECRET_CLASS_REDACTION_VERSION]
SECRET_UNREDACTED = "snapshot_secret_unredacted"
UNKNOWN_TABLE = "fortios_unknown_table"
REDACTED_IN_PLAN = "fortios_redacted_in_plan"
LEGACY_OFFLINE = "fortios_legacy_plan_offline"
# A configuration command echoed outside a block still goes through structural validation.
_PROMPTED_CONFIG = re.compile(
    r"(?P<hostname>[A-Za-z0-9][A-Za-z0-9._-]{0,63})(?: \([A-Za-z0-9._-]{1,64}\))? [$#] "
    r"(?P<command>(?:config|set|unset)(?:[ \t].*)?)")
# FortiOS quotes the last identifier of replacement-message and route redistribution sections.
_TABLE_NAME = re.compile(r'config((?:[ \t]+[A-Za-z0-9][A-Za-z0-9_.+-]*)+)(?:[ \t]+"([A-Za-z0-9][A-Za-z0-9_.+-]*)")?')
_DIAGNOSTIC_TABLE_WORD = re.compile(r"[a-z0-9][a-z0-9-]*")
_MAX_DIAGNOSTIC_TABLE_LENGTH = 64
_LOGGER = getLogger(__name__)
# FortiOS can print read-only detection signatures as separate named configuration blocks.
_SIGNATURE_SECTIONS = frozenset(("rule iotd", "rule otdt"))
_SIGNATURE_TABLE = re.compile(
    r'config[ \t]+rule[ \t]+(?P<family>[a-z]+)[ \t]+(?P<quote>"?)'
    r'(?P<signature>[^\W_][\w+.()-]{0,62})(?P=quote)')
_NUMERIC_HEADER = re.compile(r"#(?:conf_file_ver|buildno)=[0-9]+|#global_vdom=[01]")
_VERSION_HEADER_SUFFIX = re.compile(r"(?::user=[^\r\n]*)?")
_PUBLIC_VERSION_HEADER_SUFFIX = re.compile(r"(?::user=[A-Za-z0-9_.@+-]+)?")
CONTEXT_ATTRIBUTES = {
    ("system snmp community",): frozenset(("name",)),
    ("system health-check",): frozenset(("community",)),
    ("switch-controller snmp-community",): frozenset(("name",)),
    ("switch-controller managed-switch", "snmp-community"): frozenset(("name",)),
    ("wireless-controller snmp", "community"): frozenset(("community", "name")),
}
COMMAND_ATTRIBUTES = {
    ("system auto-script",): frozenset(("script",)),
    ("switch-controller custom-command",): frozenset(("command",)),
    ("wireless-controller apcfg-profile", "command-list"): frozenset(("value",)),
    ("system automation-action",): frozenset(("http-headers", "headers", "http-body", "script", "uri")),
}
_HEADER_TABLES = frozenset(("http-headers", "headers"))
_QUOTED_VALUES = re.compile(r'(?:[ \t]+"(?:[^"\\]|\\.)*")+\s*', re.S)
SECRET_SUBTABLES = {
    "rule iotd": frozenset(("parameters",)),
    "rule otdt": frozenset(("parameters",)),
}
_DESCRIPTIONS = frozenset(("comment", "comments", "description"))
URL_ATTRIBUTES = frozenset(("uri", "url", "resource"))
_URL_CREDENTIAL_PARAM_PARTS = ("token", "key", "secret", "pass", "pwd", "auth", "jwt", "sig")
_URL_AUTHORITY = re.compile(r"^(?:[a-z][a-z0-9+.-]*:)?//([^/?#]*)", re.I)
# RFC 3986 authority, shared with Helper and Auditor: the whole userinfo is masked, host, port and query stay.
_URL_USERINFO = URL_USERINFO
# Exclude tags from secret_digest only for the measured model, firmware, table and attribute.
# On an FG-60F running FortiOS 7.6.8 build3744, two reads differed only in the VAP sae-password
# and #conf_file_ver. See docs/admin-configuration.md for the measurement. The same FG-60F on 7.6.9 build3752 printed
# another sae-password ciphertext in each of two show of one session (2026-12-05).
VOLATILE = frozenset((("FGT60F", "7.6.8 build3744", "wireless-controller vap", "sae-password"),
                      ("FGT60F", "7.6.9 build3752", "wireless-controller vap", "sae-password")))
# the model code of the #config-version header (FGT60F) from the hardware of a Version record (FortiGate-60F); any
# other hardware name has no code here, so a read of it binds every secret
_HARDWARE = re.compile(r"(?P<family>FortiGate|FortiWiFi)-(?P<model>[0-9]{2,4}[A-Z]{0,2})")
_HARDWARE_CODES = {"FortiGate": "FGT", "FortiWiFi": "FWF"}
_MODEL_CODE = re.compile(r"[A-Z0-9]{2,16}")
WRAPPERS = ("global", "vdom")
# Prompt prefixes and unknown table names are unverified structure.
_UNVERIFIED_NAME = re.compile(
    r"-----BEGIN |passwd|community|"
    + "|".join(re.escape(field).replace("_", "[-_]") for field in sorted(SECRET_FIELDS)), re.I)
_SET = re.compile(r"^([ \t]*)(set|unset)[ \t]+([A-Za-z0-9_.-]+)(?=[ \t]|$)")
# rule 1: ENC as a word of a token (a value "ENC xyz" in one quoted token, ENC after other words)
_ENC_WORD = re.compile(r"(?<![A-Za-z0-9_-])ENC(?![A-Za-z0-9_-])")
_KEYWORDS = ("config", "edit", "set", "unset", "next", "end")
_CONFIG_LINE = re.compile(r"^(?:" + "|".join(_KEYWORDS) + r")(?=[ \t]|$)")


class SecretUnredacted(SnapshotRejected):
    """Fixed refusal for an answer whose structure or secrets cannot be read safely."""

    def __init__(self, category=SNAPSHOT_INCOMPLETE, *, reason=None):
        super().__init__([reason or "a FortiOS configuration read holds a secret in a form Admin cannot redact;"
                                    " the read is not shown"], category)
        self.reason_codes = [SECRET_UNREDACTED]


class UnknownTable(SnapshotRejected):
    default_code = UNKNOWN_TABLE

    def __init__(self):
        super().__init__(["a FortiOS configuration read contains an unknown table"], SNAPSHOT_INCOMPLETE)


@lru_cache(maxsize=2)
def _field_policy(released=False):
    # Scoped reads and embedded CLI can lack an identity. Apply both shipped field tables consistently.
    policies = tuple(config_fortios._policy(version) for version in config_fortios._BUILDS)
    policy = replace(config_fortios.default_policy(),
                     secret_fields=frozenset.union(*(policy.secret_fields for policy in policies)),
                     public_fields=frozenset.union(*(policy.public_fields for policy in policies)),
                     unverified_fields=frozenset.union(*(policy.unverified_fields for policy in policies)),
                     secret_names=frozenset.union(*(policy.secret_names for policy in policies)))
    if released:
        # The field policy and value rules of 1.0.18: the secret fields it published (the FortiToken activation code,
        # config_fortios.RELEASED_PUBLIC_FIELDS) and no webhook path token or JSON integration key. Only for the
        # released public text of a read (redact), never published.
        moved = frozenset.union(*(policy.empty_public_fields for policy in policies))
        policy = replace(policy, secret_fields=policy.secret_fields - moved, public_fields=policy.public_fields | moved,
                         empty_public_fields=frozenset(), value_rules=configuration.RELEASED_VALUE_RULES)
    return policy


def secret_name(section: str | None, name: str, levels=(), *, released=False) -> bool:
    """The Helper policies classify an exact field path or an unlisted field with an exact secret name (``released``:
    the policy of 1.0.18)."""
    folded = name.casefold()
    path = (section, *levels) if section is not None else ()
    return _field_policy(released).secret((path, folded)) or folded in CONTEXT_ATTRIBUTES.get(path, ())


# A read whose public text under the value rules of 1.0.18 can differ from the current one (_RELEASED_DIFFERS):
# a webhook path token, a JSON integration key or a FortiToken activation code (and, decided in redact, a value of
# class credential-attribute).
_RELEASED_FIELDS = re.compile(r"(?i)routing_key|service_key|activation-code")


def _released_differs(text: str) -> bool:
    return bool(_RELEASED_FIELDS.search(text)) or mask_webhook_path_secrets(text, lambda: "") != text


_ASSIGNMENT = re.compile(
    r"(?i)(?<![\w?&#./-])((?:password|passwd|passphrase|psk|psksecret|secret|token|"
    r"access_token|refresh_token|api[_-]key|auth-pwd|priv-pwd)[ \t]*[=:][ \t]*)"
    r"""("(?:[^"\\]|\\.)*"|'[^']*'|[^ \t\r\n"'<>,;)&\]}]+)"""
)
_DIAGNOSTIC_CREDENTIAL = re.compile(
    r"(?i)((?:^|\(|\b(?:the|for|set)[ \t]+|(?<=:[ \t]))"
    r"(?:password|passwd|passphrase|api[_-]key|auth-pwd|priv-pwd|psksecret)[ \t]+)"
    r"""("(?:[^"\\]|\\.)*"|'[^']*'|[^ \t\r\n()<>=:]+)(?=\)|[ \t]*(?:$|is wrong\b))"""
)


def _remember_hidden(hidden, values, *, credential_pair=False):
    """Add hidden values and their words to ``hidden``. ``credential_pair``: the values are URL userinfo or credential
    header values, hidden whole, whose part after ":" (the password of user:password) a message can quote alone; any
    other value (a known credential such as admin:fortigate, a secret attribute) is not split there, so a message keeps
    a word such as "fortigate" (review sanit-w13-r3, N7)."""
    for value in values:
        hidden.add(value)
        if credential_pair:
            password = value.partition(":")[2]
            if len(password) >= 4:
                hidden.add(password)
        hidden.update(word for word in re.split(r'[\s"]+', value) if len(word) >= 4 and word != "ENC")
    hidden.discard("")


# the public text before a masked credential header value: its name, separator and a scheme
_CREDENTIAL_HEADER_BEFORE = re.compile(r"(?<!" + configuration._HEADER_NAME_CHARS + ")(" +
                                       configuration._HEADER_NAME_CHARS + r"+)[ \t]*:[ \t]*(?:" +
                                       configuration._HEADER_NAME_CHARS + r"+[ \t]+)?\Z")


def _credential_pair(before: str, after: str) -> bool:
    """Whether a placeholder between ``before`` and ``after`` masks URL userinfo or a credential header value."""
    if before.endswith("://") and after.startswith("@"):
        return True
    header = _CREDENTIAL_HEADER_BEFORE.search(before)
    return header is not None and configuration._credential_header(header[1])


def _mask_header_value(name, value):
    # name None: a line that continues the value of the header before it, masked whole
    scheme = (configuration._HTTP_AUTH_SCHEME.fullmatch(value)
              if name is not None and name.lower() in configuration._HTTP_SCHEME_HEADERS else None)
    prefix = scheme[1] if scheme and scheme[1].strip().lower() in _AUTHORIZATION_SCHEMES else ""
    return prefix + SECRET


def mask_text(value: str, *, cli=False, diagnostic=False, masker=None, hidden=None, headers=None) -> str:
    """Mask secret-class syntax in readable text using Helper's value rules.

    ``headers`` (a dict) carries the credential header of a diagnostic line whose value continues on the next
    diagnostic line (an obs-fold, review w13-dopl, 2): ``headers["continues"]`` before and after the call."""
    if masker is None:
        masker = configuration.StreamRedactor((), "all", policy=_field_policy())
    parts = configuration._CLI_LINE_END.split(value)
    # a credential header of the whole line or after a prefix ("Warning: Proxy-Authorization: Basic ..."), also with
    # its value on the following lines
    parts[0::2], continues = configuration.mask_credential_headers(
        parts[0::2], _mask_header_value, folded=bool(headers and headers.get("continues")))
    if headers is not None:
        headers["continues"] = continues
    text = mask_url_userinfo("".join(parts), lambda: SECRET)
    masked, _ = masker._mask_text(text, cli=cli, enc=True, headers=False)
    masked = _ASSIGNMENT.sub(lambda match: match[1] + SECRET, masked)
    if diagnostic:
        masked = _DIAGNOSTIC_CREDENTIAL.sub(lambda match: match[1] + SECRET, masked)
    masked = configuration._MARKER_TEXT.sub(SECRET, masked)
    if hidden is not None and masked != value:
        # A diagnostic derived from the unredacted read may quote one of these values on its own.
        parts = masked.split(SECRET)
        pattern = r"(.+?)".join(re.escape(part) for part in parts)
        match = re.fullmatch(pattern, value, re.S)
        if match is None:
            raise SecretUnredacted()
        for index, item in enumerate(match.groups()):
            _remember_hidden(hidden, (item.strip("\"'"),),
                             credential_pair=_credential_pair(parts[index], parts[index + 1]))
    return masked


def _quoted_text(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _credential_url(value: str) -> bool:
    """Look for userinfo or credential parameters in the path and query."""
    value = value.lstrip()
    authority = _URL_AUTHORITY.match(value)
    if authority is not None:
        # The RFC 3986 userinfo of the shared rule (URL_USERINFO, as for uri): an "@" in the path, query or fragment
        # of a URL without userinfo keeps the host and the query public; a mistyped password with a raw "?" or
        # "#" after ":" is still userinfo. An authority whose port is no number (user:Pa before a raw "/") followed by
        # an "@" is a mistyped password too: no host has such a port, so nothing public is hidden.
        if authority[1].rpartition("@")[0] or _URL_USERINFO.match(value):
            return True
        port = authority[1].rpartition("]")[2].partition(":")[2]
        word = value[authority.end():].split(None, 1)
        if port and not port.isdigit() and word and "@" in word[0]:
            return True
        value = value[authority.end():]
    path, _, query = value.partition("#")[0].partition("?")
    parameters = re.findall(r";([^;/]*)", path) + re.split(r"[&;]", query)
    for parameter in parameters:
        name, equals, _ = parameter.partition("=")
        if equals:
            folded = unquote(name).casefold()
            if any(part in folded for part in _URL_CREDENTIAL_PARAM_PARTS):
                return True
    return False


class Public(str):
    """The public text of one FortiOS read. It carries ``secret_digest`` (None without a key), ``marks`` and the
    ``firmware`` identity of the read (model, version and build of its #config-version header or of the verified
    identity of a schema session, firmware_identity); the tags
    stay in the process. A live read may carry ``legacy_match`` (exec_fortios.legacy_match bound to its held session)
    for a plan of 1.0.13. ``released`` is the public text of the same read under the field policy and value rules of
    1.0.18 when it differs (a webhook path token, a JSON integration key, a FortiToken activation code), else None:
    ``engine.verify`` compares a plan of Admin 1.0.18 with it; it is never published. ``encode`` keeps all of them, so
    ``engine.build_plan`` and ``engine.verify`` see them."""

    secret_digest = None
    marks = None
    firmware = None
    released = None

    def encode(self, encoding="utf-8", errors="strict"):
        data = PublicBytes(str.encode(self, encoding, errors))
        data.__dict__.update(self.__dict__)
        return data


class PublicBytes(bytes):
    secret_digest = None
    marks = None
    firmware = None
    released = None

    def decode(self, encoding="utf-8", errors="strict"):
        text = Public(bytes.decode(self, encoding, errors))
        text.__dict__.update(self.__dict__)
        return text


def _table_path(frames) -> tuple[str, ...]:
    """Configuration tables at the current position, excluding any wrapper and object names."""
    names = [name for kind, name in frames if kind == "config"]
    if names and names[0] in WRAPPERS:
        names = names[1:]
    if not names:
        return ()
    table = names[0]
    base = table.rpartition(" ")[0]
    if base in _SIGNATURE_SECTIONS:
        names[0] = base
    return tuple(names)


class _ConfigPath(str):
    """Keep the existing tag serialization together with the actual configuration frames."""

    def __new__(cls, frames):
        path = super().__new__(cls, "/".join(("" if kind == "config" else "=") + name for kind, name in frames))
        path.frames = tuple(frames)
        return path


def _tag(key, path, name, value) -> str:
    return hmac.new(key, ("%s|%s|%s" % (path, name, value)).encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()


SNMP_COMMUNITY = "system snmp community"


def community_tag(public, community_id):
    """The keyed tag of the decoded community name, carried only on a redacted device read."""
    return getattr(public, "_community_tags", {}).get(community_id)


def _mark(values) -> str:
    """``enc`` for ``ENC <value>``, ``plain`` for a value without ENC; any other form of a secret attribute (no value,
    ENC with no or more than one word, ENC inside a token) is unreadable (rule 6) and refused."""
    if values[:1] == ["ENC"] and len(values) == 2 and values[1] and _ENC_WORD.search(values[1]) is None:
        return "enc"
    if values and not any(_ENC_WORD.search(value) for value in values):
        return "plain"
    raise SecretUnredacted()


def _sensitive(text: str) -> bool:
    """Check whether an unverified table name or prompt may contain a secret label."""
    return _ENC_WORD.search(text) is not None or _UNVERIFIED_NAME.search(text) is not None


def _has_known_table_prefix(words, frames) -> bool:
    # A root namespace such as "rule" can also be the name of an actual nested table.
    start = 2 if words[0] in _TABLE_NAMESPACES and not _table_path(frames) else 1
    return any(" ".join(words[:end]) in _TABLE_NAMES for end in range(start, len(words)))


def _log_unknown_table(name: str, frames) -> None:
    """Log only a known namespace for an unquoted name with no ambiguous suffix."""
    if len(name) > _MAX_DIAGNOSTIC_TABLE_LENGTH or _sensitive(name) or secret_name(None, name):
        return
    words = name.split()
    path = _table_path(frames)
    if path:
        namespace = path[0].split()[0]
        table_word = words[0] if len(words) == 1 else ""
    else:
        namespace = words[0]
        table_word = words[1] if len(words) == 2 and namespace not in _TABLE_NAMES else ""
    if namespace in _TABLE_NAMESPACES and _DIAGNOSTIC_TABLE_WORD.fullmatch(table_word):
        _LOGGER.debug("%s", namespace)


def _table_name(stripped: str, frames=()) -> str:
    """A config line contains exactly one known table name."""
    if _ENC_WORD.search(stripped) is not None:
        raise SecretUnredacted()
    signature = _SIGNATURE_TABLE.fullmatch(stripped)
    if signature is not None:
        table = "rule " + signature["family"]
        if table in _SIGNATURE_SECTIONS and table in _TABLE_NAMES:
            name = signature["signature"]
            if _table_path(frames) or _sensitive(name):
                raise SecretUnredacted()
            # Each signature needs its own path so secret tags cannot collide across instances.
            return table + " " + name
    match = _TABLE_NAME.fullmatch(stripped)
    if match is None:
        raise SecretUnredacted()
    stem = " ".join(match.group(1).split())
    quoted = match.group(2)
    name = stem if quoted is None else stem + " " + quoted
    if name not in _TABLE_NAMES:
        if _has_known_table_prefix(name.split(), frames):
            raise SecretUnredacted()
        if quoted is None:
            _log_unknown_table(name, frames)
        raise UnknownTable()
    if quoted is not None and stem not in {"redistribute", "redistribute6"} and not stem.startswith("system replacemsg "):
        raise SecretUnredacted()
    return name


def _logical(text):
    """Logical lines (a quoted value may span lines); an unterminated quote or a continuation line is refused."""
    buffer, state = None, (False, False)
    for line in core_fortios.physical_lines(text):
        if buffer is None:
            header = line.lstrip(" \t\ufeff")
            if header.startswith("#config-version=") and _version_header(header) is not None:
                # The username is literal text through the end of this physical line.
                yield line
                continue
            if not (_CONFIG_LINE.match(header) or _PROMPTED_CONFIG.fullmatch(header)):
                # Device messages may quote a fragment of a command; their quotes do not open a CLI value.
                yield line
                continue
            buffer, state = line, core_fortios._quote_state(line)
        else:
            buffer += "\n" + line
            state = core_fortios._quote_state("\n" + line, *state)
        if not state[0]:
            if state[1] or line.endswith("\\"):
                # a backslash at the end of a line outside quotes continues the line on the device
                raise SecretUnredacted()
            yield buffer
            buffer = None
    if buffer is not None:
        raise SecretUnredacted()


def firmware_identity(model, version, build):
    """The identity of a read: ``FGT60F 7.6.8 build3744`` from the header model code (FGT60F) or the hardware of a
    Version record (FortiGate-60F), the version and the build; None when the model has no known code."""
    hardware = _HARDWARE.fullmatch(model) if isinstance(model, str) else None
    code = (_HARDWARE_CODES[hardware["family"]] + hardware["model"] if hardware is not None
            else model if isinstance(model, str) and _MODEL_CODE.fullmatch(model) else None)
    if code is None or not isinstance(version, str) or not isinstance(build, str):
        return None
    return "%s %s build%s" % (code, version, build)


def _version_header(line: str):
    from netops_admin import fortios  # fortios imports this module

    match = fortios.HEADER.match(line)
    if match is not None and _VERSION_HEADER_SUFFIX.fullmatch(line, match.end()):
        return match
    return None


def _header_firmware(text: str):
    """The model, version and build from the first line of the configuration."""
    match = _version_header(text.lstrip("\ufeff").split("\n", 1)[0].strip())
    return None if match is None else firmware_identity(match["model"], match["version"], match["build"])


def redact(text, key: bytes | None = None, firmware: str | None = None, *,
           normalized_lines=None, prompt_hostname=None, forbidden=(), _hidden=None, _released=False):
    """``(public, marks, tags)`` of one FortiOS answer; ``tags`` is empty without a key. ``firmware`` names the firmware
    of a read without a header (a composed schema read); otherwise the header of the text names it.
    Schema composition can collect the normalized logical lines internally and redact the assembled scope."""
    if isinstance(text, Public):
        # an answer redacted before: the second pass would only see its own placeholders
        if normalized_lines is not None:
            normalized_lines.extend(_logical(text))
        return text, dict(text.marks or {}), dict(getattr(text, "_tags", {}))
    if not isinstance(text, str):
        raise SecretUnredacted()
    from netops_admin import fortios_write_scope

    out, marks, tags, frames, bound = [], {}, {}, [], {}
    community_tags = {}
    credential_attribute = False   # a value of class credential-attribute: the released public text differs
    masker = configuration.StreamRedactor(known_values(forbidden), "all", policy=_field_policy(_released),
                                          released=_released)

    def bind(path, name, raw_value, mark=None):
        binding = (path.frames, raw_value)
        if bound.setdefault((path, name), binding) != binding:
            raise SecretUnredacted()
        if mark is not None:
            marks[(path, name)] = mark
        if key is not None:
            tags[(path, name)] = _tag(key, path, name, raw_value)

    header_names, header_values = {}, []
    diagnostic_header = {}   # a credential header of the diagnostic line just before, whose value may continue
    for line in _logical(text):
        continued, diagnostic_header = diagnostic_header, {}
        stripped = line.strip()
        if stripped.startswith("\ufeff#config-version="):
            line = stripped = stripped[1:]
        prompted = None if frames or "\n" in line else _PROMPTED_CONFIG.fullmatch(stripped)
        if prompted is not None:
            # Drop the prompt before parsing the config command. A sensitive-looking prefix requires
            # a hostname independently verified by the reader.
            if prompted["hostname"] != prompt_hostname and _sensitive(stripped[:prompted.start("command")]):
                raise SecretUnredacted()
            line = stripped = prompted["command"]
        if normalized_lines is not None:
            normalized_lines.append(line)
        if stripped.startswith("#"):
            header = _version_header(stripped) if stripped.startswith("#config-version=") else None
            if header is not None:
                # Keep legacy header text when its suffix has the previously supported shape.
                # Free-form suffixes can also hold arbitrary device text, so publish only the identity header.
                out.append(line if _PUBLIC_VERSION_HEADER_SUFFIX.fullmatch(stripped, header.end())
                           else stripped[:header.end()])
            elif _NUMERIC_HEADER.fullmatch(stripped):
                out.append(line)
            elif (len(out) == 1 and (previous := _version_header(out[0].strip())) is not None
                  and previous["vdom"] != "0" and stripped.startswith(fortios_write_scope.MARKER)
                  and fortios_write_scope.valid_name(stripped.removeprefix(fortios_write_scope.MARKER))):
                out.append(stripped)
            continue
        if not stripped:
            out.append(line)
            continue
        try:
            tokens = core_fortios.tokenize(stripped)
        except Exception:
            raise SecretUnredacted() from None
        command = tokens[0] if tokens else ""
        if command not in _KEYWORDS:
            if frames or _ENC_WORD.search(line) or configuration._PRIVATE_PEM.search(line):
                # Inside a block anything else may continue a value. An ENC marker in a diagnostic is ambiguous.
                raise SecretUnredacted()
            diagnostic_header = continued
            out.append(mask_text(line, diagnostic=True, masker=masker, hidden=_hidden, headers=diagnostic_header))
            continue
        if command == "config":
            frames.append(("config", _table_name(stripped, frames)))
            out.append(line)
            continue
        if command == "edit":
            if len(tokens) != 2 or not frames or frames[-1][0] != "config":
                raise SecretUnredacted()
            # ENC alone can be a name. An ENC word with a payload is ambiguous here.
            if tokens[1] != "ENC" and _ENC_WORD.search(tokens[1]) is not None:
                raise SecretUnredacted()
            frames.append(("edit", tokens[1]))
            out.append(line)
            continue
        if command in ("next", "end"):
            if len(tokens) != 1:
                raise SecretUnredacted()
            # FortiOS can close the final VDOM edit and its wrapper with a single end.
            if (command == "end" and len(frames) == 2 and frames[0] == ("config", "vdom")
                    and frames[-1][0] == "edit"):
                frames.pop()
            expected = "edit" if command == "next" else "config"
            if not frames or frames[-1][0] != expected:
                raise SecretUnredacted(SNAPSHOT_UNREADABLE,
                                       reason="FortiOS snapshot does not parse: a block closes out of order")
            frames.pop()
            out.append(line)
            continue
        if not frames:
            # show writes set and unset only inside a configuration block; outside any block (before the
            # first config, after the last end) such a line is no known form, whatever its attribute or value
            raise SecretUnredacted()
        match = _SET.match(line)
        if match is None or len(tokens) < 2 or match.group(3) != tokens[1] or tokens[1] == "ENC":
            # rule 6: a quoted, escaped or otherwise unusual attribute name; neither the attribute nor its value can
            # be placed with certainty, so the read is refused (never the original line)
            raise SecretUnredacted()
        if command == "unset":
            if len(tokens) != 2:
                # rule 6: show never writes a value after unset; such a line is no known form
                raise SecretUnredacted()
            out.append(line)
            continue
        indent, name, values = match.group(1), tokens[1], tokens[2:]
        tables = _table_path(frames)
        section, *levels = tables or (None,)
        folded = name.casefold()
        raw_value = line[match.end():]
        in_headers = section == "system automation-action" and levels and levels[-1] in _HEADER_TABLES
        if in_headers and folded in configuration._HEADER_NAME_FIELDS and len(values) == 1:
            if configuration._credential_header(values[0]):
                header_names[tuple(frames)] = values[0].lower()
        in_secret_table = secret_section(section, levels)
        embedded = folded in COMMAND_ATTRIBUTES.get(tables, ())
        quoted_headers = embedded and folded in _HEADER_TABLES and _QUOTED_VALUES.fullmatch(raw_value) is not None
        credential_url = not embedded and folded in URL_ATTRIBUTES and any(_credential_url(value) for value in values)
        quoted_text = (quoted_headers or ((embedded or folded in _DESCRIPTIONS) and len(values) == 1
                                          and raw_value.lstrip().startswith('"')))
        # ENC on a structured field keeps the existing validation. In a quoted script or description it is text.
        # Class credential-attribute (1.0.19, netops_core.credential_attributes): an attribute named like a credential
        # that the field policy publishes or does not list. Not in the released public text: that is the read as
        # Admin 1.0.18 published it, only compared with a plan of 1.0.18 (recover, the undo of its operation) and
        # never shown (docs/security/redaction-versions.md).
        secret = ((not quoted_text and any(_ENC_WORD.search(value) for value in values))
                  or secret_name(section, name, levels, released=_released) or in_secret_table or credential_url)
        if not secret and not quoted_text and configuration._credential_attribute(name, values):
            secret = not _released
            credential_attribute = True
        if secret:
            path = _ConfigPath(frames)
            mark = _mark(values)
            bind(path, name, raw_value, mark)
            if _hidden is not None:
                _remember_hidden(_hidden, (value for value in values if value != "ENC"))
            if key is not None:
                if (section == SNMP_COMMUNITY and not levels and name == "name"
                        and mark == "plain" and len(values) == 1
                        and len(frames) == 2 and frames[-1][0] == "edit"):
                    from netops_admin.fortios_secrets import value_tag

                    community_tags[frames[-1][1]] = value_tag(key, name, values[0])
            # one placeholder for every form: a change between a plain and an ENC value of
            # the same attribute changes its mark and its tag (secret_digest), never the public text or its hash
            out.append("%sset %s %s" % (indent, name, PLACEHOLDER))
            continue
        if in_headers and folded in configuration._HEADER_VALUE_FIELDS:
            header_values.append((len(out), _ConfigPath(frames), name, raw_value, line[:match.end()], values))
        # A header or an embedded command can also be emitted with unquoted words.
        words = [" ".join(values)] if embedded and len(values) > 1 and not quoted_headers else values
        cleaned = [mask_text(value, cli=embedded and folded not in URL_ATTRIBUTES, masker=masker, hidden=_hidden)
                   for value in words]
        if cleaned != words:
            bind(_ConfigPath(frames), name, raw_value)
            out.append(line[:match.end()] + " " + " ".join(map(_quoted_text, cleaned)))
            continue
        out.append(line)
    if frames:
        raise SecretUnredacted(reason="FortiOS snapshot is cut off: a configuration block remains open")
    for index, path, name, raw_value, prefix, values in header_values:
        header_name = header_names.get(path.frames)
        value = " ".join(values)
        if header_name and value:
            bind(path, name, raw_value)
            masked = _mask_header_value(header_name, value)
            out[index] = prefix + " " + _quoted_text(masked)
            if _hidden is not None:
                _remember_hidden(_hidden, (value[len(masked.removesuffix(SECRET)):],), credential_pair=True)
    public = Public("\n".join(out) + ("\n" if text.endswith("\n") else ""))
    public.marks = dict(marks)
    public._tags = dict(tags)
    public._community_tags = community_tags
    public.firmware = firmware if firmware is not None else _header_firmware(text)
    public.secret_digest = secret_digest(tags, marks, firmware=public.firmware) if key is not None else None
    if not _released and (credential_attribute or _released_differs(text)):
        # The same read as Admin 1.0.18 published it, for the comparison with a plan of 1.0.18 (Public.released).
        try:
            public.released = redact(text, key, firmware, prompt_hostname=prompt_hostname, forbidden=forbidden,
                                     _released=True)[0]
        except SnapshotRejected:
            public.released = None
    return public, marks, tags


# the name prefix of the Admin safeguard objects (fortios.SAFEGUARD_PREFIX; fortios imports this module)
SAFEGUARD_PREFIX = "netops-sg-"
_SAFEGUARD_ID = re.compile(r"[0-9a-f]{12}")
# the tables and name suffixes of the objects of one safeguard (fortios.safeguard_names and webhook_names)
SAFEGUARD_OBJECTS = (("system automation-action", "-a"), ("system automation-trigger", "-t"),
                     ("system automation-stitch", "-s"), ("system api-user", "-u"), ("system accprofile", "-p"))


def own_safeguard_paths(safeguard_id) -> frozenset:
    """The paths of the objects of exactly one Admin safeguard (the change id of the running operation), at the top
    level and inside ``config global``; nothing for no or a malformed id."""
    if not isinstance(safeguard_id, str) or _SAFEGUARD_ID.fullmatch(safeguard_id[:12]) is None:
        return frozenset()
    base = SAFEGUARD_PREFIX + safeguard_id[:12]
    return frozenset(wrapper + (("config", table), ("edit", base + suffix))
                     for table, suffix in SAFEGUARD_OBJECTS for wrapper in ((), (("config", "global"),)))


def _own_safeguard(path: str, own: frozenset) -> bool:
    frames = getattr(path, "frames", ())
    return any(frames[:len(item)] == item for item in own)


def _volatile(path: str, name: str, mark, firmware) -> bool:
    """Exclude only a measured ENC attribute directly on an entry of the measured table."""
    frames = getattr(path, "frames", ())
    if frames[:1] == (("config", "global"),):
        frames = frames[1:]
    elif len(frames) >= 2 and frames[0] == ("config", "vdom") and frames[1][0] == "edit":
        frames = frames[2:]
    if mark != "enc" or len(frames) != 2 or frames[0][0] != "config" or frames[1][0] != "edit":
        return False
    model, _, release = firmware.partition(" ") if isinstance(firmware, str) else ("", "", "")
    return (model, release, frames[0][1], name) in VOLATILE


def secret_digest(tags, marks=None, safeguard_id=None, firmware=None) -> str:
    """The hash of the tags of one read. It leaves out only the ENC form of the values measured volatile on the
    ``firmware`` of the read and, when the running operation names its safeguard (``safeguard_id``), the objects of
    exactly that safeguard; every other secret of the device - also of an object whose name merely starts with
    netops-sg- - is bound."""
    own = own_safeguard_paths(safeguard_id)
    marks = marks or {}
    kept = sorted([path, name, tag] for (path, name), tag in tags.items()
                  if not _volatile(path, name, marks.get((path, name)), firmware) and not _own_safeguard(path, own))
    return hashlib.sha256(json.dumps(kept, separators=(",", ":")).encode("ascii")).hexdigest()


def observed_digest(public, safeguard_id=None):
    """The secret_digest of a read as a plan with ``safeguard_id`` compares it (the safeguard of that operation may
    be on the device after its write); None for a read without tags."""
    if getattr(public, "secret_digest", None) is None:
        return None
    if not safeguard_id:
        return public.secret_digest
    tags = getattr(public, "_tags", None)
    if tags is None:
        return None
    return secret_digest(tags, public.marks, safeguard_id, getattr(public, "firmware", None))


def public_text(text, key: bytes | None = None, firmware: str | None = None, *, prompt_hostname=None,
                forbidden=()) -> Public:
    return redact(text, key, firmware, prompt_hostname=prompt_hostname, forbidden=forbidden)[0]


def decode_config(raw: bytes) -> str:
    """Decode configuration without replacing invalid bytes or quoting them in an error."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise SnapshotRejected(["snapshot is not UTF-8"], SNAPSHOT_UNREADABLE) from None


def public_bytes(raw) -> PublicBytes:
    """The public form of a snapshot given to the engine: an already redacted read keeps its digest; a plain input
    (a file of the CLI, a simulated device) is redacted here without a key, so its digest is None."""
    if isinstance(raw, PublicBytes):
        return raw
    text = decode_config(raw) if isinstance(raw, (bytes, bytearray)) else raw
    return redact(text)[0].encode("utf-8")


def plan_refusal(before, after, changes, section=None, references=(), secret_table=False, levels=()) -> list:
    """Identify secret-bearing targets and changes that need a dedicated write path."""
    found = []
    path = (section, *levels)
    declared = {name.casefold() for name in references}
    for state in (before, after):
        for name, value in (state or {}).items():
            if _redacted(value) or (isinstance(name, str) and _secret_value(name, value, path)):
                found.append(name)
    for name, value in (changes or {}).items():
        if not isinstance(name, str):
            found.append(repr(name))
            continue
        if name.casefold() in declared and not _redacted(value):
            continue
        unknown_header_value = (section == "system automation-action" and levels and levels[-1] in _HEADER_TABLES
                                and name.casefold() in configuration._HEADER_NAME_FIELDS |
                                configuration._HEADER_VALUE_FIELDS)
        if (secret_table or unknown_header_value or secret_name(section, name, levels)
                or _redacted(value) or _secret_value(name, value, path)
                or (isinstance(value, str) and configuration._credential_attribute(name, value.split()))):
            found.append(name)
    return sorted(set(found))


def _secret_value(name: str, value, path=()) -> bool:
    """A value of rule 1 or 4, in any nesting of the value."""
    if isinstance(value, str):
        folded = name.casefold()
        embedded = folded in COMMAND_ATTRIBUTES.get(path, ())
        return (_ENC_WORD.search(value) is not None
                or mask_text(value, cli=embedded and folded not in URL_ATTRIBUTES) != value
                or (not embedded and folded in URL_ATTRIBUTES and _credential_url(value)))
    if isinstance(value, (list, tuple)):
        return any(_secret_value(name, item, path) for item in value)
    if isinstance(value, dict):
        return any(_secret_value(name if not isinstance(key, str) else key, item, path) or (
            isinstance(key, str) and secret_name(None, key)) for key, item in value.items())
    return False


def secret_section(section: str | None, levels=()) -> bool:
    """Whether a nested table ``levels`` (below the top table ``section``) is a secret sub-table of rule 3."""
    subtables = SECRET_SUBTABLES.get(section, ())
    return any(level in subtables for level in levels)


def node_redacted(node, section=None, secret_table=False, levels=()) -> list:
    """The attributes of a parsed object and of everything nested in it whose value is redacted or that rules 1-4
    name in the section and nested tables (rule 7 for the plan target and its descendants)."""
    if getattr(node, "attrs", None) is None:
        return []
    found = [name for name, attr in node.attrs.items()
             if secret_table or _redacted(list(attr.values)) or secret_name(section, name, levels)
             or _secret_value(name, list(attr.values), (section, *levels))]
    for name, child in node.sub.items():
        found.extend(node_redacted(child, section, secret_table or secret_section(section, (name,)), (*levels, name)))
    for child in node.entries.values():
        found.extend(node_redacted(child, section, secret_table, levels))
    return found


def _redacted(value) -> bool:
    if isinstance(value, str):
        return SECRET in value or TEXT in value
    if isinstance(value, (list, tuple)):
        return any(_redacted(item) for item in value)
    if isinstance(value, dict):
        return any(_redacted(item) for item in value.values())
    return False


def refuse_in_plan(names):
    raise Rejected(["the plan target or the requested changes hold attributes that Admin treats as secrets (%s)"
                    % ", ".join(names)], reason_codes=[REDACTED_IN_PLAN])


def known_values(forbidden) -> tuple:
    """The known credential values a read masks as non-empty text. None or an empty value names nothing, so it can
    neither break a message nor mask every position of it. A value in bytes is decoded as UTF-8, so a vault value
    of that type is still masked; bytes that are not UTF-8 or a value of another type cannot be matched against the
    text and are refused (fail closed) instead of being dropped."""
    values = []
    for value in forbidden or ():
        if isinstance(value, (bytes, bytearray)):
            value = bytes(value).decode("utf-8")
        elif value is not None and not isinstance(value, str):
            raise TypeError("a known credential value must be text")
        if value:
            values.append(value)
    return tuple(values)


def _hidden_values(raw: str, forbidden) -> set:
    """Collect the hidden values while scrubbing a diagnostic from a raw read."""
    forbidden = known_values(forbidden)
    values = set(forbidden)
    redact(raw, forbidden=forbidden, _hidden=values)
    return values


def scrub(message: str, raw: str, *, forbidden=()) -> str:
    """A message of a check over the raw text (audit gate, own safeguard) without any value ``redact`` hides in that
    text; core redaction then runs over the result (O5/N34). An unreadable raw text withholds the whole message."""
    from netops.redaction import redact as core_redact

    try:
        values = _hidden_values(raw, forbidden)
    except SnapshotRejected:
        return "a FortiOS check failed (details withheld)"
    if values:
        pattern = re.compile("|".join(re.escape(value) for value in sorted(values, key=len, reverse=True)))
        message = pattern.sub(SECRET, message)
    return core_redact(message)[0]


# Names from the shipped FortiOS 7.6.8 and 8.0.2 inventories, kept here so redaction does no file I/O.
# test_af2_r5 checks this set against the packaged inventories, including sub-tables and opaque sections.
_TABLE_NAMES = frozenset(WRAPPERS) | frozenset("""
802-1X-settings
access-pattern
access-rule
accounting-server
accounts
action
actions
addr-8021x
address-civic
address-list
adgrp
admin
admin-distance
advanced-tenant-control
advertised-subnets
aggregate-address
aggregate-address6
aggregates
alert
alertemail setting
alertmail
anomaly
antiphish
antivirus exempt-list
antivirus profile
antivirus quarantine
antivirus settings
aoc-list
api-gateway
api-gateway6
application
application classification
application classification-rule
application classification-scope
application classification-settings
application custom
application group
application list
application name
application rule-settings
application unsanctioned-apps
area
assertion-attributes
attribute
attribute-filter
auth
auth-param
auth-ports
authentication rule
authentication scheme
authentication setting
authentication-rule
auto-attendant
auto-switch
automation
automation setting
aws vpce
azure migration
azure vwan-ingress-public-IPs
azure vwan-slb
backhaul
binding-entry
body-item
bookmark-group
bookmarks
casb attribute-match
casb profile
casb saas-application
casb user-activity
cellular
cert-extension
certificate ca
certificate crl
certificate hsm-local
certificate local
certificate remote
chat
cifs
classifier
client-options
cluster-peer
collectors
columns
command-list
community
compartment-list
components
conditional-advertise
conditional-advertise6
congestion-handling-mode
constraint
content-disarm
content-id
content-length
control-options
controller-report
coordinates
cos-queue
crl-verification
custom-command
custom-control
custom-field-name
custom-message
custom-patterns
custom-service
custom-signature
custom-tlvs
data
data-plan
default-network-services
deny-mac-list
dh-group-1
dh-group-14
dh-group-15
dh-group-16
dh-group-17
dh-group-18
dh-group-19
dh-group-2
dh-group-20
dh-group-21
dh-group-27
dh-group-28
dh-group-29
dh-group-30
dh-group-31
dh-group-32
dh-group-5
dhcp-snoop-option82-override
dhcp-snooping-server-list
dhcp-snooping-static-client
dhcp6-iapd-list
dialplan-quick-setup
diameter-filter profile
disable-entry
distance
distribute-list
dlp data-type
dlp dictionary
dlp exact-data-match
dlp filepattern
dlp fp-doc-source
dlp label
dlp profile
dlp sensitivity
dlp sensor
dlp settings
dns
dns-entry
dns-translation
dnsfilter domain-filter
dnsfilter profile
domain-filter
dos-options
dot
downlinks
dpdk cpus
dpdk global
dscp-except
dscp-range
dst-peer
dsw-dts-profile
dsw-queue-dts-profile
duplication
eap-method
ech-outer-sni
egress-queues
elin-number
emailfilter block-allow-list
emailfilter bword
emailfilter dnsbl
emailfilter fortishield
emailfilter iptrust
emailfilter mheader
emailfilter options
emailfilter profile
endpoint-control fctems
endpoint-control fctems-override
endpoint-control settings
entries
entry
esl-ses-dongle
ethernet-oam cfm
ethernet-type
exception
exclude
exclude-range
exclusion-filters
exempt-ip
exemption
extension-controller dataplan
extension-controller extender
extension-controller extender-profile
extension-controller extender-vap
extension-controller fortigate
extension-controller fortigate-profile
extension-ring-group
extension-user
external-account-list
external-ip
extra-server
fabric-connector
fabric-datasource-exemption
fabric-policy
fields
file-filter profile
filter-list
filters
firewall DoS-policy
firewall DoS-policy6
firewall access-proxy
firewall access-proxy-ssh-client-cert
firewall access-proxy-virtual-host
firewall access-proxy6
firewall acl
firewall acl6
firewall address
firewall address6
firewall address6-template
firewall addrgrp
firewall addrgrp6
firewall auth-portal
firewall central-snat-map
firewall city
firewall country
firewall custom-tag
firewall decrypted-traffic-mirror
firewall dnstranslation
firewall global
firewall identity-based-route
firewall interface-policy
firewall interface-policy6
firewall internet-service
firewall internet-service-addition
firewall internet-service-append
firewall internet-service-botnet
firewall internet-service-custom
firewall internet-service-custom-group
firewall internet-service-definition
firewall internet-service-extension
firewall internet-service-fortiguard
firewall internet-service-group
firewall internet-service-ipbl-reason
firewall internet-service-ipbl-vendor
firewall internet-service-list
firewall internet-service-name
firewall internet-service-owner
firewall internet-service-reputation
firewall internet-service-sld
firewall internet-service-subapp
firewall ip-translation
firewall ipmacbinding setting
firewall ipmacbinding table
firewall ippool
firewall ippool6
firewall ipv6-eh-filter
firewall ldb-monitor
firewall local-in-policy
firewall local-in-policy6
firewall multicast-address
firewall multicast-address6
firewall multicast-policy
firewall multicast-policy6
firewall network-service-dynamic
firewall on-demand-sniffer
firewall policy
firewall profile-group
firewall profile-protocol-options
firewall proxy-address
firewall proxy-address6
firewall proxy-addrgrp
firewall proxy-addrgrp6
firewall proxy-policy
firewall region
firewall schedule group
firewall schedule onetime
firewall schedule recurring
firewall security-policy
firewall service category
firewall service custom
firewall service group
firewall shaper per-ip-shaper
firewall shaper traffic-shaper
firewall shaping-policy
firewall shaping-profile
firewall sniffer
firewall ssh host-key
firewall ssh local-ca
firewall ssh local-key
firewall ssh setting
firewall ssl setting
firewall ssl-server
firewall ssl-ssh-profile
firewall traffic-class
firewall ttl-policy
firewall vendor-mac
firewall vip
firewall vip6
firewall vipgrp
firewall vipgrp6
firewall wildcard-fqdn custom
firewall wildcard-fqdn group
flows
footer
footer-item
form-data
fortiguard-wf
forwarding-rule
fp-anomaly
free-style
friendly-name
ftgd-dns
ftgd-image-classification
ftgd-wf
ftp
ftp-proxy explicit
ftps
fw-policy-violations
fwgrp-permission
gcp-project-list
geolocation
gmail
groups
gslb-public-ips
guest
guest-voice-signaling
gui-notifications event-alerts
gui-notifications settings
ha-mgmt-interfaces
header
header-group
header-item
header-length
headers
health-check
host
hostname
hosts
hosts6
hpe
http
http-headers
https
icap
icap local-server
icap profile
icap server
icap server-group
icap-headers
icap-service
icon-list
igmp
igmp-snooping
image-gen
imap
imaps
input-attributes
inspection-entries
inter-controller-peer
interface
ip
ip-protocol
ip-range
ip-reassembly
ip-service
ip-source-guard
ip6-delegated-prefix-list
ip6-dnssl-list
ip6-extra-addr
ip6-prefix-list
ip6-range
ip6-rdnss-list
ip6-route-list
ips
ips custom
ips decoder
ips global
ips rule
ips rule-settings
ips sensor
ips settings
ips view-map
ipsec-keys
ipv4-exclude-range
ipv6
ipv6-exclude-range
isf-np-queues
isis-interface
isis-net
join-group
key
key-action
keys
known-ha-members
l2tp-client-settings
lan
lan-extension
landing-page
layer3-ipv4-rules
layer3-ipv6-rules
lbs
leak-target
level
line-length
link-group
list
list-models
llm profile
llm proxy
llm server
log azure-security-center filter
log azure-security-center setting
log azure-security-center2 filter
log azure-security-center2 setting
log custom-field
log custom-format
log disk filter
log disk setting
log eventfilter
log fortianalyzer filter
log fortianalyzer override-filter
log fortianalyzer override-setting
log fortianalyzer setting
log fortianalyzer-cloud filter
log fortianalyzer-cloud override-filter
log fortianalyzer-cloud override-setting
log fortianalyzer-cloud setting
log fortianalyzer2 filter
log fortianalyzer2 override-filter
log fortianalyzer2 override-setting
log fortianalyzer2 setting
log fortianalyzer3 filter
log fortianalyzer3 override-filter
log fortianalyzer3 override-setting
log fortianalyzer3 setting
log fortiguard filter
log fortiguard override-filter
log fortiguard override-setting
log fortiguard setting
log gui-display
log memory filter
log memory global-setting
log memory setting
log null-device filter
log null-device setting
log setting
log syslogd filter
log syslogd override-filter
log syslogd override-setting
log syslogd setting
log syslogd2 filter
log syslogd2 override-filter
log syslogd2 override-setting
log syslogd2 setting
log syslogd3 filter
log syslogd3 override-filter
log syslogd3 override-setting
log syslogd3 setting
log syslogd4 filter
log syslogd4 override-filter
log syslogd4 override-setting
log syslogd4 setting
log tacacs+accounting filter
log tacacs+accounting setting
log tacacs+accounting2 filter
log tacacs+accounting2 setting
log tacacs+accounting3 filter
log tacacs+accounting3 setting
log threat-weight
log webtrends filter
log webtrends setting
log-templates
loggrp-permission
macs
mail
mail-signature
main-class
main-class 100000000
main-class 110000000
main-class 20000000
main-class 30000000
main-class 40000000
main-class 50000000
main-class 60000000
main-class 70000000
main-class 80000000
main-class 90000000
malformed
malware
map
mapi
mappings
mask
match
match-entries
max-cookie
max-header-line
max-range-segment
max-url-param
mcc-mnc-list
md5-keys
med-location-service
med-network-policy
members
metadata
method
method-policy
mir-act
mirror
mirroring-filter
modem1
modem2
monitor-prefix
monitoring np6-ipsec-engine
monitoring npu-hpe
mpsk-group
mpsk-key
msn-hotmail
msrp
multihop-template
nac-ports
nac-quar
nai-list
neighbor
neighbor-group
neighbor-range
neighbor-range6
netgrp-permission
network
network6
nic
nntp
node-list
np-queues
npu-tcam
nsxt service-chain
nsxt setting
ntpserver
objects
oci-region-list
ocr
offending-ssid
offset-list
oi-list
operations
option
options
ospf-interface
ospf6-interface
other-webmails
output-attributes
overlays
override
pac-policy
page
param-length
parameter
parameters
pbx-location
permanent-security-rules
phy-setting
pim-sm-global
pim-sm-global-vrf
plan-info
platform
policy
policy-list
pool
pool6
pools
pop3
pop3s
port
port-cpu-map
port-npu-map
port-path-option
port-range
portal-message-overrides
ports
ppid-filters
prefix-range
pri-act
priority-protocol
profile
proxy-arp
quic
quota
radio-1
radio-2
radio-3
radio-4
range
realservers
receiver
redistribute
redistribute bgp
redistribute connected
redistribute isis
redistribute ospf
redistribute rip
redistribute static
redistribute6
redistribute6 bgp
redistribute6 connected
redistribute6 isis
redistribute6 ospf
redistribute6 rip
redistribute6 static
remote-log
report layout
report setting
reserved-address
respmod-forward-rules
risk
route
route-offload-router
route-table
router access-list
router access-list6
router aspath-list
router auth-path
router bfd
router bfd6
router bgp
router community-list
router extcommunity-list
router isis
router key-chain
router largecommunity-list
router multicast
router multicast-flow
router multicast6
router multicast6-flow
router ospf
router ospf6
router policy
router policy6
router prefix-list
router prefix-list6
router rip
router ripng
router route-map
router setting
router static
router static6
router vrf
router-static
router-vrf
rp-address
rpki-server
rule
rule fmwp
rule iotd
rule otdt
rule otvp
rules
saas-application
sact
sccp
scheduler
sctp-filter profile
secfabgrp-permission
secondaryip
server-interface
server-keytab
server-list
service
service-description
service-index
service-providers
session-sync-filter
shaping-entries
shared-objects
shell-commands
signature
sim-switch
sip
skip-entries
sla
sms-notification
smtp
smtps
snmp-community
snmp-sysinfo
snmp-trap-threshold
snmp-user
softphone
sound-file
spam
split-port-mode
split-tunneling-acl
src-peer
ssh
ssh-filter profile
ssl
ssl-cipher-suites
ssl-exempt
ssl-server
ssl-server-cipher-suites
sslvpn
static-mac
storm-control
stp-instance
stp-settings
streaming-video
subnet-segment
summary-address
summary-address6
sw-eh-hash
sw-tr-hash
switch-binding
switch-controller 802-1X-settings
switch-controller acl group
switch-controller acl ingress
switch-controller auto-config custom
switch-controller auto-config default
switch-controller auto-config policy
switch-controller custom-command
switch-controller dsl policy
switch-controller dynamic-port-policy
switch-controller flow-tracking
switch-controller fortilink-settings
switch-controller global
switch-controller igmp-snooping
switch-controller igmp-snooping-static-group
switch-controller initial-config template
switch-controller initial-config vlans
switch-controller ip-source-guard-log
switch-controller lldp-profile
switch-controller lldp-settings
switch-controller location
switch-controller mac-policy
switch-controller managed-switch
switch-controller network-monitor-settings
switch-controller ptp interface-policy
switch-controller ptp profile
switch-controller qos dot1p-map
switch-controller qos ip-dscp-map
switch-controller qos qos-policy
switch-controller qos queue-policy
switch-controller quarantine
switch-controller remote-log
switch-controller security-policy 802-1X
switch-controller security-policy admin
switch-controller security-policy local-access
switch-controller sflow
switch-controller snmp-community
switch-controller snmp-sysinfo
switch-controller snmp-trap-threshold
switch-controller snmp-user
switch-controller storm-control
switch-controller storm-control-policy
switch-controller stp-instance
switch-controller stp-settings
switch-controller switch-group
switch-controller switch-interface-tag
switch-controller switch-log
switch-controller switch-profile
switch-controller system
switch-controller traffic-policy
switch-controller traffic-sniffer
switch-controller virtual-port-pool
switch-controller vlan-policy
switch-log
sysgrp-permission
system 3g-modem custom
system 5g-modem
system accprofile
system acme
system admin
system affinity-interrupt
system affinity-packet-redistribution
system alarm
system alias
system api-user
system app
system arp-table
system auto-install
system auto-scale
system auto-script
system automation-action
system automation-condition
system automation-destination
system automation-stitch
system automation-trigger
system autoupdate schedule
system bypass
system cellular-data-plan
system cellular-modem
system central-management
system cloud-service
system console
system csf
system custom-language
system cwmp
system ddns
system dedicated-mgmt
system device-monitor-maclist
system device-status-monitor
system device-upgrade
system device-upgrade-exemptions
system dhcp server
system dhcp template
system dhcp6 server
system digital-io
system dnp3-proxy
system dns
system dns-database
system dns-server
system dns64
system dscp-based-priority
system elbc
system email-server
system evpn
system external-resource
system fabric-vpn
system federated-upgrade
system fips-cc
system fortidata
system fortiguard
system fortimq
system fortindr
system fortisandbox
system fsso-polling
system ftm-push
system geneve
system geoip-override
system global
system gre-tunnel
system ha
system ha-monitor
system health-check-fortiguard
system icond
system ike
system interface
system ipam
system ipip-tunnel
system ips
system ips-urlfilter-dns
system ips-urlfilter-dns6
system ipsec-aggregate
system ipv6-neighbor-cache
system ipv6-tunnel
system iscsi
system isf-queue-profile
system link-monitor
system link-sync-group
system lldp network-policy
system lte-modem
system mac-address-table
system management-tunnel
system mobile-tunnel
system modem
system mqtt-broker
system mqtt-client
system nd-proxy
system netflow
system network-visibility
system ngfw-settings
system np6
system np6xlite
system npu
system npu-post
system npu-setting prp
system npu-vlink
system ntp
system object-tagging
system openid-connect
system password-policy
system password-policy-guest-admin
system pcp-server
system physical-switch
system pppoe-interface
system probe-response
system proxy-arp
system ptp
system replacemsg admin
system replacemsg admin post_admin-disclaimer-text
system replacemsg admin pre_admin-disclaimer-text
system replacemsg alertmail
system replacemsg alertmail alertmail-block
system replacemsg alertmail alertmail-crit-event
system replacemsg alertmail alertmail-disk-full
system replacemsg alertmail alertmail-nids-event
system replacemsg alertmail alertmail-virus
system replacemsg auth
system replacemsg auth auth-block-notification-page
system replacemsg auth auth-cert-passwd-page
system replacemsg auth auth-challenge-page
system replacemsg auth auth-disclaimer-page-1
system replacemsg auth auth-disclaimer-page-2
system replacemsg auth auth-disclaimer-page-3
system replacemsg auth auth-email-failed-page
system replacemsg auth auth-email-harvesting-page
system replacemsg auth auth-email-token-page
system replacemsg auth auth-fortitoken-page
system replacemsg auth auth-guest-email-page
system replacemsg auth auth-guest-print-page
system replacemsg auth auth-keepalive-page
system replacemsg auth auth-login-failed-page
system replacemsg auth auth-login-page
system replacemsg auth auth-next-fortitoken-page
system replacemsg auth auth-password-page
system replacemsg auth auth-portal-page
system replacemsg auth auth-proxy-reject-page
system replacemsg auth auth-qtn-reject-page
system replacemsg auth auth-quarantine-page
system replacemsg auth auth-reject-page
system replacemsg auth auth-saml-page
system replacemsg auth auth-sms-token-page
system replacemsg auth auth-success-msg
system replacemsg auth auth-success-page
system replacemsg auth auth-token-login-failed-page
system replacemsg auth auth-token-login-page
system replacemsg automation
system replacemsg automation automation-email
system replacemsg custom-message
system replacemsg fortiguard-wf
system replacemsg fortiguard-wf ftgd-block
system replacemsg fortiguard-wf ftgd-ovrd
system replacemsg fortiguard-wf ftgd-quota
system replacemsg fortiguard-wf ftgd-warning
system replacemsg ftp
system replacemsg ftp ftp-explicit-banner
system replacemsg http
system replacemsg http http-antiphish-block
system replacemsg http http-contenttypeblock
system replacemsg http https-blocklisted-cert-block
system replacemsg http https-clt-blocklist-block
system replacemsg http https-ech-block
system replacemsg http https-invalid-cert-block
system replacemsg http https-untrusted-cert-block
system replacemsg http infcache-block
system replacemsg http switching-protocols-block
system replacemsg http url-block
system replacemsg http urlfilter-err
system replacemsg http videofilter-block
system replacemsg http videofilter-block-text
system replacemsg icap
system replacemsg icap icap-req-resp
system replacemsg mail
system replacemsg mail partial
system replacemsg nac-quar
system replacemsg nac-quar nac-quar-admin
system replacemsg nac-quar nac-quar-app
system replacemsg nac-quar nac-quar-dlp
system replacemsg nac-quar nac-quar-dos
system replacemsg nac-quar nac-quar-ips
system replacemsg nac-quar nac-quar-virus
system replacemsg spam
system replacemsg spam ipblocklist
system replacemsg spam reversedns
system replacemsg spam smtp-spam-ase
system replacemsg spam smtp-spam-dnsbl
system replacemsg spam smtp-spam-emailblock-from
system replacemsg spam smtp-spam-emailblock-subject
system replacemsg spam smtp-spam-emailblock-to
system replacemsg spam smtp-spam-feip
system replacemsg spam smtp-spam-helo
system replacemsg spam smtp-spam-mimeheader
system replacemsg spam submit
system replacemsg sslvpn
system replacemsg sslvpn sslvpn-header
system replacemsg sslvpn sslvpn-limit
system replacemsg sslvpn sslvpn-login
system replacemsg traffic-quota
system replacemsg traffic-quota per-ip-shaper-block
system replacemsg utm
system replacemsg utm appblk-html
system replacemsg utm archive-block-html
system replacemsg utm archive-block-text
system replacemsg utm banned-word-html
system replacemsg utm banned-word-text
system replacemsg utm block-html
system replacemsg utm block-text
system replacemsg utm client-file-size-html
system replacemsg utm client-virus-html
system replacemsg utm decompress-limit-text
system replacemsg utm dlp-html
system replacemsg utm dlp-subject-text
system replacemsg utm dlp-text
system replacemsg utm ems-threat-feed-html
system replacemsg utm ems-threat-feed-text
system replacemsg utm exe-text
system replacemsg utm external-blocklist-html
system replacemsg utm external-blocklist-text
system replacemsg utm file-av-fail-text
system replacemsg utm file-filter-html
system replacemsg utm file-filter-text
system replacemsg utm file-filter-warn-html
system replacemsg utm file-size-html
system replacemsg utm file-size-text
system replacemsg utm fortidata-query-error-html
system replacemsg utm fortidata-query-error-text
system replacemsg utm icap-block-text
system replacemsg utm icap-error-text
system replacemsg utm icap-http-error
system replacemsg utm imagefilter-block-html
system replacemsg utm imagefilter-error-html
system replacemsg utm inline-scan-error-html
system replacemsg utm inline-scan-error-text
system replacemsg utm inline-scan-timeout-html
system replacemsg utm inline-scan-timeout-text
system replacemsg utm internal-error-text
system replacemsg utm ipsblk-html
system replacemsg utm ipsfail-html
system replacemsg utm malware-stream-html
system replacemsg utm malware-stream-text
system replacemsg utm outbreak-prevention-er-html
system replacemsg utm outbreak-prevention-er-text
system replacemsg utm outbreak-prevention-html
system replacemsg utm outbreak-prevention-text
system replacemsg utm outbreak-prevention-to-html
system replacemsg utm outbreak-prevention-to-text
system replacemsg utm transfer-av-fail-text
system replacemsg utm transfer-size-text
system replacemsg utm virpatchblk-html
system replacemsg utm virus-html
system replacemsg utm virus-text
system replacemsg utm waf-html
system replacemsg webproxy
system replacemsg webproxy auth-challenge
system replacemsg webproxy auth-group-info-fail
system replacemsg webproxy auth-ip-blackout
system replacemsg webproxy auth-login-fail
system replacemsg webproxy auth-logout
system replacemsg webproxy auth-method-unsupported
system replacemsg webproxy auth-oidc-landing-page
system replacemsg webproxy auth-proxy-login-page
system replacemsg webproxy casb-block
system replacemsg webproxy deny
system replacemsg webproxy http-err
system replacemsg webproxy swp-empty-cert
system replacemsg webproxy swp-invalid-cert
system replacemsg webproxy swp-manageable-empty-cert
system replacemsg webproxy user-limit
system replacemsg webproxy ztna-auth-challenge
system replacemsg webproxy ztna-auth-fail
system replacemsg webproxy ztna-cant-find-real-srv
system replacemsg webproxy ztna-client-cert-revoked
system replacemsg webproxy ztna-conn-dns-err
system replacemsg webproxy ztna-conn-err
system replacemsg webproxy ztna-denied-by-matched-tags
system replacemsg webproxy ztna-denied-no-matched-tags
system replacemsg webproxy ztna-dev-is-offline
system replacemsg webproxy ztna-dev-is-unmanageable
system replacemsg webproxy ztna-empty-cert
system replacemsg webproxy ztna-fqdn-dns-failed
system replacemsg webproxy ztna-invalid-cert
system replacemsg webproxy ztna-manageable-empty-cert
system replacemsg webproxy ztna-matched-deny-policy
system replacemsg webproxy ztna-no-api-gwy-matched
system replacemsg webproxy ztna-no-dev-info
system replacemsg webproxy ztna-no-policy-matched
system replacemsg webproxy ztna-ssl-bookmark-failed
system replacemsg-group
system replacemsg-image
system resource-limits
system saml
system sdn-connector
system sdn-proxy
system sdn-vpn
system sdwan
system security-rating controls
system security-rating settings
system serial-port
system session-helper
system session-ttl
system settings
system sflow
system sit-tunnel
system smc-ntp
system sms-server
system snmp community
system snmp mib-view
system snmp rmon-stat
system snmp sysinfo
system snmp user
system sov-sase
system speed-test-schedule
system speed-test-server
system speed-test-setting
system ssh-config
system sso-admin
system sso-forticloud-admin
system sso-fortigate-cloud-admin
system standalone-cluster
system storage
system stp
system switch-interface
system theme
system timezone
system tos-based-priority
system vdom
system vdom-dns
system vdom-exception
system vdom-link
system vdom-netflow
system vdom-property
system vdom-radius-server
system vdom-sflow
system vin-alarm
system virtual-switch
system virtual-wire-pair
system vne-interface
system vpce
system vxlan
system wccp
system wireless ap-status
system wireless settings
system zone
system-dhcp-server
system-interface
tact
tagging
target-ip
target-mac
target-port
targets
tcp
telemetry-controller agent
telemetry-controller agent-profile
telemetry-controller application custom
telemetry-controller application predefine
telemetry-controller global
telemetry-controller profile
temporary-security-rules
tenant-extraction
tenant-session-extraction
tls-active-probe
topic-list
tos
traffic-quota
traffic-split-services
trunk-sip-peer
trusted-list
trusthost
unicast-peers
url-access
url-param-length
url-route
user
user adgrp
user certificate
user domain-controller
user exchange
user external-identity-provider
user fortitoken
user fsso
user fsso-polling
user group
user krb-keytab
user ldap
user local
user nac-policy
user oidc
user password-policy
user peer
user peergrp
user pop3
user quarantine
user radius
user saml
user scim
user security-exempt-list
user setting
user tacacs+
utm
utmgrp-permission
value-list
values
vcluster
version
video-conferencing
video-signaling
videofilter keyword
videofilter profile
videofilter youtube-key
virtual-link
virtual-patch profile
vlan
vlan-name
vlan-pool
vlans
voice
voice-controller managed-voice
voice-controller prompt-language
voice-controller voice-profile
voice-signaling
voip profile
vpn certificate ca
vpn certificate crl
vpn certificate hsm-local
vpn certificate local
vpn certificate ocsp-server
vpn certificate remote
vpn certificate setting
vpn ipsec concentrator
vpn ipsec fec
vpn ipsec manualkey
vpn ipsec manualkey-interface
vpn ipsec phase1
vpn ipsec phase1-interface
vpn ipsec phase2
vpn ipsec phase2-interface
vpn kmip-server
vpn l2tp
vpn pptp
vpn qkd
vpn ssl settings
vpn ssl web portal
vpn ssl web realm
vpn ssl web user-bookmark
vpn ssl web user-group-bookmark
vrf
vrf6
vrrp
vrrp6
waf main-class
waf profile
waf signature
waf sub-class
wan-extension
wanopt auth-group
wanopt cache-service
wanopt content-delivery-network-rule
wanopt peer
wanopt profile
wanopt remote-storage
wanopt settings
wanopt webcache
web
web-proxy debug-url
web-proxy explicit
web-proxy fast-fallback
web-proxy forward-server
web-proxy forward-server-group
web-proxy global
web-proxy isolator-server
web-proxy profile
web-proxy url-match
web-proxy wisp
webfilter content
webfilter content-header
webfilter fortiguard
webfilter fortiguard-image-tags
webfilter ftgd-local-cat
webfilter ftgd-local-rating
webfilter ftgd-local-risk
webfilter ftgd-risk-level
webfilter ips-urlfilter-cache-setting
webfilter ips-urlfilter-setting
webfilter ips-urlfilter-setting6
webfilter override
webfilter profile
webfilter search-engine
webfilter urlfilter
webproxy
websocket
wifi
wifi-mac-list
wifi-networks
wireless-controller access-control-list
wireless-controller ap-status
wireless-controller apcfg-profile
wireless-controller arrp-profile
wireless-controller ble-profile
wireless-controller bonjour-profile
wireless-controller global
wireless-controller hotspot20 anqp-3gpp-cellular
wireless-controller hotspot20 anqp-ip-address-type
wireless-controller hotspot20 anqp-nai-realm
wireless-controller hotspot20 anqp-network-auth-type
wireless-controller hotspot20 anqp-roaming-consortium
wireless-controller hotspot20 anqp-venue-name
wireless-controller hotspot20 anqp-venue-url
wireless-controller hotspot20 h2qp-advice-of-charge
wireless-controller hotspot20 h2qp-conn-capability
wireless-controller hotspot20 h2qp-operator-name
wireless-controller hotspot20 h2qp-osu-provider
wireless-controller hotspot20 h2qp-osu-provider-nai
wireless-controller hotspot20 h2qp-terms-and-conditions
wireless-controller hotspot20 h2qp-wan-metric
wireless-controller hotspot20 hs-profile
wireless-controller hotspot20 icon
wireless-controller hotspot20 qos-map
wireless-controller inter-controller
wireless-controller log
wireless-controller lw-profile
wireless-controller mpsk-profile
wireless-controller nac-profile
wireless-controller qos-profile
wireless-controller region
wireless-controller setting
wireless-controller snmp
wireless-controller ssid-policy
wireless-controller syslog-profile
wireless-controller timers
wireless-controller vap
wireless-controller vap-group
wireless-controller wag-profile
wireless-controller wids-profile
wireless-controller wtp
wireless-controller wtp-group
wireless-controller wtp-profile
word
yahoo-mail
zone
ztna connector-edge
ztna destination
ztna reverse-connector
ztna service-connector
ztna traffic-forward-proxy
ztna web-portal
ztna web-portal-bookmark
ztna web-proxy
""".splitlines()[1:])
# These names with a space are used only inside other tables in both inventories.
_TABLE_NAMESPACES = frozenset(name.split(" ", 1)[0] for name in _TABLE_NAMES if " " in name) - {
    "main-class", "redistribute", "redistribute6",
}
