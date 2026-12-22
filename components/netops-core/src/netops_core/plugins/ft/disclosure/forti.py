"""FortiOS and FortiADC: the 1.0.17 field policies applied to the values of the standard text.

The standard text of a FortiOS or FortiADC configuration read has the shape the 1.0.17 redactor emitted:
``config``/``edit``/``next``/``end`` lines, indented ``set``/``unset`` lines and one record per line (a value
word is bare or a JSON string, so a multi-line value stays on its line).  The grammar follows the configuration
context and decides every value as the 1.0.17 policy of the firmware did:

* a field outside the public fields of its context: the value becomes ``<UNVERIFIED:unclassified-field>``;
* a field of a free or embedded format (``unverified_fields``, an opaque section, an HTTP header value that is not
  one ``Name: value`` header): ``<UNVERIFIED:unsupported-format>``; an empty value stays;
* the embedded script of ``system auto-script`` and ``system automation-action`` (FortiOS): visible when every
  line of it is a configuration line this grammar keeps unchanged or one of the operational reads 1.0.17
  accepted in a script, else ``<UNVERIFIED:unsupported-format>``;
* an ``edit`` name in a section without public names becomes ``edit <UNVERIFIED:unclassified-field>``, the name
  of ``config rule iotd`` likewise;
* a FortiOS backup (kind ``backup``, or ``origin`` ``backup`` in the record metadata) hides the free-form labels
  (alias, comment(s), description, contact-info and the SNMP and wireless location) with the unclassified marker;
* a value that is only a placeholder of the standard redaction (a masked secret, also after ``ENC``) stays; a
  value that holds a placeholder among other text, and a secret field whose value is neither a placeholder nor
  empty, are hidden with the unclassified marker.

The tables are the current field policies (``tables.forti``): ``802.1-tlvs`` and ``802.3-tlvs`` are public
(the 1.0.17 policies listed the nonexistent field ``802`` instead) and ``activation-code`` is a secret field.

Policy selection: FortiOS uses the policy of the firmware the record names (``meta["firmware"]``: model, version
and build as a sequence or a mapping) by the 1.0.17 rule: the tested version, else the nearest policy of the same
major.minor, else the nearest lower version, else the nearest version.  FortiADC has one policy.  A missing
firmware, one that does not name a product of the platform or one that is not well formed refuses the stream, as
does a line outside the configuration syntax or an unbalanced block: the 1.0.17 redactor withheld such a read.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import json
import re
from typing import Any, Mapping, Sequence

from netops_core.platforms import PRODUCT_HARDWARE

from netops_core.disclosure.strict_markers import MarkerRegistry
from netops_core.disclosure_strict import markers
from netops_core.disclosure_strict.grammars.indented import _Refused
from netops_core.disclosure.strict_projection import COVERAGE_NONE, Decision, Refusal, hide, keep, values
from .tables.forti import TABLES as POLICY_TABLES

from netops_core.disclosure_strict.markers import FORTI_EDIT as EDIT, REGISTRY as _all

REGISTRY = MarkerRegistry(
    {"forti": _all.family_markers["forti"]},
    {platform: _all.families[platform] for platform in ("fortios", "fortiadc")},
    v1_lines={"forti": _all.v1_lines["forti"]},
    value_prefixes=("edit ",),
)

UNCLASSIFIED = markers.FORTI_UNCLASSIFIED
UNSUPPORTED = markers.FORTI_UNSUPPORTED
KINDS = frozenset({"config", "backup"})
REFUSED_FIRMWARE = "firmware-unverified"
REFUSED_SYNTAX = "unparsed-line"
REFUSED_INCOMPLETE = "stream-incomplete"

_HTTP_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_SNMP_COMMUNITY = (
    (("system snmp community",), "name"),
    (("switch-controller snmp-community",), "name"),
    (("switch-controller managed-switch", "snmp-community"), "name"),
    (("wireless-controller snmp", "community"), "name"),
    (("system health-check",), "community"),
)

# Rules of the 1.0.17 redactor that its JSON policies do not hold (configuration.py, config_fortios.py and
# config_fortiadc.py of 1.0.17); they are part of the tables of the grammar and so of the strict_layer id.
RULES: dict[str, dict[str, Any]] = {
    "fortios": {
        "products": tuple(PRODUCT_HARDWARE["fortios"]),
        "model": r"(?:FortiGate|FortiWiFi)-[A-Za-z0-9_.+-]+",
        "model_length": 64,
        "version": r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}",
        "build": r"[0-9]{4,6}",
        "snmp_community": _SNMP_COMMUNITY,
        "wrappers": ("global", "vdom"),
        "script_sections": ("system auto-script", "system automation-action"),
        "script_field": "script",
        "script_depth": 2,
        "iotd_section": "rule iotd",
        # Operational commands a FortiOS script may hold besides configuration, as _operational_cli of 1.0.17.
        "operational": {
            "fixed": (("get", "system", "status"), ("get", "system", "performance", "status"), ("get", "system", "arp"),
                      ("get", "system", "ha", "status"), ("diagnose", "sys", "session", "stat"),
                      ("diagnose", "sys", "session6", "stat"), ("diagnose", "sys", "vd", "list"),
                      ("diagnose", "sys", "cmdb", "info"), ("diagnose", "hardware", "sysinfo", "memory"),
                      ("diagnose", "hardware", "sysinfo", "slab"), ("fnsysctl", "date")),
            "counted": {"top": 3, "mpstat": 2, "top-mem": 1, "top-fd": 1},
            "profile": ("cpumask", "module", "report", "show", "start", "stop", "sysmap"),
            "shell": {"ps": (0, 0), "df": (0, 1), "du": (1, 4)},
            "number": r"[0-9]{1,10}",
            "process": r"[A-Za-z0-9_./+-]{1,128}",
            "shell_argument": r"[A-Za-z0-9_./+-]+|--?[A-Za-z0-9][A-Za-z0-9_-]*=[A-Za-z0-9_./+-]+",
            "shell_argument_length": 1024,
        },
        "header": r"#([a-z][a-z0-9_-]*)(?:[= :].*)?",
        "http_token": _HTTP_TOKEN,
    },
    "fortiadc": {
        "products": tuple(PRODUCT_HARDWARE["fortiadc"]),
        "snmp_community": _SNMP_COMMUNITY,
        "wrappers": ("global", "vdom"),
        "admin_fields": ((("system admin",), "access-profile"), (("system admin",), "accprofile-override")),
        "rights_section": ("system accprofile",),
        "edits": (("system admin",), ("system accprofile",), ("system vdom",)),
        "http_token": _HTTP_TOKEN,
    },
}

_HTTP_HEADER = re.compile("(" + _HTTP_TOKEN + "):([ \t]*)([^\r\n]*)")
_SET = re.compile(r"([ \t]*set ([^ \t]+) )(.*)")
_UNSET = re.compile(r"[ \t]*unset [^ \t]+")
_EDIT = re.compile(r"([ \t]*edit )(.+)")
_CONFIG = re.compile(r"([ \t]*config )(.+)")
_WORD = re.compile(r'"(?:[^"\\]|\\.)*"|[^\s"]+')
_HIDE = object()


@dataclass(frozen=True)
class _Policy:
    fields: frozenset
    edits: frozenset
    opaque: frozenset
    secret: frozenset
    unverified: frozenset
    inline: frozenset
    siblings: Mapping[tuple, tuple[str, str]]
    labels: frozenset  # FortiOS backups: free-form labels hidden as secrets by 1.0.17
    headers: frozenset
    scripts: frozenset  # contexts whose script field holds an embedded script

    def opaque_context(self, context: tuple) -> bool:
        return any(context[:len(prefix)] == prefix for prefix in self.opaque)


def _paths(items) -> frozenset:
    return frozenset(tuple(path) for path in items)


def _items(items) -> frozenset:
    return frozenset((tuple(path), field) for path, field in items)


def _prefixed(prefixes, group: frozenset, pairs: bool) -> frozenset:
    if pairs:
        return frozenset((prefix + path, field) for prefix in prefixes for path, field in group)
    return frozenset(prefix + path for prefix in prefixes for path in group)


@lru_cache(maxsize=8)
def _fortios_policy(version: str, backup: bool) -> _Policy:
    tables, rules = POLICY_TABLES["fortios"], RULES["fortios"]
    data = tables["policies"][version]
    prefixes = tuple(tuple(prefix) for prefix in tables["prefixes"])
    fields = _prefixed(prefixes, _items(data["fields"]), True)
    labels = frozenset()
    if backup:
        locations = _paths(tables["backup_location_paths"])
        labels = frozenset(
            (path, field) for path, field in fields
            if field in tables["backup_fields"]
            or (field == "location" and tuple(part for part in path if part not in rules["wrappers"]) in locations))
        fields -= labels
    return _Policy(
        fields=fields,
        edits=_prefixed(prefixes, _paths(data["edits"]), False) | _paths(tables["root_edits"]),
        opaque=_prefixed(prefixes, _paths(data["opaque"]), False),
        secret=_prefixed(prefixes, _items(data["secret_fields"]), True),
        unverified=_prefixed(prefixes, _items(data["unverified_fields"]), True),
        inline=_prefixed(prefixes, _items(data["inline_header_fields"]), True),
        siblings={prefix + tuple(path): (name, value) for prefix in prefixes
                  for path, name, value in tables["sibling_header_fields"]},
        labels=labels,
        headers=frozenset(tables["headers"]),
        scripts=frozenset(prefix + (section,) for prefix in prefixes for section in rules["script_sections"]),
    )


@lru_cache(maxsize=2)
def _fortiadc_policy() -> _Policy:
    tables, rules = POLICY_TABLES["fortiadc"], RULES["fortiadc"]
    data = tables["policies"][tables["supported_firmware"][1]]
    member = tuple(tables["schedule_member"])
    fields = (_items(data["fields"]) | _items(rules["admin_fields"])
              | {(tuple(rules["rights_section"]), right) for right in tables["admin_rights"]}
              | {(member, field) for field in tables["schedule_member_fields"]})
    return _Policy(
        fields=frozenset(fields),
        edits=_paths(data["edits"]) | _paths(rules["edits"]) | {member},
        opaque=_paths(data["opaque"]),
        secret=_items(data["secret_fields"]),
        unverified=_items(data["unverified_fields"]),
        inline=_items(data["inline_header_fields"]),
        siblings={tuple(path): (name, value) for path, name, value in tables["sibling_header_fields"]},
        labels=frozenset(),
        headers=frozenset(),
        scripts=frozenset(),
    )


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def fortios_policy_version(firmware: Sequence[str]) -> str:
    """The FortiOS policy version for (model, version, build), the 1.0.17 selection rule; ValueError for a
    firmware that is not a FortiOS product or not well formed."""
    rules, builds = RULES["fortios"], POLICY_TABLES["fortios"]["builds"]
    model, version, build = firmware
    if (not re.fullmatch(rules["model"], model) or len(model) > rules["model_length"]
            or not re.fullmatch(rules["version"], version) or not re.fullmatch(rules["build"], build)):
        raise ValueError("not a well-formed FortiOS firmware")
    if builds.get(version) == build:
        return version
    wanted = _version(version)
    tested = sorted(builds, key=_version)

    def distance(candidate):
        return tuple(abs(a - b) for a, b in zip(_version(candidate), wanted))

    same = [candidate for candidate in tested if _version(candidate)[:2] == wanted[:2]]
    if same:
        return min(same, key=lambda candidate: (distance(candidate), _version(candidate)))
    lower = [candidate for candidate in tested if _version(candidate) < wanted]
    if lower:
        return lower[-1]
    return min(tested, key=lambda candidate: (distance(candidate), _version(candidate)))


def _firmware(meta: Mapping[str, Any]) -> tuple[str, str, str] | None:
    value = meta.get("firmware")
    if value is None:
        return None
    if isinstance(value, Mapping):
        value = (value.get("model"), value.get("version"), value.get("build"))
    if (not isinstance(value, (list, tuple)) or len(value) != 3
            or not all(isinstance(part, str) for part in value)):
        raise ValueError("invalid firmware")
    return tuple(value)


def _words(rest: str) -> list[tuple[str, str]] | None:
    """(stored word, value) of each word of a stored value; None when the value is not in the stored form."""
    words, position = [], 0
    while True:
        match = _WORD.match(rest, position)
        if match is None:
            return None
        word = match.group(0)
        if word.startswith('"'):
            try:
                value = json.loads(word)
            except ValueError:
                return None
            if not isinstance(value, str):
                return None
        else:
            value = word
        words.append((word, value))
        position = match.end()
        if position == len(rest):
            return words
        if rest[position] != " ":
            return None
        position += 1


def _only_placeholders(words: list[tuple[str, str]]) -> bool:
    """True when the value is nothing but placeholders of the standard redaction (after an ENC prefix)."""
    stored = [word for word, _ in words]
    if len(stored) > 1 and stored[0] == "ENC":
        stored = stored[1:]
    return bool(stored) and all(markers.is_placeholder_line(word) for word in stored)


def _hides(text: str, platform: str) -> bool:
    """True when text holds a placeholder or a marker: it is not content 1.0.17 verified."""
    return markers.contains_placeholder(text) or any(marker in text for marker in markers.markers(platform))


class _Walk:
    """One pass over the lines of a configuration text: a replacement per line (None: unchanged)."""

    def __init__(self, grammar: "FortiGrammar", policy: _Policy, depth: int):
        self.grammar, self.policy, self.depth = grammar, policy, depth
        self.rules = RULES[grammar.platform]
        self.configured = False
        self.operational = False

    def run(self, lines: Sequence[str]) -> list:
        out, stack, configs = [], [], []
        run_end, run_state = -1, None
        for number, line in enumerate(lines):
            stripped = line.strip()
            context = tuple(configs)
            found = _SET.fullmatch(line)
            if found or _UNSET.fullmatch(line):
                if not stack:
                    raise _Refused(REFUSED_SYNTAX)
                sibling = self.policy.siblings.get(context)
                if sibling and number > run_end:
                    run_end, run_state = self._sibling_run(lines, number, context, sibling)
                out.append(self._set(context, found, sibling, run_state) if found else None)
            elif stripped == "next":
                if not stack or stack[-1] != "edit":
                    raise _Refused(REFUSED_SYNTAX)
                stack.pop()
                out.append(None)
            elif stripped == "end":
                if not stack or stack[-1] != "config":
                    raise _Refused(REFUSED_SYNTAX)
                stack.pop()
                configs.pop()
                out.append(None)
            elif (found := _EDIT.fullmatch(line)) and stripped.startswith("edit "):
                if not stack or stack[-1] != "config":
                    raise _Refused(REFUSED_SYNTAX)
                stack.append("edit")
                out.append(self._name(found.group(1), found.group(2), context in self.policy.edits))
            elif (found := _CONFIG.fullmatch(line)) and stripped.startswith("config "):
                words = found.group(2).rstrip().split(" ")
                if not all(words) or markers.contains_placeholder(found.group(2)):
                    raise _Refused(REFUSED_SYNTAX)
                self.configured = True
                iotd = self.rules.get("iotd_section", "").split(" ")
                if words[:2] == iotd and len(words) > 2:
                    if len(words) != 3:
                        raise _Refused(REFUSED_SYNTAX)
                    stack.append("config")
                    configs.append(" ".join(iotd))
                    out.append(self._name(found.group(1) + " ".join(iotd) + " ", words[2],
                                          tuple(configs) in self.policy.edits))
                else:
                    stack.append("config")
                    configs.append(" ".join(words))
                    out.append(None)
            elif stripped.startswith("#"):
                header = re.fullmatch(self.rules.get("header", "(?!)"), stripped)
                visible = header is not None and header.group(1) in self.policy.headers
                placeholder = markers.contains_placeholder(stripped)
                out.append(None if visible and not placeholder or (placeholder and stripped.startswith("# ") and
                                                                   markers.is_placeholder_line(stripped[2:]))
                           else _HIDE)
            elif not stripped or markers.is_hidden_line(self.grammar.platform, line):
                out.append(None)
            elif self.depth and not stack and self._operational(stripped):
                self.operational = True
                out.append(None)
            else:
                raise _Refused(REFUSED_SYNTAX)
        if stack:
            raise _Refused(REFUSED_INCOMPLETE)
        return out

    def _name(self, prefix: str, name: str, public: bool) -> str | None:
        """An edit name (or the rule iotd name): visible in a section with public names, unless it is not a
        placeholder but holds one."""
        if not public:
            return prefix + UNCLASSIFIED
        words = _words(name.rstrip())
        if words is not None and _only_placeholders(words):
            return None
        if words is None or len(words) != 1 or markers.contains_placeholder(name):
            return prefix + UNCLASSIFIED
        return None

    def _secret(self, context: tuple, field: str) -> bool:
        if (context, field) in self.policy.secret:
            return True
        bare = context[1:] if context[:1] and context[0] in self.rules["wrappers"] else context
        return any(bare == tuple(path) and field == name for path, name in self.rules["snmp_community"])

    def _sibling_run(self, lines, start, context, sibling):
        """The set/unset lines from start that 1.0.17 buffered together for a header table (name and value
        fields of one entry): (last line of the run, (name count, value count, header name))."""
        name_field, value_field = sibling
        names = values_seen = 0
        name = None
        number = start
        while number < len(lines):
            line = lines[number]
            found = _SET.fullmatch(line)
            if not found and not _UNSET.fullmatch(line):
                break
            field = found.group(2) if found else line.split()[1]
            if field == name_field:
                names = min(2, names + 1)
                name = None
                if names == 1 and found and not self._secret(context, field):
                    words = _words(found.group(3))
                    if (words is not None and len(words) == 1 and not _hides(words[0][1], self.grammar.platform)
                            and re.fullmatch(self.rules["http_token"], words[0][1])):
                        name = words[0][1]
            elif field == value_field:
                values_seen = min(2, values_seen + 1)
            number += 1
        return number - 1, (names, values_seen, name)

    def _set(self, context, found, sibling, run_state) -> str | None:
        prefix, field, rest = found.groups()
        item = (context, field)
        policy = self.policy
        words = _words(rest)
        if words is None:
            return prefix + UNCLASSIFIED
        decoded = [value for _, value in words]
        if _only_placeholders(words):
            return None
        if (markers.contains_placeholder(rest) or item in policy.labels
                or (self._secret(context, field) and decoded != [""])):
            # The standard leaves a secret field empty only where it is no credential (the empty FortiToken
            # activation code that 1.0.17 published).
            return prefix + UNCLASSIFIED
        if decoded == [""]:
            empty = (item in policy.unverified or item in policy.inline or (sibling and field == sibling[1])
                     or (context in policy.scripts and field == self.rules.get("script_field"))
                     or self._secret(context, field))
            if empty:
                return None
        if context in policy.scripts and field == self.rules.get("script_field"):
            return None if self._script(decoded) else prefix + UNSUPPORTED
        if sibling and field == sibling[1]:
            names, seen, name = run_state
            header = name is not None and names == seen == 1 and len(decoded) == 1 and _header(name + ":" + decoded[0])
            return None if header else prefix + UNSUPPORTED
        if item in policy.inline:
            return None if len(decoded) == 1 and _header(decoded[0]) else prefix + UNSUPPORTED
        if item in policy.unverified or policy.opaque_context(context):
            return prefix + UNSUPPORTED
        if item not in policy.fields:
            return prefix + UNCLASSIFIED
        return None

    def _script(self, decoded: list[str]) -> bool:
        """1.0.17 published an embedded script only when its own redaction verified every line of it."""
        if len(decoded) != 1 or self.depth >= self.rules["script_depth"]:
            return False
        script = decoded[0]
        if _hides(script, self.grammar.platform):
            return False
        nested = _Walk(self.grammar, self.policy, self.depth + 1)
        lines = script.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        try:
            out = nested.run(lines)
        except _Refused:
            return False
        return (nested.configured or nested.operational) and all(item is None for item in out)

    def _operational(self, line: str) -> bool:
        """An operational command of a script that 1.0.17 published (its _operational_cli)."""
        rules = self.rules.get("operational")
        words = _words(line)
        if rules is None or not words:
            return False
        words = [value for _, value in words]
        fixed = [tuple(shape) for shape in rules["fixed"]]
        canonical = ("diagnose" if words[0] == "diag" else words[0], *words[1:])
        if words[0] == "get":
            matches = [shape for shape in fixed if shape[0] == "get" and len(shape) == len(words)
                       and all(word and literal.startswith(word) for word, literal in zip(words, shape))]
            if len(matches) == 1:
                canonical = matches[0]
        number = rules["number"]
        if canonical in fixed:
            return True
        if canonical[:2] == ("diagnose", "sys") and len(words) >= 3 and canonical[2] in rules["counted"]:
            return (len(words) <= 3 + rules["counted"][canonical[2]]
                    and all(re.fullmatch(number, word) for word in words[3:]))
        if canonical[:3] == ("diagnose", "sys", "profile") and len(words) == 4:
            return canonical[3] in rules["profile"]
        if canonical[:4] == ("diagnose", "sys", "process", "pidof") and len(words) == 5:
            return re.fullmatch(rules["process"], words[4]) is not None
        if (canonical[:2] == ("diagnose", "test") and len(words) == 5 and canonical[2] in ("application", "app")
                and canonical[3] == "hasync"):
            return re.fullmatch(number, words[4]) is not None
        if canonical[0] == "fnsysctl" and len(words) >= 2 and words[1] in rules["shell"]:
            low, high = rules["shell"][words[1]]
            return low <= len(words) - 2 <= high and all(
                len(word) <= rules["shell_argument_length"] and re.fullmatch(rules["shell_argument"], word)
                for word in words[2:])
        return False


def _header(text: str) -> bool:
    """One HTTP header ``Name: value``: the 1.0.17 redactor read nothing else in a header field."""
    return "\\" not in text and _HTTP_HEADER.fullmatch(text) is not None


class FortiGrammar:
    """The value grammar of one Forti platform (``fortios`` or ``fortiadc``)."""

    def __init__(self, platform: str):
        if platform not in RULES:
            raise ValueError("not a Forti platform: " + platform)
        self.platform = platform
        self.name = platform
        self.platforms = (platform,)
        self.kinds = KINDS
        self.tables = {"policy": POLICY_TABLES[platform], "rules": RULES[platform]}

    def firmware_coverage(self, firmware):
        report = {}
        if not firmware:
            report["strict_coverage"] = "unknown"
            report["strict_coverage_detail"] = "Coverage will be determined from the device firmware identity on read."
        else:
            version, _, build = firmware.partition(" build")
            # The report has a platform and build string. The policy checks the model family without selecting by model.
            model = "FortiGate-Unknown" if self.platform == "fortios" else "FortiADC-Unknown"
            try:
                self.policy({"firmware": (model, version, build)}, backup=False)
            except ValueError:
                report["strict_coverage"] = COVERAGE_NONE
                report["strict_coverage_detail"] = "The strict projection cannot verify this firmware identity."
        return report

    def policy(self, meta: Mapping[str, Any], backup: bool) -> _Policy:
        firmware = _firmware(meta)
        if firmware is None:
            raise ValueError("firmware identity missing")
        if self.platform == "fortiadc":
            if not firmware[0].startswith(RULES["fortiadc"]["products"]):
                raise ValueError("not a FortiADC product")
            return _fortiadc_policy()
        return _fortios_policy(fortios_policy_version(firmware), backup)

    def decide(self, lines: Sequence[str], kind: str, meta: Mapping[str, Any]) -> list[Decision] | Refusal:
        backup = kind == "backup" or meta.get("origin") == "backup"
        try:
            policy = self.policy(meta, backup)
        except ValueError:
            return Refusal(REFUSED_FIRMWARE)
        try:
            out = _Walk(self, policy, 0).run(lines)
        except _Refused as refused:
            return Refusal(refused.reason)
        decisions = []
        for number, (line, replacement) in enumerate(zip(lines, out)):
            if replacement is _HIDE:
                decisions.append(hide(number))
            elif replacement is not None:
                decisions.append(values(number, replacement))
            elif markers.contains_placeholder(line):
                decisions.append(values(number, line, "placeholder-value"))
            else:
                decisions.append(keep(number))
        return decisions


GRAMMARS = (FortiGrammar("fortios"), FortiGrammar("fortiadc"))
