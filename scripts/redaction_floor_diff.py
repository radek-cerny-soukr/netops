#!/usr/bin/env python3
"""Redaction analysis of the 1.0.8 floor over every output fixture (maintainer tool, no device).

Runs today's response redaction (Helper rules, the 1.0.8 floor `_redact_1_0_8`/`_proxy_1_0_8`, the proxy and
the product redaction) over each output fixture of Helper, Admin, Auditor and Core and lists every character
range it hides, with the chain that hides it:

  current   the current chain alone hides it,
  floor     only the frozen 1.0.8 chain hides it (kept by the floor),
  both      both chains hide it,
  withheld  the whole output is withheld.

Where the file name names a read with a platform redaction step (EXOS and Cisco logs, management reads,
Fabric Engine projections, FortiOS IPsec, Ruckus, FortiADC monitoring), that step is run too and its ranges
are listed under its own layer. Each range is classified with netops_core.secret_classes: a value of a
secret class, a not-secret exception, a network fact (with the work package that returns it) or a suspect
(a secret-looking label without a class rule, to be reviewed). The output holds positions and labels only,
never the hidden text.

  python3 scripts/redaction_floor_diff.py run --component helper --jobs 8 --out-dir OUT
  python3 scripts/redaction_floor_diff.py merge --out-dir OUT --output docs/security/redaction-floor-1.0.8-diff.json
  python3 scripts/redaction_floor_diff.py credential-hits --output docs/security/credential-attribute-hits.json

credential-hits lists every value of class credential-attribute (the last redaction step, 1.0.19) over the same
fixtures: platform, file and line, attribute name; the golden audit that tests/test_credential_attribute_hits.py
compares, so that every new hit is reviewed before it is accepted.
"""
from __future__ import annotations

import argparse
import bisect
import difflib
import json
from multiprocessing import Pool
import os
from pathlib import Path
import platform as python_platform
import re
import signal
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
for _source in ("src", "components/netops-core/src", "components/netops-helper/src"):
    if str(ROOT / _source) not in sys.path:
        sys.path.insert(0, str(ROOT / _source))

SCHEMA = "netops-redaction-floor-diff/1"
FIXTURES = {
    "helper": ("components/netops-helper/tests/fixtures",),
    "admin": ("components/netops-admin/tests/fixtures",),
    "auditor": ("components/netops-auditor/tests/fixtures",),
    "core": ("components/netops-core/tests/fixtures", "tests/v1/fixtures"),
}
SKIPPED_SUFFIXES = {".md", ".py", ".pyc"}
SKIPPED_NAMES = {"SHA256SUMS", "PROVENANCE", "README"}
FILE_SECONDS = 240

# Path tokens that name a platform; the first platform whose token occurs wins (order matters).
PLATFORM_TOKENS = (
    ("fortiadc", ("fortiadc", "forti_adc", "forti-adc")),
    ("fortios", ("fortios", "fortinet", "fortigate", "fortiswitch", "fgt", "fg60f", "fg80f", "60f", "80f",
                 "forti", "fortilink", "security_fabric", "security-fabric", "security fabric")),
    ("voss", ("voss", "vsp", "fabric_engine", "fabric-engine", "fabric engine")),
    ("ruckus", ("ruckus", "unleashed", "zoneflex", "r610", "r550")),
    ("junos", ("junos", "juniper", "srx", "vjunos", "ex2300", "ex4300")),
    ("nxos", ("nxos", "nx", "nexus", "n9k", "nx490")),
    ("eos", ("eos", "arista", "ceos", "veos")),
    ("exos", ("exos", "extreme", "x440", "x435", "x670", "x465", "x695", "4220", "5320", "switch_engine",
              "switch-engine", "edp")),
    ("ios", ("ios", "iosv", "iosvl2", "iol", "iolxe", "xe", "iosxe", "cisco", "c9800", "c45", "catalyst", "csr")),
    ("linux", ("linux", "debian", "ubuntu", "proxmox", "pve")),
)
PLATFORM_PATTERNS = tuple((name, re.compile(r"(?<![a-z0-9])(?:" + "|".join(map(re.escape, words)) + r")(?![a-z0-9])"))
                          for name, words in PLATFORM_TOKENS)
# Work package that restores network facts hidden by the layer.
LAYER_PACKAGES = {
    "response": "W1",
    "exos_services.redact_credentials": "W11",
    "redact_exos_log_commands": "W9",
    "redact_device_log": "W10",
    "redact_ios_management": "W11",
    "nxos_management_output": "W11",
    "xe_redact_fhrp": "W11",
    "eos_management_status": "W11",
    "fabric_engine_reads.project": "W5",
    "redact_fortios_ipsec_keys": "W8",
    "adc_monitoring.safe_text": "W8",
    "redact_ruckus_secrets": "W7",
    "ruckus_config_allowlist": "W7",
}
IOS_MANAGEMENT = ("aaa_servers", "radius_statistics", "tacacs_statistics", "snmp_statistics", "snmp_engine_id",
                  "dns_hosts", "users", "ssh_sessions", "lines")
NXOS_MANAGEMENT = ("dns_hosts", "snmp_statistics", "snmp_engine_id", "aaa_authentication", "radius_statistics",
                   "tacacs_statistics", "users", "ssh_server", "configuration_sessions")
EOS_MANAGEMENT = ("radius_status", "radius", "tacacs", "snmp_status", "snmp_targets", "dhcp_server",
                  "dot1x_clients", "logging_status")
EXOS_SERVICES = ("radius", "tacacs", "accounts", "netlogin_port", "netlogin", "management", "snmp_targets")
FHRP = ("hsrp_detail", "vrrp_detail", "vrrpv3_detail")
CONFIG_SECTION = re.compile(r"(?m)^[ \t]*config[ \t]+([^\r\n]+?)[ \t]*\r?$")
LABEL = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
# File names of the log reads (log_messages, log_warnings, log_history, buffer and audit logs), not netlogin.
_LOG_READ = re.compile(r"(?:^|[_-])(?:log_messages|log_warnings|log_history|log-audit|log_audit|logging_buffer|"
                       r"show_log|show-log|xe_log|buffer_log)(?:$|[_.-])|^log(?:s|-messages|-warnings)?$")
_CONTROL = re.compile(r"(?:\x1b\[[0-?]*[ -/]*[@-~]|\x1b[ -/]*[0-~]|[\x00-\x08\x0b-\x1f\x7f-\x9f])+")
_TOKEN_SEPARATOR = re.compile(
    _CONTROL.pattern + r"|[\s\"'=:\[\]{},;()]|\\u001[bB](?:\[[0-?]*[ -/]*[@-~]|[ -/]*[0-~])"
    r"|\\[nrt\"]|\\\\"
)
_JSON_LITERAL = re.compile(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null")


def platform_of(relative: str) -> str:
    relative = relative.lower()
    for name, pattern in PLATFORM_PATTERNS:
        if pattern.search(relative):
            return name
    return "other"


def output_fixtures(component: str) -> list[Path]:
    found = []
    for base in FIXTURES[component]:
        for path in sorted((ROOT / base).rglob("*")):
            if not path.is_file() or path.is_symlink() or "__pycache__" in path.parts:
                continue
            if path.suffix.lower() in SKIPPED_SUFFIXES or path.stem.upper() in SKIPPED_NAMES \
                    or path.name.endswith("SHA256SUMS"):
                continue
            found.append(path)
    return found


def _merge(first, second):
    """Disjoint segments labelled current/floor/both from two sorted lists of ranges."""
    points = sorted({point for start, end in (*first, *second) for point in (start, end)})
    segments = []

    def inside(ranges, start, end):
        index = bisect.bisect_right([item[0] for item in ranges], start) - 1
        return index >= 0 and ranges[index][0] <= start and end <= ranges[index][1]

    for start, end in zip(points, points[1:]):
        in_first, in_second = inside(first, start, end), inside(second, start, end)
        if not (in_first or in_second):
            continue
        label = "both" if in_first and in_second else "current" if in_first else "floor"
        if segments and segments[-1][1] == start and segments[-1][2] == label:
            segments[-1] = (segments[-1][0], end, label)
        else:
            segments.append((start, end, label))
    return segments


_TOKEN = re.compile(r"\s+|[^\s]+")


def _diff_ranges(original: str, result: str):
    """Ranges of ``original`` that ``result`` does not keep: a line diff, then a token diff of changed lines."""
    old = original.splitlines(keepends=True)
    new = result.splitlines(keepends=True)
    offsets, position = [], 0
    for line in old:
        offsets.append(position)
        position += len(line)
    ranges = []
    lines = difflib.SequenceMatcher(None, old, new, autojunk=False)
    for tag, first, last, other_first, other_last in lines.get_opcodes():
        if tag == "equal" or tag == "insert":
            continue
        if tag == "replace" and last - first == other_last - other_first:
            for index, other in zip(range(first, last), range(other_first, other_last)):
                a, b = _TOKEN.findall(old[index]), _TOKEN.findall(new[other])
                starts, cursor = [], 0
                for token in a:
                    starts.append(cursor)
                    cursor += len(token)
                tokens = difflib.SequenceMatcher(None, a, b, autojunk=False)
                for kind, start, end, _, _ in tokens.get_opcodes():
                    if kind in ("replace", "delete") and "".join(a[start:end]).strip():
                        ranges.append((offsets[index] + starts[start], offsets[index] + starts[end - 1] + len(a[end - 1])))
            continue
        for index in range(first, last):
            if old[index].strip():
                ranges.append((offsets[index], offsets[index] + len(old[index].rstrip("\r\n"))))
    return ranges


def _platform_layers(platform: str, stem: str, relative: str, text: str):
    """(layer, function) of the platform redaction step that a read of this fixture runs, if any."""
    from netops_helper import sanitize
    lower = relative.lower()
    layers = []

    def query(names):
        return next((name for name in names if name == stem or stem.endswith(name) or name in stem), None)

    if platform == "exos":
        name = query(EXOS_SERVICES)
        if name:
            from netops_helper.exos_services import redact_credentials
            layers.append(("exos_services.redact_credentials", redact_credentials))
        if _LOG_READ.search(stem):
            layers.append(("redact_exos_log_commands", sanitize.redact_exos_log_commands))
    elif platform == "ios":
        name = query(IOS_MANAGEMENT)
        if name:
            layers.append(("redact_ios_management",
                           lambda value, name=name: sanitize.redact_ios_management(name, value)[0]))
        if _LOG_READ.search(stem):
            layers.append(("redact_device_log", lambda value: sanitize.redact_device_log(value, platform="cisco_ios")))
        if query(FHRP):
            from netops_helper.triage_health import xe_redact_fhrp
            layers.append(("xe_redact_fhrp", xe_redact_fhrp))
    elif platform == "nxos":
        name = query(NXOS_MANAGEMENT)
        if name:
            layers.append(("nxos_management_output",
                           lambda value, name=name: sanitize.nxos_management_output(name, value)[0]))
        if _LOG_READ.search(stem):
            layers.append(("redact_device_log", lambda value: sanitize.redact_device_log(value, platform="cisco_nxos")))
        if query(FHRP):
            from netops_helper.triage_health import xe_redact_fhrp
            layers.append(("xe_redact_fhrp", xe_redact_fhrp))
    elif platform == "eos":
        name = query(EOS_MANAGEMENT)
        if name:
            layers.append(("eos_management_status",
                           lambda value, name=name: sanitize.eos_management_status(name, value)))
    elif platform == "voss":
        from netops_helper import fabric_engine_reads
        from netops_helper.query_catalog.fabric_engine import QUERIES
        name = next((item for item in sorted(QUERIES, key=len, reverse=True) if item == stem or stem.endswith(item)),
                    None)
        if name:
            layers.append(("fabric_engine_reads.project",
                           lambda value, name=name: fabric_engine_reads.project(name, value, "ok")[0]))
    elif platform == "fortios":
        if "ike" in lower or "ipsec" in lower:
            layers.append(("redact_fortios_ipsec_keys", sanitize.redact_fortios_ipsec_keys))
    elif platform == "fortiadc":
        if "monitor" in lower or "ntp" in lower:
            from netops_helper.adc_monitoring import safe_text
            layers.append(("adc_monitoring.safe_text", safe_text))
    elif platform == "ruckus":
        layers.append(("redact_ruckus_secrets", lambda value: sanitize.redact_ruckus_secrets(value, ())))
        if "config" in stem:
            layers.append(("ruckus_config_allowlist", lambda value: sanitize.ruckus_config_allowlist(value, ())))
    return layers


class _Timeout(Exception):
    pass


def _alarm(signum, frame):
    raise _Timeout()


_JSON_EDGE = " \t\r\n\"',:{}[]"


def _token_edges(text):
    # A doubled backslash represents a literal backslash, so \\n only separates when its slash is unescaped.
    spans = [match.span() for match in _TOKEN_SEPARATOR.finditer(text) if match.group() != "\\\\"]
    return tuple(start for start, _ in spans), tuple(end for _, end in spans)


def _record(text, sections, start, end, layer, hidden_by, json_document=False, token_edges=None):
    from netops_core.secret_classes import classify
    if hidden_by != "withheld":
        # A JSON document is decoded and encoded again: its punctuation and indentation are not hidden text.
        edge = _JSON_EDGE if json_document else " \t\r\n"
        changed = True
        while changed and start < end:
            changed = False
            while start < end and text[start] in edge:
                start, changed = start + 1, True
            while end > start and text[end - 1] in edge:
                end, changed = end - 1, True
            if json_document and end - start >= 2 and text.startswith(("\\n", "\\r", "\\t"), start):
                start, changed = start + 2, True
            if json_document and end - start >= 2 and text[end - 2:end] in ("\\n", "\\r", "\\t"):
                end, changed = end - 2, True
        if start == end:
            return None
        if json_document and _JSON_LITERAL.fullmatch(text[start:end]):
            return None  # numbers and literals are encoded again, not hidden
        # A rule that replaces a token keeps the characters its marker shares with it: report the whole token.
        if not _CONTROL.fullmatch(text[start:end]):
            starts, ends = token_edges if token_edges is not None else _token_edges(text)
            left = bisect.bisect_right(starts, start) - 1
            right = bisect.bisect_right(ends, end)
            if left >= 0:
                start = min(start, ends[left])
            else:
                start = 0
            if right < len(starts):
                end = max(end, starts[right])
            else:
                end = len(text)
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", line_start)
    line_end = len(text) if line_end < 0 else line_end
    line = text[line_start:line_end]
    prefix = text[line_start:start]
    index = bisect.bisect_right(sections[0], start) - 1
    section = sections[1][index] if index >= 0 else ""
    verdict = classify(prefix, text[start:end], line=line, section=section)
    labels = LABEL.findall(prefix)
    package = (verdict.name if verdict.verdict == "secret" else "review" if verdict.verdict == "suspect"
               else LAYER_PACKAGES.get(layer, "W1"))
    return [text.count("\n", 0, start) + 1, start - line_start, end - start, layer, hidden_by,
            verdict.verdict, verdict.name, verdict.rule, package, labels[-1] if labels else ""]


def analyse(job):
    relative, component = job
    path = ROOT / relative
    started = time.monotonic()
    entry = {"path": relative, "component": component, "platform": platform_of(relative), "positions": []}
    try:
        with open(path, encoding="utf-8", newline="") as handle:
            text = handle.read()
    except UnicodeDecodeError:
        entry["status"] = "binary"
        return entry
    if not text.strip():
        entry["status"] = "empty"
        return entry
    from netops_helper import sanitize
    from netops.redaction_spans import dumps
    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(FILE_SECONDS)
    json_document = text.lstrip()[:1] in ("{", "[")
    sections = ([], [])
    for match in CONFIG_SECTION.finditer(text):
        sections[0].append(match.start())
        sections[1].append(match.group(1))
    try:
        try:
            final = sanitize.redact_response(text, ())
            status = "withheld-document" if final == dumps("[REDACTED]") and text != final else (
                "unchanged" if final == text else "redacted")
        except ValueError:
            final, status = None, "withheld"
        current = floor = []
        if status in ("redacted", "withheld-document", "withheld"):
            try:
                current = sanitize._hidden_ranges(
                    text, lambda marked: sanitize._response_chain(marked, (), sanitize._redact_current))
            except ValueError:
                current = [(0, len(text))]
            try:
                floor = sanitize._hidden_ranges(
                    text, lambda marked: sanitize._response_chain(marked, (), sanitize._redact_1_0_8,
                                                                  sanitize._proxy_1_0_8))
            except ValueError:
                floor = [(0, len(text))]
        if status in ("withheld", "withheld-document"):
            entry["positions"].append(_record(text, sections, 0, len(text), "response", "withheld"))
        else:
            ranges = _merge(current, floor)
            if ranges:
                edges = _token_edges(text)
                for start, end, label in ranges:
                    entry["positions"].append(_record(text, sections, start, end, "response", label, json_document, edges))
        entry["status"] = status
        if status == "unchanged" and (current or floor):
            entry["note"] = "ranges without a change"
        stem = path.stem.lower()
        for layer, function in _platform_layers(entry["platform"], stem, relative, text):
            try:
                result = function(text.replace("\r\n", "\n") if layer in ("redact_exos_log_commands", "redact_device_log") else text)
            except Exception as error:  # a fixture of another read shape: report, do not stop
                entry.setdefault("layer_errors", []).append([layer, type(error).__name__])
                continue
            base = text.replace("\r\n", "\n") if layer in ("redact_exos_log_commands", "redact_device_log") else text
            if not isinstance(result, str) or result == base:
                continue
            edges = _token_edges(base)
            for start, end in _diff_ranges(base, result):
                entry["positions"].append(_record(base, sections, start, end, layer, "platform", token_edges=edges))
        entry["positions"] = [position for position in entry["positions"] if position is not None]
    except _Timeout:
        entry["status"] = "timeout"
    finally:
        signal.alarm(0)
    entry["seconds"] = round(time.monotonic() - started, 3)
    return entry


def run(args):
    jobs = [(str(path.relative_to(ROOT)), args.component) for path in output_fixtures(args.component)]
    args.out_dir.mkdir(parents=True, exist_ok=True)
    results, done, started = [], 0, time.monotonic()
    print(f"{args.component}: {len(jobs)} output fixtures, {args.jobs} processes", flush=True)
    with Pool(args.jobs) as pool:
        for entry in pool.imap_unordered(analyse, jobs, chunksize=4):
            results.append(entry)
            done += 1
            if done % 250 == 0 or done == len(jobs):
                print(f"{args.component}: {done}/{len(jobs)} files, {time.monotonic() - started:.0f} s", flush=True)
    results.sort(key=lambda item: item["path"])
    target = args.out_dir / f"{args.component}.json"
    target.write_text(json.dumps(results, separators=(",", ":")), encoding="utf-8")
    statuses = {}
    for entry in results:
        statuses[entry["status"]] = statuses.get(entry["status"], 0) + 1
    print(f"{args.component}: wrote {target.name}, statuses {json.dumps(statuses, sort_keys=True)}", flush=True)
    return 0


FIELDS = ["line", "column", "length", "layer", "hidden_by", "verdict", "name", "rule", "package", "label"]


def merge(args):
    from netops_core import secret_classes
    entries = []
    for component in FIXTURES:
        part = args.out_dir / f"{component}.json"
        if part.is_file():
            entries.extend(json.loads(part.read_text(encoding="utf-8")))
    summary = {"files": len(entries), "statuses": {}, "positions": 0, "by_verdict": {}, "by_hidden_by": {},
               "by_platform": {}, "by_component": {}, "secret_classes": {}, "facts_by_package": {},
               "floor_only": {}, "suspects": [], "unreadable": []}

    def bump(table, *keys):
        for key in keys[:-1]:
            table = table.setdefault(key, {})
        table[keys[-1]] = table.get(keys[-1], 0) + 1

    for entry in entries:
        bump(summary["statuses"], entry["status"])
        if entry["status"] in ("timeout", "binary"):
            summary["unreadable"].append([entry["path"], entry["status"]])
        for position in entry["positions"]:
            row = dict(zip(FIELDS, position))
            summary["positions"] += 1
            bump(summary["by_verdict"], row["verdict"], row["name"])
            bump(summary["by_hidden_by"], row["hidden_by"])
            bump(summary["by_platform"], entry["platform"], row["verdict"])
            bump(summary["by_component"], entry["component"], row["verdict"])
            if row["verdict"] == "secret":
                bump(summary["secret_classes"], row["name"], entry["platform"])
            elif row["verdict"] in ("fact", "not-secret"):
                bump(summary["facts_by_package"], row["package"], row["name"])
            if row["hidden_by"] == "floor":
                bump(summary["floor_only"], row["verdict"], row["name"])
            if row["verdict"] == "suspect":
                summary["suspects"].append([entry["path"], row["line"], row["column"], row["layer"], row["name"],
                                            row["label"]])
    document = {
        "schema": SCHEMA,
        "tool": "scripts/redaction_floor_diff.py",
        "source_commit": args.commit,
        "python": args.python or python_platform.python_version(),
        "redaction_version": secret_classes.REDACTION_VERSION,
        "secret_classes": list(secret_classes.CLASS_IDS),
        "position_fields": FIELDS,
        "summary": summary,
        "files": [entry for entry in entries if entry["positions"] or entry["status"] not in ("unchanged", "empty")],
    }
    args.output.write_text(json.dumps(document, separators=(",", ":"), sort_keys=False) + "\n", encoding="utf-8")
    print(json.dumps({key: summary[key] for key in ("files", "statuses", "positions", "by_verdict", "by_hidden_by")},
                     sort_keys=True), flush=True)
    return 0


HITS_SCHEMA = "netops-credential-attribute-hits/1"
HITS_PLATFORMS = {"fortios": "fortios", "fortiadc": "fortiadc", "junos": "junos"}


def _json_texts(value, pointer=""):
    """(JSON pointer, string) of every string of a JSON document that holds a configuration line (a fixture of a
    transcript or a REST answer carries the configuration as a JSON string)."""
    if isinstance(value, str):
        if "\n" in value and "set " in value:
            yield pointer, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _json_texts(item, pointer + "/" + str(key).replace("~", "~0").replace("/", "~1"))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _json_texts(item, pointer + "/" + str(index))


def _new_hit(body, line_number, column):
    """Whether the value at ``column`` of the line is newly hidden by the class: the classifier names no other class
    for it (a value that an earlier class masks is no new range)."""
    from netops_core.secret_classes import classify
    lines = body.split("\n")
    line = lines[line_number - 1].rstrip("\r")
    section = ""
    for previous in reversed(lines[:line_number - 1]):
        found = CONFIG_SECTION.match(previous)
        if found:
            section = found.group(1)
            break
    start = column
    end = start
    quoted = line[start:start + 1] in "\"'" and line[start:start + 1] != ""
    if quoted:
        start += 1
        end = line.find(line[column], start)
        end = len(line) if end < 0 else end
    else:
        while end < len(line) and not line[end].isspace():
            end += 1
    if start < len(line) and line[start:].startswith("ENC "):
        return False   # an ENC value: class password-hash
    verdict = classify(line[:start], line[start:end], line=line, section=section)
    return (verdict.verdict, verdict.name) == ("secret", "credential-attribute")


def _response_ranges(text, with_class):
    """The ranges of ``text`` that the current response chain hides, with or without class credential-attribute."""
    from netops import redaction
    from netops_helper import sanitize
    # the same last step of the gateway redaction: the product module and the Helper's tracked instance of it
    products = (vars(redaction), sanitize._tracked_product().__globals__)
    original = sanitize._credential_attributes, [names["mask_credential_attribute_values"] for names in products]
    if not with_class:
        sanitize._credential_attributes = lambda value: value
        for names in products:
            names["mask_credential_attribute_values"] = lambda value, mask="[REDACTED]": value
    try:
        return sanitize._hidden_ranges(text, lambda marked: sanitize._response_chain(marked, (), sanitize._redact_current))
    except ValueError:
        return [(0, len(text))]
    finally:
        sanitize._credential_attributes = original[0]
        for names, step in zip(products, original[1]):
            names["mask_credential_attribute_values"] = step


def credential_hits(paths=None):
    """Every value that class credential-attribute (netops_core.credential_attributes) newly hides in the output
    fixtures of all components (a value that no other class covers): [platform, "file:line" (a JSON string:
    "file#pointer:line"), attribute name], never the value. A file whose path names FortiOS, FortiADC or Junos is read
    in that form, every other one as the response chain reads an unknown text."""
    from netops_core import credential_attributes
    found = []
    if paths is None:
        paths = [path for component in FIXTURES for path in output_fixtures(component)]
    for path in sorted(set(paths)):
        relative = str(path.relative_to(ROOT))
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        platform = platform_of(relative)
        mode = HITS_PLATFORMS.get(platform)
        texts = [("", text)]
        if text.lstrip()[:1] in ("{", "["):
            try:
                texts += list(_json_texts(json.loads(text)))
            except ValueError:
                pass
        for pointer, body in texts:
            if "set" not in body:
                continue
            located = list(credential_attributes.hits(body, platform=mode))
            if mode is not None:
                # The response chain reads the same text without a platform (sanitize._credential_attributes).
                located += credential_attributes.hits(body)
            if not located:
                continue
            newly = None
            if not pointer:
                # The ranges that the response chain hides only with the class: a value that an earlier rule of the
                # chain already hides is no new range (also when the classifier names it with another class).
                before = _response_ranges(body, False)
                newly = [(start, end) for start, end in _response_ranges(body, True)
                         if not any(low <= start and end <= high for low, high in before)]
                offsets = [0]
                for piece in body.split("\n")[:-1]:
                    offsets.append(offsets[-1] + len(piece) + 1)
            for line, name, column in located:
                item = [platform, relative + ("#" + pointer if pointer else "") + ":" + str(line), name]
                if item in found:
                    continue
                if newly is not None:
                    position = offsets[line - 1] + column
                    position += 1 if body[position:position + 1] in ("\"", "'") else 0
                    new = any(start <= position < end for start, end in newly)
                    # A value that no rule of the chain hides but the capture does (FortiOS, FortiADC, Junos captures
                    # read the same lines): named by the classifier.
                    new = new or (not any(start <= position < end for start, end in before)
                                  and _new_hit(body, line, column))
                else:
                    new = _new_hit(body, line, column)
                if new:
                    found.append(item)
    return sorted(found)


def hits(args):
    document = {
        "schema": HITS_SCHEMA,
        "tool": "scripts/redaction_floor_diff.py credential-hits",
        "class": "credential-attribute",
        "fields": ["platform", "location", "attribute"],
        "hits": credential_hits(),
    }
    args.output.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({"hits": len(document["hits"])}), flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("credential-hits")
    command.add_argument("--output", type=Path, required=True)
    command = commands.add_parser("run")
    command.add_argument("--component", choices=sorted(FIXTURES), required=True)
    command.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    command.add_argument("--out-dir", type=Path, required=True)
    command = commands.add_parser("merge")
    command.add_argument("--out-dir", type=Path, required=True)
    command.add_argument("--output", type=Path, required=True)
    command.add_argument("--commit", default="")
    command.add_argument("--python", default="")
    args = parser.parse_args()
    if args.command == "credential-hits":
        return hits(args)
    return run(args) if args.command == "run" else merge(args)


if __name__ == "__main__":
    sys.exit(main())
