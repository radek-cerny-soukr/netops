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
are listed under its own layer. Each range is classified with netops_core.disclosure.classes: a value of a
secret class, a not-secret exception, a network fact (with the work package that returns it) or a suspect
(a secret-looking label without a class rule, to be reviewed). The output holds positions and labels only,
never the hidden text.

  python3 scripts/redaction_floor_diff.py run --component helper --jobs 8 --out-dir OUT
  python3 scripts/redaction_floor_diff.py merge --out-dir OUT --output docs/security/redaction-floor-1.0.8-diff.json
  python3 scripts/redaction_floor_diff.py credential-hits --output docs/security/credential-attribute-hits.json

credential-hits lists every value of class credential-attribute (the last redaction step, 1.0.19) over the same
fixtures: platform, file and line, attribute name; the golden audit that tests/test_credential_attribute_hits.py
compares, so that every new hit is reviewed before it is accepted.

  python3 scripts/redaction_floor_diff.py --check strict-subset [--component C] [--platform P] [--report FILE]

--check strict-subset reads every output fixture of Helper, Auditor and Core the way the standard read delivers it
(the configuration read of the platform for a configuration capture, the response chain for any other output, the
current read projection for retained records and the frozen outputs of 1.0.17 and 1.0.18), projects it to strict
(netops_core.disclosure_strict) and checks strict ⊆ standard through the provenance, the idempotence and, for a
stored 1.0.17 text, S(x) == x except where the plan allows a change (a line holding a placeholder of the standard,
the FortiOS activation-code).  It prints the counts, the refusals by reason and the share of hidden lines per
platform and exits 1 on a violation; the report holds paths, counts and reasons only.
components/netops-core/tests/test_disclosure_strict_fixtures.py runs it per platform.
"""
from __future__ import annotations

import argparse
import bisect
import difflib
from functools import cache, partial
from importlib import import_module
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
    ("fabric_engine", ("voss", "vsp", "fabric_engine", "fabric-engine", "fabric engine")),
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


@cache
def _parser(name):
    """Use the moved parser when present. Import errors inside a plugin must reach the report."""
    source = ROOT / "components/netops-core/src"
    paths = list((source / "netops_core/plugins").glob(f"*/**/{name}.py"))
    if len(paths) > 1:
        raise ValueError(f"multiple plugin parsers for {name}")
    if paths:
        return import_module(".".join(paths[0].relative_to(source).with_suffix("").parts))
    return import_module(f"netops_helper.{name}")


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
            from netops_helper import plugin_host
            layers.append(("exos_services.redact_credentials", partial(
                plugin_host.xt_layer("read.read_exos_services").redact_credentials,
                mask_log_values=sanitize._mask_log_values)))
        if _LOG_READ.search(stem):
            from netops_helper import plugin_host
            exos_log = plugin_host.xt_layer("disclosure.sanitize_exos")
            layers.append(("redact_exos_log_commands",
                           lambda value: exos_log.redact_exos_log_commands(value, sanitize.redact_device_log)))
    elif platform == "ios":
        name = query(IOS_MANAGEMENT)
        if name:
            layers.append(("redact_ios_management",
                           lambda value, name=name: sanitize.redact_ios_management(name, value)[0]))
        if _LOG_READ.search(stem):
            layers.append(("redact_device_log", lambda value: sanitize.redact_device_log(value, platform="cisco_ios")))
        if query(FHRP):
            from netops_core.plugins.cs.read.fhrp import xe_redact_fhrp
            layers.append(("xe_redact_fhrp", xe_redact_fhrp))
    elif platform == "nxos":
        name = query(NXOS_MANAGEMENT)
        if name:
            layers.append(("nxos_management_output",
                           lambda value, name=name: sanitize.nxos_management_output(name, value)[0]))
        if _LOG_READ.search(stem):
            layers.append(("redact_device_log", lambda value: sanitize.redact_device_log(value, platform="cisco_nxos")))
        if query(FHRP):
            from netops_core.plugins.cs.read.fhrp import xe_redact_fhrp
            layers.append(("xe_redact_fhrp", xe_redact_fhrp))
    elif platform == "eos":
        name = query(EOS_MANAGEMENT)
        if name:
            layers.append(("eos_management_status",
                           lambda value, name=name: sanitize.eos_management_status(name, value)))
    elif platform == "fabric_engine":
        from netops_helper import plugin_host
        fabric_engine_reads = plugin_host.xt_layer("read.fabric_engine_reads")
        queries = plugin_host.xt_layer("read.query_catalog.catalog_fabric_engine").QUERIES
        name = next((item for item in sorted(queries, key=len, reverse=True) if item == stem or stem.endswith(item)),
                    None)
        if name:
            layers.append(("fabric_engine_reads.project",
                           lambda value, name=name: fabric_engine_reads.project(name, value, "ok")[0]))
    elif platform == "fortios":
        if "ike" in lower or "ipsec" in lower:
            layers.append(("redact_fortios_ipsec_keys", _parser("sanitize_forti").redact_fortios_ipsec_keys))
    elif platform == "fortiadc":
        if "monitor" in lower or "ntp" in lower:
            from netops_helper import plugin_host
            safe_text = _parser("adc_monitoring").build_safe_text(
                sanitize._LOG_CLI_VALUE, sanitize._mask_log_values,
                lambda text: plugin_host.plugin_call("redact_operational_credentials", "fortiadc", {"text": text}))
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
    from netops_core.disclosure.classes import classify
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
    from netops_core.disclosure.spans import dumps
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
    from netops_core.disclosure import classes as secret_classes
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
    from netops_core.disclosure.classes import classify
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
    from netops_core.disclosure import redaction
    from netops_helper import sanitize
    # The Helper still uses the gateway copy during the move, plus its own tracked instance.
    products = [vars(redaction), sanitize._tracked_product().__globals__]
    gateway = sys.modules.get("netops.redaction")
    if gateway is not None and gateway is not redaction:
        products.append(vars(gateway))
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


# ---------------------------------------------------------------------------------------------------------------
# --check strict-subset: the strict disclosure view of every output fixture is a subset of its standard text
# ---------------------------------------------------------------------------------------------------------------

STRICT_SCHEMA = "netops-strict-subset/1"
# The components whose output the strict layer projects (Admin returns no allowlisted view).
STRICT_FIXTURES = {
    "helper": ("components/netops-helper/tests/fixtures",),
    "auditor": ("components/netops-auditor/tests/fixtures",),
    "core": ("components/netops-core/tests/fixtures", "tests/v1/fixtures"),
}
STRICT_SKIPPED_SUFFIXES = SKIPPED_SUFFIXES | {".sh"}
# Fixture platform (platform_of) -> strict platform; refined by _strict_platform.
STRICT_PLATFORMS = {
    "ios": "cisco_ios", "nxos": "cisco_nxos", "eos": "arista_eos", "exos": "exos", "junos": "juniper_junos",
    "fortios": "fortios", "fortiadc": "fortiadc", "ruckus": "ruckus_unleashed", "fabric_engine": "fabric_engine",
    "linux": "linux", "other": "other",
}
_XE_PATH = re.compile(r"(?<![a-z0-9])(?:xe|iosxe|iolxe|iol-xe|cisco_xe|ios_xe|c9800|c9300|cat9k|csr)(?![a-z0-9])")
_ELS_PATH = re.compile(r"(?<![a-z0-9])(?:els|vjunosswitch|ex2300|ex4300|junos_els)(?![a-z0-9])")
_DISCLOSURE = "components/netops-core/tests/fixtures/disclosure-strict/"
# Configuration captures, recognised by the frame the device prints around them.
_IOS_CONFIG = re.compile(r"(?m)^(?:Building configuration\.\.\.|Current configuration ?: ?\d+ bytes|"
                         r"Using \d+ out of \d+ bytes)")
_NXOS_CONFIG = re.compile(r"(?m)^!Command: show (?:running|startup)-config")
_EOS_CONFIG = re.compile(r"(?m)^! Command: show (?:running|startup)-config")
_EXOS_CONFIG = re.compile(r"(?m)^# Module \S+ configuration\.")
_JUNOS_SET = re.compile(r"(?m)^set (?:version|system|interfaces|protocols|vlans|security|snmp|routing-options) ")
_JUNOS_DIFF = re.compile(r"(?m)^\[edit(?: [^\]\n]*)?\]\r?$")
_JUNOS_DIFF_LINE = re.compile(r"(?m)^[+-] ")
_FORTI_VERSION = re.compile(r"(?m)^#config-version=([A-Z0-9]+?)-(\d+\.\d+\.\d+)-FW-build(\d+)")
_FORTI_CONFIG = re.compile(r"(?m)^config [a-z]")
_FORTI_SET = re.compile(r"(?m)^[ \t]+set [a-z0-9]")
_FORTI_END = re.compile(r"(?m)^end[ \t]*\r?$")
_RUCKUS_HEADING = re.compile(r"(?m)^[A-Z][A-Za-z0-9 ()/_-]*:[ \t]*\r?$")
_FABRIC_CONFIG = re.compile(r"(?m)^config terminal\r?$")
_FORTI_MODELS = {"FGT": "FortiGate-", "FWF": "FortiWiFi-", "FAD": "FortiADC-"}
# Test key of the FortiADC archives of 1.0.18 (fortiadc_values_1_0_18/PROVENANCE.md).
_ADC_TEST_KEY = b"1" * 32


def strict_fixtures(component):
    found = []
    for base in STRICT_FIXTURES[component]:
        for path in sorted((ROOT / base).rglob("*")):
            if not path.is_file() or path.is_symlink() or "__pycache__" in path.parts:
                continue
            if path.suffix.lower() in STRICT_SKIPPED_SUFFIXES or path.stem.upper() in SKIPPED_NAMES \
                    or path.name.endswith("SHA256SUMS"):
                continue
            found.append(path)
    return found


def _strict_platform(relative, platform):
    lower = relative.lower()
    if platform == "ios" and _XE_PATH.search(lower):
        return "cisco_xe"
    if platform == "junos" and _ELS_PATH.search(lower):
        return "juniper_junos_els"
    if platform == "ruckus" and "zoneflex" in lower:
        return "ruckus_zoneflex"
    if platform == "fortios" and "fortiswitch" in lower:
        return "fortiswitch"  # audited through its FortiGate; no configuration read of its own
    return STRICT_PLATFORMS.get(platform, "other")


def _forti_firmware(platform, text):
    found = _FORTI_VERSION.search(text)
    if found:
        model, version, build = found.groups()
        for prefix, product in _FORTI_MODELS.items():
            if model.startswith(prefix):
                name = model[len(prefix):]
                if platform == "fortiadc":
                    return ("FortiADC-" + (name or "VM"), version, build.zfill(4))
                return (product + name, version, build.zfill(4))
    # No #config-version line: the capture is read with the policy of the newest tested build.
    if platform == "fortiadc":
        config_fortiadc = _parser("config_fortiadc")
        return config_fortiadc.SUPPORTED
    config_fortios = _parser("config_fortios")
    version = max(config_fortios._BUILDS, key=config_fortios._version)
    return ("FortiGate-VM64", version, config_fortios._BUILDS[version])


def _stream(redactor, text, *, normalizer=None):
    try:
        if normalizer is not None:
            normalizer.feed(text.encode("utf-8"))
            normalizer.finish()
        else:
            redactor.feed(text.encode("utf-8"))
        content, _, _ = redactor.finish()
    finally:
        redactor.close()
    return content.page(0, content.total)[0]


def config_kind(platform, relative, text):
    """(kind, standard function) of a configuration capture of the platform, or None for any other output."""
    from netops_helper import sanitize
    stem = Path(relative).stem.lower()
    if platform in ("cisco_ios", "cisco_xe") and _IOS_CONFIG.search(text):
        from netops_helper import plugin_host
        plugin_host.host()
        config_cisco_ios = plugin_host.cs_layer("read.config_cisco_ios")
        return "config", lambda value: _stream(config_cisco_ios.StreamRedactor((), "all"), value)
    if platform == "cisco_nxos" and _NXOS_CONFIG.search(text):
        from netops_helper import config_indented
        config_indented.bind_adapter()
        from netops_core.plugins.cs.read.hcfg import NxosStreamRedactor
        return "config", lambda value: _stream(NxosStreamRedactor((), "all"), value)
    if platform == "arista_eos" and _EOS_CONFIG.search(text):
        from netops_helper import config_indented, plugin_host
        grammar = plugin_host.family_layer(platform, "read.hcfg").EosStreamRedactor
        redactor = config_indented.bind_redactor(grammar)
        return "config", lambda value: _stream(redactor((), "all"), value)
    if platform == "exos" and _EXOS_CONFIG.search(text):
        config_exos = _parser("config_exos")
        return "config", lambda value: _stream(config_exos.StreamRedactor((), "all"), value)
    if platform in ("juniper_junos", "juniper_junos_els"):
        if _JUNOS_DIFF.search(text) and _JUNOS_DIFF_LINE.search(text):
            from netops_helper import plugin_host
            compare_lines = plugin_host.family_layer(platform, "read.config_junos_adapter").compare_lines
            return "diff", lambda value: "".join(line + "\n" for line in compare_lines(value)[0])
        if _JUNOS_SET.search(text):
            from netops_helper import config_indented, plugin_host
            grammar = plugin_host.family_layer(platform, "read.config_junos_adapter").JunosSetRedactor
            redactor = config_indented.bind_redactor(grammar)
            return "config", lambda value: _stream(redactor((), "all"), value)
    if platform in ("fortios", "fortiadc") and (_FORTI_VERSION.search(text) or (
            _FORTI_CONFIG.search(text) and _FORTI_SET.search(text) and _FORTI_END.search(text))):
        from netops_helper import configuration
        if platform == "fortios":
            return "config", lambda value: _stream(configuration.StreamRedactor((), "all"), value)
        config_fortiadc = _parser("config_fortiadc")

        def adc(value):
            policy = config_fortiadc.policy_for(config_fortiadc.SUPPORTED, configuration=configuration)
            capture = configuration.StreamRedactor((), "all", policy=policy)
            return _stream(capture, value, normalizer=config_fortiadc.Normalizer(capture.feed, capture.maximum))
        return "config", adc
    if platform == "ruckus_unleashed" and "config" in stem and _RUCKUS_HEADING.search(text):
        # ssh_read config_settings (class config): the secret label rule, then the 1.0.19 section allowlist.
        return "config_settings", lambda value: sanitize.ruckus_config_allowlist(
            sanitize.redact_ruckus_secrets(value, ()), ())
    if platform == "fabric_engine":
        from netops_helper import plugin_host
        snapshots = plugin_host.xt_layer("read.query_catalog.catalog_fabric_engine").SNAPSHOT_QUERIES
        query = next((name for name in sorted(snapshots, key=len, reverse=True) if stem.endswith(name)), None)
        if query or _FABRIC_CONFIG.search(text):
            fabric_engine_reads = plugin_host.xt_layer("read.fabric_engine_reads")
            query = query or "snapshot"
            return query, lambda value: fabric_engine_reads.project(query, value, "ok")[0]
    return None


def _read_standard(platform, text):
    """The standard text of an ssh_read output: the response chain (engine._redact_output)."""
    from netops_helper import sanitize
    return sanitize.redact_response(text, ())


def _record_cases(relative, platform, record):
    """The cases of a stored configuration record (Helper config-history / config-baselines)."""
    from netops_helper import configuration
    text, firmware = record["text"], tuple(record["firmware"])
    origin = record.get("origin") or "read"
    meta = {"firmware": firmware, "origin": origin}
    kind = "backup" if origin == "backup" else "config"
    if "redaction_version" not in record:
        # Keep the frozen strict output as a floor even though the current reader refuses the record.
        return [dict(source="record-v1", platform=platform, kind=kind, meta=meta, standard=text, stored_v1=True)]
    # Exercise strict disclosure on the original synthetic fixture text, independently of the archive reader.
    if f"{platform}_values_1_0_18" in Path(relative).parts:
        return [dict(source="record-1.0.18", platform=platform, kind=kind, meta=meta, standard=text)]
    try:
        if platform == "fortios":
            config_fortios = _parser("config_fortios")
            policy = config_fortios.policy_for(firmware, backup=origin == "backup", configuration=configuration)
        else:
            config_fortiadc = _parser("config_fortiadc")
            policy = config_fortiadc.policy_for(firmware, configuration=configuration)
        if record["profile"] != policy.identifier:
            raise ValueError("unsupported record policy")
        standard = configuration.project_released(text, platform, released=False)[0]
        source = "record-1.0.19"
    except ValueError as error:
        return [dict(source="record", platform=platform, kind=kind, meta=meta, standard=None,
                     standard_refused="record-" + type(error).__name__)]
    return [dict(source=source, platform=platform, kind=kind, meta=meta, standard=standard)]


def _stored_record(path, data):
    """The JSON record of a stored configuration (a FortiADC archive is decrypted with the test key)."""
    if path.suffix == ".aesgcm":
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from netops_helper import configuration
        magic = configuration._ADC_ARCHIVE_MAGIC
        if not data.startswith(magic):
            return None
        start = len(magic)
        data = AESGCM(_ADC_TEST_KEY).decrypt(data[start:start + 12], data[start + 12:], magic)
    try:
        record = json.loads(data)
    except ValueError:
        return None
    if isinstance(record, dict) and {"snapshot_id", "text", "firmware", "profile"} <= set(record) \
            and isinstance(record["text"], str):
        return record
    return None


def _disclosure_cases(relative, text):
    """The frozen texts of the strict port fixtures: 1.0.19 standard texts and released 1.0.17 outputs."""
    rest = relative[len(_DISCLOSURE):]
    parts = rest.split("/")
    directory, name = parts[0], parts[-1]
    if len(parts) == 1 or "captures" in parts or name.endswith(".json") or name.endswith(".conf"):
        return None  # raw captures are checked as captures; manifests are no output
    platforms = {"arista_eos": "arista_eos", "cisco_ios": "cisco_ios", "cisco_nxos": "cisco_nxos",
                 "cisco_xe": "cisco_xe", "exos": "exos", "fabric_engine": "fabric_engine",
                 "ruckus_unleashed": "ruckus_unleashed", "junos": "juniper_junos_els", "forti": None}
    if directory not in platforms:
        return None
    platform, kind, meta = platforms[directory], "config", {}
    released = "1.0.17" in rest or "v1017" in name or name.endswith(".strict")
    if directory == "junos":
        return None  # raw captures of the Junos port check
    if directory == "fabric_engine":
        kind = "snapshot_vlan" if ".snapshot_vlan." in name else "snapshot"
    if directory == "ruckus_unleashed" and released:
        if name == "read-gates.out":
            return []  # the verdicts of the released reads, no output
        gates = (ROOT / _DISCLOSURE / "ruckus_unleashed" / "v1.0.17" / "read-gates.out").read_text(encoding="utf-8")
        verdict = re.search(r"(?m)^" + re.escape(name[:-len(".out")]) + r" config_read=(\S+)", gates)
        if verdict is None or verdict.group(1) != "ok":
            # The released read refused this capture: the text was never returned or stored, so it is no record.
            return [dict(source="v1-refused-read", platform=platform, kind=kind, meta=meta, standard=text)]
    if directory == "forti":
        manifest = "manifest-1.0.17.json" if released else "manifest-standard.json"
        entries = json.loads((ROOT / _DISCLOSURE / "forti" / manifest).read_text(encoding="utf-8"))["outputs"]
        entry = next((item for item in entries if item.get("file") == name), None)
        if entry is None:
            return None
        platform, kind, meta = entry["platform"], entry["kind"], {"firmware": tuple(entry["firmware"])}
    return [dict(source="record-v1" if released else "record-1.0.19", platform=platform, kind=kind, meta=meta,
                 standard=text, stored_v1=released)]


def strict_cases(relative):
    """Every strict projection case of one fixture file: dicts with source, platform, kind, meta and the standard
    text (None with standard_refused when the standard read withholds the output)."""
    path = ROOT / relative
    data = path.read_bytes()
    fixture_platform = platform_of(relative)
    platform = _strict_platform(relative, fixture_platform)
    if path.suffix in (".json", ".aesgcm"):
        record = _stored_record(path, data) if platform in ("fortios", "fortiadc") else None
        if record is not None:
            return _record_cases(relative, platform, record)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return []
    if relative.startswith(_DISCLOSURE):
        cases = _disclosure_cases(relative, text)
        if cases is not None:
            return cases
    if path.suffix == ".json" and text.lstrip()[:1] == "{":
        # A replay of several reads ({name: {"query": ..., "text": ...}}): one case per read.
        try:
            document = json.loads(text)
        except ValueError:
            document = None
        if isinstance(document, dict) and document and all(
                isinstance(item, dict) and isinstance(item.get("query"), str) and isinstance(item.get("text"), str)
                for item in document.values()):
            cases = []
            for item in document.values():
                cases += _output_cases(relative + "#" + item["query"], platform, item["text"])
            return cases
    return _output_cases(relative, platform, text)


def _output_cases(label, platform, text):
    if not text.strip():
        return []
    stem_source = label.replace("#", "/") if "#" in label else label
    found = config_kind(platform, stem_source, text) if platform != "other" else None
    if found is not None:
        kind, standard_of = found
        source = "capture"
        meta = {"firmware": _forti_firmware(platform, text)} if platform in ("fortios", "fortiadc") else {}
    else:
        kind, standard_of, source, meta = "opaque", lambda value: _read_standard(platform, value), "read", {}
    try:
        standard = standard_of(text)
        refused = None if isinstance(standard, str) else "no-text"
    except ValueError as error:  # the standard read withholds the output (a refusal, an unsupported format)
        # Every refusal of the standard read is a ValueError (ConfigurationRedactionError, ConfigurationRefusedError,
        # UnsupportedConfigurationFirmware).  Any other exception is a fault of the check or of the code it calls
        # (a changed signature): it reaches strict_file and is reported as an error, never counted as a refusal.
        standard, refused = None, type(error).__name__
    if refused is None:
        return [dict(source=source, platform=platform, kind=kind, meta=meta, standard=standard, label=label)]
    cases = [dict(source=source, platform=platform, kind=kind, meta=meta, standard=None, label=label,
                  standard_refused=refused)]
    if source == "capture":
        # A capture the configuration read refuses (a fragment, an Auditor rule input) can still arrive as the
        # output of an ssh_read query: check it as such.
        cases += _output_cases_as_read(label, platform, text)
    return cases


def _output_cases_as_read(label, platform, text):
    try:
        standard = _read_standard(platform, text)
    except ValueError as error:  # as in _output_cases: only a refusal is a result, any other exception an error
        return [dict(source="read", platform=platform, kind="opaque", meta={}, standard=None, label=label + "#read",
                     standard_refused=type(error).__name__)]
    return [dict(source="read", platform=platform, kind="opaque", meta={}, standard=standard, label=label + "#read")]


def check_case(case):
    """Project one standard text to strict and check strict ⊆ standard, the idempotence and, for a stored version 1
    record, S(x) == x.  Returns the case result without any text."""
    from netops_core.disclosure.strict_projection import RECORD_VERBS
    from netops_core.disclosure.strict_subset import subset_violations
    from netops_core.disclosure_strict import default_layer
    standard, platform, kind, meta = case["standard"], case["platform"], case["kind"], case["meta"]
    layer = default_layer()
    grammar = layer.grammar(platform, kind)
    verbs = (grammar.tables.get(RECORD_VERBS) or ()) if grammar is not None else ()
    result = {key: case.get(key) for key in ("label", "source", "platform", "kind", "standard_refused")}
    result["meta"] = {key: list(value) if isinstance(value, tuple) else value for key, value in meta.items()}
    if standard is None:
        return result
    once = layer.project(platform, kind, standard, meta)
    problems = subset_violations(standard, once.text, once, platform=platform, markers=layer.markers, verbs=verbs,
                                 unparsed_lines=once.unparsed_lines)
    twice = layer.project(platform, kind, once.text, meta)
    if twice.text != once.text:
        problems.append("not idempotent: S(S(x)) != S(x)")
    else:
        problems += ["second pass: " + item for item in subset_violations(
            once.text, twice.text, twice, platform=platform, markers=layer.markers, verbs=verbs, unparsed_lines=twice.unparsed_lines)]
    if case.get("stored_v1") and once.text != standard:
        changed, explained = v1_changes(platform, standard, once)
        if changed:
            result["v1_changed_lines"] = changed[:20]
        if explained:
            result["v1_explained"] = explained
    kinds = {}
    for item in once.provenance:
        kinds[item.kind] = kinds.get(item.kind, 0) + item.source[1] - item.source[0]
    lines = sum(kinds.values()) + once.unparsed_lines
    result.update(lines=lines, hidden=kinds.get("marker", 0) + kinds.get("withheld", 0),
                  partial=kinds.get("values", 0) + kinds.get("record", 0), dropped=once.unparsed_lines,
                  coverage=once.coverage, refused=once.refused, strict_layer=once.strict_layer,
                  violations=problems[:20])
    return result


# Lines of a stored 1.0.17 text that strict may change (the exceptions of the plan): a line that holds a placeholder
# of the standard redaction among other text is hidden whole; the FortiOS activation-code is a secret field now.
_FORTI_DEVIATION = re.compile(r"^[ \t]*set activation-code ")


def v1_changes(platform, standard, projection):
    """(unexplained changed source lines, counts of explained changes) of S(x) != x for a stored 1.0.17 text."""
    from netops_core.disclosure import strict_markers as markers
    from netops_core.disclosure.strict_projection import split_lines
    sources = split_lines(standard)
    outputs = split_lines(projection.text)
    changed, explained = [], {}
    for item, (body, _) in zip(projection.provenance, outputs):
        start, end = item.source
        if item.kind == "same" or (end - start == 1 and body == sources[start][0]):
            continue
        source = sources[start][0]
        if end - start == 1 and markers.contains_placeholder(source):
            reason = "placeholder-line"
        elif end - start == 1 and platform in ("fortios", "fortiadc") and _FORTI_DEVIATION.match(source):
            reason = "forti-activation-code"
        else:
            changed.extend(range(start + 1, end + 1))
            continue
        explained[reason] = explained.get(reason, 0) + 1
    changed.extend(start + 1 for item in projection.dropped for start in range(*item.source))
    return sorted(changed), explained


def strict_file(job):
    relative, component = job
    started = time.monotonic()
    results = []
    try:
        cases = strict_cases(relative)
    except Exception as error:  # a fixture the check cannot read is reported, never skipped silently
        return [{"label": relative, "component": component, "error": type(error).__name__ + ": " + str(error)[:200]}]
    for case in cases:
        case.setdefault("label", relative)
        try:
            result = check_case(case)
        except Exception as error:
            result = {"label": case["label"], "platform": case["platform"], "kind": case["kind"],
                      "error": type(error).__name__ + ": " + str(error)[:200]}
        result["component"] = component
        results.append(result)
    if not cases:
        results.append({"label": relative, "component": component, "source": "none"})
    for result in results:
        result["seconds"] = round(time.monotonic() - started, 3)
    return results


def strict_platform_of(relative):
    """The strict platform a fixture path names (other: none)."""
    return _strict_platform(relative, platform_of(relative))


def strict_jobs(components=None, platforms=None):
    """(relative path, component) of every fixture; ``platforms`` filters by fixture platform (platform_of) or strict
    platform (strict_platform_of)."""
    jobs = []
    for component in components or sorted(STRICT_FIXTURES):
        for path in strict_fixtures(component):
            relative = str(path.relative_to(ROOT))
            if platforms and not {platform_of(relative), strict_platform_of(relative)} & set(platforms):
                continue
            jobs.append((relative, component))
    return jobs


def strict_run(jobs, processes=1):
    if processes > 1 and len(jobs) > 1:
        with Pool(processes) as pool:
            parts = pool.map(strict_file, jobs, chunksize=8)
    else:
        parts = [strict_file(job) for job in jobs]
    return [result for part in parts for result in part]


def strict_summary(results):
    """Counts of the check: cases by source and kind, refusals by reason, violations and the share of hidden lines
    per platform (the visibility report; not a pass/fail criterion)."""
    summary = {"files": len({item["label"].split("#")[0] for item in results}), "cases": 0, "by_source": {},
               "by_kind": {}, "standard_refused": {}, "strict_refused": {}, "coverage": {}, "errors": [],
               "violations": [], "v1_changed": [], "v1_explained": {},
               "visibility": {}}

    def bump(table, key, amount=1):
        table[key] = table.get(key, 0) + amount

    for item in results:
        if item.get("source") == "none":
            bump(summary["by_source"], "no-output")
            continue
        if "error" in item:
            summary["errors"].append([item["label"], item["error"]])
            continue
        summary["cases"] += 1
        bump(summary["by_source"], item["source"])
        bump(summary["by_kind"], item["platform"] + ":" + item["kind"])
        if item.get("standard_refused"):
            bump(summary["standard_refused"], item["source"] + ":" + item["standard_refused"])
            continue
        bump(summary["coverage"], item["coverage"])
        if item.get("refused"):
            bump(summary["strict_refused"], item["platform"] + ":" + item["kind"] + ":" + item["refused"])
        if item["violations"]:
            summary["violations"].append([item["label"], item["platform"], item["kind"], item["violations"][:5]])
        if item.get("v1_changed_lines"):
            summary["v1_changed"].append([item["label"], item["platform"], item["v1_changed_lines"][:10]])
        group = "opaque" if item["kind"] == "opaque" else "config"
        row = summary["visibility"].setdefault(item["platform"], {}).setdefault(
            group, {"cases": 0, "lines": 0, "hidden": 0, "partial": 0, "dropped": 0})
        row["cases"] += 1
        for key in ("lines", "hidden", "partial", "dropped"):
            row[key] += item[key]
        for reason, count in (item.get("v1_explained") or {}).items():
            bump(summary["v1_explained"], reason, count)
    for rows in summary["visibility"].values():
        for row in rows.values():
            row["hidden_share"] = round((row["hidden"] + row["dropped"]) / row["lines"], 4) if row["lines"] else 0.0
    return summary


def catalog_classes():
    """ssh_read queries per profile (READ_QUERIES) by visibility class; a query without the attribute counts as
    opaque (the classification comes with the catalogue)."""
    from netops_helper.query_catalog import READ_QUERIES
    classes = {}
    for profile, queries in READ_QUERIES.items():
        row = classes.setdefault(profile, {})
        for query in queries.values():
            name = getattr(query, "visibility", None) or "opaque (unset)"
            row[name] = row.get(name, 0) + 1
    return classes


def strict_check(args):
    started = time.monotonic()
    jobs = strict_jobs(args.component, args.platform)
    results = strict_run(jobs, max(1, args.jobs))
    summary = strict_summary(results)
    summary["seconds"] = round(time.monotonic() - started, 1)
    summary["catalog"] = catalog_classes()
    from netops_core.disclosure_strict import strict_layer
    document = {"schema": STRICT_SCHEMA, "tool": "scripts/redaction_floor_diff.py --check strict-subset",
                "strict_layer": strict_layer(), "summary": summary, "cases": results}
    if args.report:
        args.report.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    shown = {key: summary[key] for key in ("files", "cases", "by_source", "standard_refused", "strict_refused",
                                           "coverage", "v1_explained", "seconds")}
    print(json.dumps(shown, sort_keys=True), flush=True)
    for platform, rows in sorted(summary["visibility"].items()):
        for group, row in sorted(rows.items()):
            print("visibility %-18s %-6s cases=%-5d lines=%-7d hidden=%-7d partial=%-6d dropped=%-5d "
                  "share=%.1f%%" % (
                platform, group, row["cases"], row["lines"], row["hidden"], row["partial"], row["dropped"],
                100 * row["hidden_share"]), flush=True)
    for label, error in summary["errors"]:
        print("ERROR", label, error, flush=True)
    for label, platform, kind, problems in summary["violations"]:
        print("VIOLATION", label, platform, kind, "; ".join(problems), flush=True)
    for label, platform, lines in summary["v1_changed"]:
        print("V1-CHANGED", label, platform, "lines", lines, flush=True)
    return 1 if summary["violations"] or summary["errors"] or summary["v1_changed"] else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", choices=("strict-subset",),
                        help="instead of a command: project every output fixture to strict and check the subset")
    parser.add_argument("--component", action="append", choices=sorted(STRICT_FIXTURES),
                        help="with --check: only these components (repeatable)")
    parser.add_argument("--platform", action="append",
                        help="with --check: only these platforms, fixture or strict names (repeatable)")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--report", type=Path, help="with --check: write the JSON report here")
    if "--check" in sys.argv[1:]:
        args = parser.parse_args()
        return strict_check(args)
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
