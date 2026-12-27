#!/usr/bin/env python3
"""Replay the captured fixtures through the previous release and the candidate, and compare them.

Release tool, not product code. Each tree runs in its own process with its own source on PYTHONPATH
(`worker`); the tool never copies a parser, it calls the public read path of the tree it runs in:

* `helper_read`: a capture whose manifest (index.json, optionally with the text in captures.json) names the
  file, the command and the exit status. The worker finds the catalogue query of its tree that renders exactly
  this command and runs the Helper read rules over the text (the functions of
  `release/tests/support/parity_record.py`: policy `read_policy.render_read_query`, masking
  `sanitize.redact_response`, state `normalization.output_status`, refusals and the table parsers `tables.parse`).
* `auditor_rule`: a rule fixture of the Auditor (`rules/<rule>/<case>.conf`, with `<case>.policy.json` when
  present), audited like `auditor run --config --policy` (`cli._load_rules`, `cli._audit`, `cli._rule_status`).
* `collector`: a captured FortiSwitch collector session (one directory per SSH session, one file per answer), once per
  managed switch of the session, through the public `auditor collect --json` with a scripted ssh client on PATH that
  answers each command with the session file whose echoed command it is (as the collector tests pair them). Derived
  steps (`derived/`) and live LLDP answers (`live-ro/`) replace their step in a base session of the same controller.
* `identity`: a `get system status` capture (one `Version: Forti...` record) through `verify_identity` and
  `firmware_support` of the tree; for FortiADC also through the Helper `triage_slb` identity step (the plugin
  `config.verify_identity` and the catalogue rule `firmware_support`), all later reads not captured.

With --family xt, replay the indexed EXOS and Fabric Engine reads, offline rule cases, paired identities
and Auditor collectors (using the test transports of each tree). The named Switch Engine evidence includes
Core copies without a vendor token. --list always follows the disjoint path buckets. Other families use the
same inventory and report any inputs without bindings by name.

With --family lx, ru or c9800 (only the Catalyst 9800 capture set, not the rest of Cisco), replay:
* Helper answers whose command is recorded: the scenario files (`captures`), the ZoneFlex transcripts and the files
  listed in a `commands.json` ({file: {command, rc, bytes}}; rc null: the capture has no exit status, as in a PTY;
  the Catalyst 9800 list also names the `source` of each pair). The Catalyst 9800 captures are published samples of
  several documents; their read path starts with the published `show version` of the set, as in the Helper tests.
  They run through the read rules and the read path in the standard and the strict disclosure mode, each also with
  appended synthetic secrets, so that a change of the masking shows on captures that hold no secret themselves. A
  ZoneFlex answer runs in a session of the query that asks for it, with the other captured answers of its WLAN; the
  complete captured WLAN list runs once more in a session of each query that reads it (`wlans`, `clients`).
* Auditor rule cases (with the intent of `linux/variants.json`, or the fixed Ruckus policy below), complete Linux
  snapshots under all rules, and the Unleashed and ZoneFlex collections through `auditor collect --json` with a
  scripted ssh client.

With --family cs, ar or ju (Cisco with the Catalyst 9800 set, Arista, Juniper), replay:
* Helper answers whose command and exit status a manifest records: `index.json` and `index-extra.json` ({key: {command,
  rc, lines|file|text}}, also below `captures`), a `<capture>.json` record next to its capture, and the JSON documents
  that hold the answers themselves (`{profile, captures: [{command, rc, stdout}]}` or `{<profile>/...: {command, rc,
  output}}`). They run like the Catalyst 9800 captures; the identity is the `show version` answer of the same manifest,
  of the same account when it records one. Without it the read path is a gap.
* Auditor rule cases of the four platforms, with the audit intent under which each case is written. A file audit proves
  no section, so each case is also audited as a complete snapshot of a verified profile (`verified`), with the rules
  that depend on each configuration section (`sections`). A positive case whose own rule stays not evaluated is
  listed among the aspects not compared.

An `index.json` of a new Extreme capture directory binds the same way as those of `real/exos/`: the path has to name the
system (`fabric_engine`, `fabric-engine` or `voss`; any other Extreme name is Switch Engine). Below `fabric_engine/`
an entry may hold its answer as `text`. A refused command binds with its recorded exit status like any other answer.

Aspects (plan 6.1): command, parser, state, completeness, rejection, masking, audit, firmware_support. An aspect
the read path of a kind does not produce is recorded as not evaluated (with the reason) in both trees; the report
lists it as a gap ("aspects not compared"), never as a match. A Helper capture gets audit and firmware_support when
an identity capture lies in its directory (the same session); otherwise both are gaps.

An exception counts as an observed refusal only when it is raised inside the product code of the tree and its class
is not a harness error (TypeError, AttributeError, NameError, ImportError, LookupError, ...); anything else is a
harness error and leaves the input incomplete (rc 1).

The only source of declared differences is the reviewed declaration of the release pair (`--pair OLD NEW`), read
with `api_changes.declaration_path` and `api_changes.read` (its `behavior` section).
A difference is declared when an entry has the same aspect, operation (`ssh_read`, `auditor_run`, `auditor_collect`,
`firmware_support`), point (the
query, the table or the rule) and, when it lists families, the OS of the input; when `before`/`after` are objects,
their keys that the aspect also has (at least one) must hold the observed values; any other value must equal the
observed one. Anything else is an undeclared difference.

Results per input: match, declared, undeclared, incomplete (a tree produced no complete record: worker error,
missing result or a missing aspect; or the manifest entry of the identity that the input needs is not valid; never
counted as a match) and unreplayable (with the reason, from the plan or from the worker when no catalogue query
renders the command in either tree).

Usage:
  ft_replay.py run --old TREE --new TREE --pair OLD NEW --out DIR [--python PY] [--family FAMILY]
                   [--commits OLD_SHA NEW_SHA]  (for archives without Git metadata)
  ft_replay.py [--family FAMILY] --list [--root TREE]   (default ft, all includes mixed and unclassified)
  ft_replay.py inventory --root TREE
  ft_replay.py plan --root TREE --out FILE
  ft_replay.py worker --root TREE --plan FILE --inputs TREE --out FILE
  ft_replay.py compare --plan FILE --old FILE --new FILE --declared FILE --out DIR   (FILE: absolute path)
Exit status: 0 no undeclared difference and no incomplete input, 1 otherwise, 2 usage or input error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import traceback
from collections import Counter, defaultdict
from contextlib import ExitStack
from enum import Enum
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import mock

TOOL = Path(__file__).resolve()
SUPPORT = TOOL.parent / "tests" / "support"
SOURCE_ROOTS = ("src", "components/netops-core/src", "components/netops-helper/src",
                "components/netops-auditor/src", "components/netops-admin/src")
ASPECTS = ("command", "parser", "state", "completeness", "rejection", "masking", "audit", "firmware_support")
OPERATION = {"helper_read": "ssh_read", "auditor_run": "auditor_run", "auditor_rule": "auditor_run",
             "collector": "auditor_collect", "identity": "firmware_support"}
NOT_EVALUATED = "not_evaluated"

# --------------------------------------------------------------------------- inventory (files only)

# Vendor tokens below components/netops-X/. A single match selects the family.
FAMILY_TOKENS = {
    "ft": r"forti\w*|fg\d*|fortinet",
    "xt": r"exos|fabric_engine|fabric-engine|voss|edp|extreme",
    "cs": r"cisco|ios|iosxe|nxos|xe|c9800|cdp|fhrp|vpc",
    "ar": r"eos|arista",
    "ju": r"junos|juniper",
    "ru": r"ruckus|zoneflex|unleashed",
    "lx": r"linux",
}
TOKEN = {k: re.compile(r"(^|[_/.\-])(%s)($|[_/.\-])" % v, re.I) for k, v in FAMILY_TOKENS.items()}
PLUGIN_DIR = re.compile(r"/netops_core/plugins/([^/]+)/")
# Fixtures live in the product trees only (task and plan material outside them is never a fixture).
PRODUCT_ROOTS = ("components/", "tests/", "release/", "src/")


def is_fixture(path):
    parts = path.split("/")
    rest = "/".join(parts[2:]) if parts[0] == "components" else path
    if "/src/" in "/" + rest:
        return False
    in_tests = rest.startswith("tests/") or path.startswith("tests/") or "/tests/" in path
    return in_tests and not path.endswith(".py")


def fixture_family(path):
    tail = "/".join(path.split("/")[2:]) if path.startswith("components/") else path
    hits = [k for k, rx in TOKEN.items() if rx.search(tail)]
    return hits[0] if len(hits) == 1 else ("mixed:" + "+".join(hits) if hits else "unclassified")


def is_fortinet(path):
    return not PLUGIN_DIR.search(path) and fixture_family(path) == "ft"


def tree_files(root):
    """Tracked files of a checkout. An export, or a checkout where git is not installed (product image), is walked:
    a clean tree gives the same list."""
    root = Path(root)
    files = None
    if (root / ".git").exists():
        try:
            out = subprocess.run(["git", "-C", str(root), "ls-files"], check=True, capture_output=True, text=True).stdout
            files = out.splitlines()
        except FileNotFoundError:
            pass
    if files is None:
        files = [str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() or p.is_symlink()]
    return sorted(f for f in files if f.startswith(PRODUCT_ROOTS))


C9800_DIR = "components/netops-helper/tests/fixtures/real/c9800_wireless_controller/"
C9800 = "c9800"  # a part of the cs family, selected by its directory


def inventory(root, selected="ft", *, evidence=False):
    def include(path):
        if selected == C9800:
            return path.startswith(C9800_DIR)
        if selected == "ft":
            return is_fortinet(path)
        # Core copies of the named Switch Engine captures do not have a vendor token.
        if evidence and selected == "xt" and SWITCH_ENGINE in path:
            return True
        return selected == "all" or fixture_family(path) == selected

    return [f for f in tree_files(root) if is_fixture(f) and include(f)]


def family(path, os_id):
    if os_id in ("exos", "fabric_engine"):
        return os_id
    low = path.lower()
    if os_id == "fortiadc":
        return "FortiADC"
    if os_id == "fortiswitch" or "fortiswitch" in low:
        return "FortiSwitch"
    if "extender" in low:
        return "FEX"
    if re.search(r"(^|[_/.\-])(wifi|wtp|fortiap|ap|managed-ap|wireless)($|[_/.\-])", low):
        return "FortiAP"
    return "FortiOS"


def os_of(path):
    low = path.lower()
    if fixture_family(path) == "xt" or SWITCH_ENGINE in path:
        return "fabric_engine" if re.search(r"fabric[-_]engine|voss", low) else "exos"
    if "fortiadc" in low or "/adc" in low:
        return "fortiadc"
    if "fortiswitch" in low:
        return "fortiswitch"
    return "fortios"


# --------------------------------------------------------------------------- plan: bindings and reasons

REASONS = {
    "documentation": "Description of a capture (README/PROVENANCE), not an input of a read path.",
    "checksum_list": "Checksum list of a fixture directory (SHA256SUMS), not an input of a read path.",
    "stored_expectation": "Stored expected output of a test (expected.json, catalogue.json), not an input.",
    "manifest": "Manifest of the captures of its directory; replayed as metadata of the bound inputs.",
    "manifest_unused": "Manifest without a complete binding (command, exit status, file) of any file.",
    "binding_incomplete": "A manifest names the capture but lacks the command or the exit status.",
    "binding_unreliable": "The manifest entry and the file disagree (line count) or the file is missing.",
    "capture_without_command": "Helper capture without a recorded command: no manifest and no echoed command in "
                               "the capture (the query would have to be guessed from the file name or PROVENANCE "
                               "text; FortiExtender captures name only an anonymized <serial>).",
    "echo_capture_without_manifest": "Helper capture whose first line is the echoed command, but without a manifest "
                                     "of the exit status, the account and the query parameters.",
    "help_probe": "Session without a step of a managed switch (the CLI help listings that checked the allowlist, "
                  "the line erased after `?`); there is no switch to collect from it.",
    "collector_unbound": "File of a collector capture directory that is neither a step of a session nor a derived "
                         "step with an echoed command of a base session.",
    "admin_write_path": "Input of an Admin write, backup or undo path (device answers of a plan), not a read.",
    "auditor_other": "Auditor input outside the rule fixtures (collector, REST or test scenario) without a manifest "
                     "of the public audit call.",
    "core_corpus": "Core corpus of a unit test (redaction, plugin parity) without a manifest of a public call.",
    "other_unbound": "Fixture without a machine-readable binding to a public read path.",
    "query_not_in_catalogue": "No catalogue query of either tree renders the manifest command (also anonymized "
                              "placeholders such as <serial>).",
    "query_ambiguous": "Several catalogue queries render the manifest command; the query would be guessed.",
    "command_not_recorded": "Capture whose command neither its first line nor its PROVENANCE states for this file (the "
                            "file name is not evidence).",
    "foreign_device": "Capture of a neighbouring switch of another family, kept with the wireless path captures; its "
                      "command is only in the file name.",
    "query_sequence": "The query is a fixed sequence of commands and the capture is one of its answers.",
}
RULE_CASE = re.compile(r"components/netops-auditor/tests/fixtures/rules/(?P<rule>(?P<os>fortios|fortiadc|fortiswitch|exos|fabric-engine|linux|ruckus"
                       r"|cisco-ios|cisco-nxos|arista-eos|juniper-junos)"
                       r"\.[^/]+)/(?P<case>[^/]+?)(?P<policy>\.policy\.json|\.conf)$")
HELPER_FIXTURES = "components/netops-helper/tests/fixtures/"
CLI_OS = ("cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos", "juniper_junos", "juniper_junos_els")
CLI_FAMILIES = ("cs", "ar", "ju")
# Directory of the captures -> catalogue profile
PROFILE = {"fortinet": "fortinet", "fortios": "fortinet", "fortiadc": "fortiadc",
           "exos": "extreme_exos", "extreme_exos": "extreme_exos", **{name: name for name in CLI_OS}}
# Extreme captures with an index that the recorded replays of earlier releases do not bind; the xt inputs stay the same.
UNBOUND_INDEX = HELPER_FIXTURES + "real/lab_endpoints_20261110/exos/"
# Auditor rule prefix -> OS id, where they differ
RULE_OS = {"fabric-engine": "fabric_engine", "cisco-ios": "cisco_ios", "cisco-nxos": "cisco_nxos",
           "arista-eos": "arista_eos", "juniper-junos": "juniper_junos"}


def _json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def _lines(data):
    return len(data.decode("utf-8", "replace").splitlines())


def index_profile(path):
    """The catalogue profile of the captures of an index, from the directory names of its path; None: not bound."""
    if not path.startswith(HELPER_FIXTURES) or path.startswith(UNBOUND_INDEX):
        return None
    directories = path[len(HELPER_FIXTURES):].split("/")[:-1]
    if "nxos" in directories:  # an inventory name, not a platform alias
        return "cisco_nxos"
    named = next((PROFILE[name] for name in directories if name in PROFILE), None)
    if named is None and fixture_family(path) == "xt":
        return "fabric_engine" if os_of(path) == "fabric_engine" else "extreme_exos"
    return named


def helper_bindings(root, files):
    """Inputs bound by index.json (key -> command, rc, lines|file|text); text in <key>.txt/.out, captures.json or the
    index itself. An index may hold its entries below `captures`, and index-extra.json adds to it."""
    root = Path(root)
    inputs, reasons, used = [], {}, set()
    present = set(files)
    for manifest in sorted(f for f in files if f.endswith(("/index.json", "/index-extra.json"))):
        profile = index_profile(manifest)
        directory = manifest.rsplit("/", 1)[0]
        index = _json(root / manifest) if profile else None
        if not isinstance(index, dict):
            continue
        nested = isinstance(index.get("captures"), dict)
        index = index["captures"] if nested else index
        captures = _json(root / directory / "captures.json")
        for key, item in sorted(index.items()):
            if not isinstance(item, dict):
                continue
            named = item.get("file")
            candidates = [named] if named else [key + ".txt", key + ".out"]
            path = next((f"{directory}/{c}" for c in candidates if f"{directory}/{c}" in present), None)
            inline = keys = None
            if isinstance(item.get("text"), str):
                path, keys = manifest, ["captures", key] if nested else [key]
            elif path is None and isinstance(captures, dict) and isinstance(captures.get(key), str):
                path, inline = f"{directory}/captures.json", key
            if path is None:
                continue
            # The key of an answer inside a JSON file that the read of this profile cannot select: never the whole file.
            lost = inline is not None if profile in CLI_OS else keys is not None
            if lost or "command" not in item or "rc" not in item or not isinstance(item.get("command"), str):
                reasons.setdefault(path, "binding_incomplete")
                if inline is not None or keys is not None:
                    reasons[f"{path}#{key}"] = "binding_incomplete"
                continue
            if inline is None and keys is None and not named:
                data = (root / path).read_bytes()
                if item.get("lines") != _lines(data):
                    reasons.setdefault(path, "binding_unreliable")
                    continue
            if profile in CLI_OS:
                inputs.append(cli_read(profile, path, manifest, item, keys, "text"))
            else:
                os_id = "fortiadc" if "/real/fortiadc/" in path else os_of(path)
                inputs.append({
                    "id": path + ("#" + inline if inline else ""), "kind": "helper_read", "files": [path, manifest],
                    "path": path, "key": inline, "profile": profile, "os": os_id,
                    "family": family(path, os_id), "command": item["command"], "rc": item["rc"], "manifest": manifest,
                })
            used.update((path, manifest))
    return inputs, reasons, used


def cli_read(profile, path, manifest, item, keys=None, field=None):
    """A Cisco, Arista or Juniper answer: a file, or the `field` at `keys` of the JSON document `path`."""
    entry = {"id": path, "kind": "helper_read", "os": profile, "profile": profile, "family": fixture_family(path),
             "path": path, "files": list(dict.fromkeys((path, manifest))), "manifest": manifest,
             "command": item["command"], "rc": item["rc"], "session": [item.get("target"), item.get("role")]}
    if keys:
        entry.update(id=path + "#" + "/".join(map(str, keys)), keys=keys, field=field)
    return entry


def document_bindings(root, files, bound):
    """Cisco, Arista and Juniper answers whose command is recorded outside an index: a JSON document with the answers
    in it, or a `<capture>.json` record of one capture that no index binds (`bound`)."""
    inputs, reasons = [], {}
    for path in sorted(files):
        if not (path.startswith(HELPER_FIXTURES) and path.endswith(".json") and fixture_family(path) in CLI_FAMILIES
                and not path.startswith(C9800_DIR)):
            continue
        document = _json(Path(root) / path)
        if not isinstance(document, dict):
            continue
        captures, capture = document.get("captures"), path.removesuffix(".json") + ".txt"
        if isinstance(captures, list) and document.get("profile") in CLI_OS:
            found = [(document["profile"], ["captures", i], item, "stdout") for i, item in enumerate(captures)]
        elif isinstance(document.get("command"), str) and capture in files:
            if capture in bound:
                continue
            profile = index_profile(path)
            if profile and "rc" in document:
                inputs.append(cli_read(profile, capture, path, document))
            else:
                reasons[capture] = "binding_incomplete"
            continue
        else:
            found = [(key.split("/", 1)[0], [key], item, "output") for key, item in document.items()]
        for profile, keys, item, field in found:
            if (profile in CLI_OS and isinstance(item, dict) and isinstance(item.get("command"), str) and "rc" in item
                    and isinstance(item.get(field), str)):
                inputs.append(cli_read(profile, path, path, item, keys, field))
            elif profile in CLI_OS and isinstance(item, dict) and isinstance(item.get(field), str):
                reasons.setdefault(path, "binding_incomplete")
                reasons[path + "#" + "/".join(map(str, keys))] = "binding_incomplete"
    return inputs, reasons


def version_command(profile):
    return "show version | no-more" if profile.startswith("juniper_") else "show version"


def add_cli_identities(entries):
    """The successful `show version` answer of the same manifest and device, of the same account when it has one."""
    versions = defaultdict(list)
    for entry in entries:
        if entry["command"] == version_command(entry["profile"]) and entry["rc"] == 0:
            versions[entry["manifest"], entry["profile"]].append(entry)
    for entry in entries:
        target, role = entry["session"]
        entry["identity"] = None
        options = [v for v in versions[entry["manifest"], entry["profile"]] if v["session"][0] == target]
        version = min(options, key=lambda v: (v["session"][1] != role, v["id"]), default=None)
        if version and "keys" in version:
            entry["identity_keys"] = [*version["keys"], version["field"]]
        elif version:
            entry["identity"] = version["path"]
            entry["files"] = list(dict.fromkeys((*entry["files"], version["path"])))
    for entry in entries:
        del entry["session"]


def rule_bindings(files):
    inputs, used = {}, set()
    for path in files:
        match = RULE_CASE.fullmatch(path)
        if not match or match["policy"] != ".conf":
            continue
        policy = path[:-len(".conf")] + ".policy.json"
        entry = {"id": path, "kind": "auditor_rule", "path": path, "os": match["os"], "rule": match["rule"],
                 "case": match["case"], "policy": policy if policy in files else None,
                 "family": family(path, match["os"])}
        entry["files"] = [path] + ([policy] if entry["policy"] else [])
        if entry["os"] == "fabric-engine":
            entry.update(os="fabric_engine", family="fabric_engine")
        elif entry["os"] in ("linux", "ruckus") or entry["os"] in RULE_OS:
            entry.update(os=RULE_OS.get(entry["os"], entry["os"]), family=fixture_family(path))
        inputs[path] = entry
        used.update(entry["files"])
    return list(inputs.values()), used


ECHO_COMMAND = re.compile(r"^(?:\S+ [#$] )?(?:get|show|diagnose|execute|fnsysctl) \S")


def _first_line(root, path):
    try:
        with open(Path(root) / path, "rb") as handle:
            head = handle.read(4096)
    except OSError:
        return ""
    return _echo(head)


def unbound_reason(path, root=None):
    name = path.rsplit("/", 1)[-1]
    if name.endswith(".md"):
        return "documentation"
    if name == "SHA256SUMS":
        return "checksum_list"
    if name in ("expected.json", "catalogue.json") or name.startswith("expected"):
        return "stored_expectation"
    if name in ("index.json", "index-extra.json", "captures.json", "commands.json", "capture-manifest.json"):
        return "manifest_unused"
    if path.startswith(COLLECTOR_ROOT):
        return "collector_unbound"
    if path.startswith("components/netops-admin/") or "/ft_admin/" in path:
        return "admin_write_path"
    if path.startswith("components/netops-auditor/"):
        return "auditor_other"
    if path.startswith("components/netops-helper/"):
        if root is not None and ECHO_COMMAND.match(_first_line(root, path)):
            return "echo_capture_without_manifest"
        return "capture_without_command"
    if path.startswith("components/netops-core/"):
        return "core_corpus"
    return "other_unbound"


# Collector sessions of the Auditor (FortiSwitch through a FortiGate): one directory per SSH session, one file per
# answer (echoed command, answer, next prompt), `00-login.txt` the first prompt (see the PROVENANCE of the directory).
COLLECTOR_ROOT = "components/netops-auditor/tests/fixtures/fortiswitch/"
STEP_FILE = re.compile(r"\d{3}-[^/]+\.txt")
MANAGED_SWITCH_ECHO = re.compile(r"^show full-configuration switch-controller managed-switch (\S+)$")
LLDP_SUMMARY = "diagnose switch-controller switch-info lldp neighbors-summary "
LLDP_DETAIL = "diagnose switch-controller switch-info lldp neighbors-detail "
LIVE_FILE = re.compile(r"lldp_neighbors_(?P<kind>summary|detail)_serial(?P<n>\d)(?P<rest>[^/]*)\.txt")
BASE_SESSIONS = ("good/ro", "good/sa", "bad/sa")
LOGIN = "<login>"  # the first prompt of a session, written before any command


def _echo(data):
    """The echoed command of an answer: its first line without the echo-wrap artefact (as the collector tests)."""
    head = data.split(b"\n", 1)[0].split(b"\r", 1)[0]
    return head.replace(b" \x08", b"").decode("utf-8", "replace").strip()


def _prompt_of(data):
    return data[data.rfind(b"\n") + 1:]


def collector_sessions(root, files):
    """Session directories under COLLECTOR_ROOT -> {"steps": [file], "login": file, "echoes": {echo: file}}."""
    root = Path(root)
    sessions = defaultdict(lambda: {"steps": [], "login": None})
    for path in files:
        if not path.startswith(COLLECTOR_ROOT):
            continue
        directory, name = path.rsplit("/", 1)
        if name == "00-login.txt":
            sessions[directory]["login"] = path
        elif STEP_FILE.fullmatch(name):
            sessions[directory]["steps"].append(path)
    out = {}
    for directory, item in sessions.items():
        if item["login"] is None or not item["steps"]:
            continue
        echoes, echo_of = {}, {}
        for path in sorted(item["steps"]):
            echo_of[path] = _echo((root / path).read_bytes())
            echoes.setdefault(echo_of[path], path)
        out[directory] = dict(item, steps=sorted(item["steps"]), echoes=echoes, echo_of=echo_of)
    return out


def _serials(session):
    return sorted({m.group(1) for echo in session["echoes"] for m in [MANAGED_SWITCH_ECHO.match(echo)] if m})


def collector_bindings(root, files):
    """Sessions (one input per managed switch), derived steps and live LLDP answers replayed in a base session."""
    root = Path(root)
    present = set(files)
    sessions = collector_sessions(root, files)
    inputs, reasons, used = [], {}, set()

    def controller_of(directory):
        return directory[len(COLLECTOR_ROOT):].split("/", 1)[0]

    def serves(session, serial, live, replace):
        """{file: command whose answer the file supplies in session_answers, LOGIN, or None when the file is bound
        but never served (a later step with the echo of an earlier one, or a step replaced by the input)}."""
        replaced = replace["echo"] if replace else None
        out = {session["login"]: LOGIN}
        for path in session["steps"]:
            echo = session["echo_of"][path]
            out[path] = echo if session["echoes"][echo] == path and echo != replaced else None
        if live:
            summary = session["echoes"].get(LLDP_SUMMARY + serial)
            detail = LLDP_DETAIL + serial
            refused = summary is not None and b"Unknown action 0" in (root / summary).read_bytes().partition(
                b"\r\r\n")[2]
            out[live] = detail if summary and not refused and detail not in session["echoes"] else None
        if replace:
            out[replace["file"]] = replace["echo"]
        return out

    def entry(input_id, directory, serial, serials, replace=None, files_=()):
        session = sessions[directory]
        live = f"{COLLECTOR_ROOT}{controller_of(directory)}/live-ro/lldp_neighbors_detail_serial{serial[-1]}.txt"
        live = live if live in present and "/ha-secondary/" not in directory else None
        return {"id": input_id, "kind": "collector", "os": "fortiswitch", "family": "FortiSwitch",
                "session": directory, "login": session["login"], "steps": session["steps"], "serial": serial,
                "known": [s for s in serials if s != serial], "live_detail": live, "replace": replace,
                "files": sorted({session["login"], *session["steps"], *([live] if live else []), *files_}),
                "serves": serves(session, serial, live, replace)}

    for directory, session in sorted(sessions.items()):
        serials = _serials(session)
        if not serials:
            for path in (session["login"], *session["steps"]):
                reasons[path] = "help_probe"
            continue
        for serial in serials:
            item = entry(f"{directory}#{serial}", directory, serial, serials)
            inputs.append(item)
            used.update(item["files"])
    bases = {d: s for d, s in sessions.items() if _serials(s)}
    for path in files:
        if not path.startswith(COLLECTOR_ROOT) or path in used or path in reasons:
            continue
        rest = path[len(COLLECTOR_ROOT):]
        parts = rest.split("/")
        if parts[0] == "derived" and len(parts) == 3:
            controller, data = parts[1], (root / path).read_bytes()
            echo, prompt = _echo(data), _prompt_of(data)
            candidates = [f"{COLLECTOR_ROOT}{controller}/{b}" for b in BASE_SESSIONS]
            candidates = [d for d in candidates if d in bases and echo in bases[d]["echoes"]]
            same_prompt = [d for d in candidates
                           if _prompt_of((root / bases[d]["login"]).read_bytes()).strip() == prompt.strip()]
            base = (same_prompt or candidates or [None])[0]
            if base is None:
                continue
            serials = _serials(bases[base])
            serial = next((s for s in serials if s in echo), serials[0] if serials else None)
            if serial is None:
                continue
            item = entry(path, base, serial, serials, {"echo": echo, "file": path, "how": "step"}, [path])
            inputs.append(item)
            used.add(path)
        elif len(parts) == 3 and parts[1] == "live-ro" and LIVE_FILE.fullmatch(parts[2]):
            match = LIVE_FILE.fullmatch(parts[2])
            if match["kind"] != "summary":
                continue  # the detail answers are part of the sessions (see `entry`)
            base = f"{COLLECTOR_ROOT}{parts[0]}/good/ro"
            if base not in bases:
                continue
            serials = _serials(bases[base])
            serial = next((s for s in serials if s.endswith(match["n"])), None)
            if serial is None or LLDP_SUMMARY + serial not in bases[base]["echoes"]:
                continue
            item = entry(path, base, serial, serials, {"echo": LLDP_SUMMARY + serial, "file": path, "how": "live"},
                         [path])
            inputs.append(item)
            used.add(path)
    return inputs, reasons, used


# Identity captures (`get system status`): replayed through verify_identity and firmware_support of each tree.
IDENTITY_NAME = re.compile(r"(?:^|[-_])(?:status|system[-_]status|get[-_]system[-_]status|version)\.(?:txt|out)$")
VERSION_RECORD = re.compile(r"Version:\s*(Forti[A-Za-z]+)[-\w]* v\d")


def identity_text(root, path):
    """The identity capture of a file (one `Version: Forti…` record), or None."""
    if not IDENTITY_NAME.search(path.rsplit("/", 1)[-1]):
        return None
    try:
        text = (Path(root) / path).read_bytes().decode("utf-8", "replace")
    except OSError:
        return None
    records = VERSION_RECORD.findall(text)
    return text if len(records) == 1 else None


def identity_bindings(root, files, taken):
    inputs = []
    for path in files:
        if path in taken or path.startswith(COLLECTOR_ROOT):
            continue
        text = identity_text(root, path)
        if text is None:
            continue
        product = VERSION_RECORD.search(text).group(1)
        os_id = "fortiadc" if product == "FortiADC" else "fortios"
        inputs.append({"id": path, "kind": "identity", "path": path, "os": os_id, "files": [path],
                       "family": family(path, os_id), "product": product})
    return inputs


def directory_identity(root, files, path):
    """An identity capture in the directory of a Helper capture (the same session), or None."""
    directory = path.rsplit("/", 1)[0]
    for other in sorted(files):
        if other.rsplit("/", 1)[0] == directory and other != path and identity_text(root, other) is not None:
            return other
    return None


SWITCH_ENGINE = "/switch-engine_33.7.1.6-patch1-32/"
XT_CORE = "components/netops-core/tests/fixtures/"
XT_HELPER = "components/netops-helper/tests/fixtures/"
XT_AUDITOR = "components/netops-auditor/tests/fixtures/"
XT_LOG = ("show log messages nvram severity warning starting date 12/05/2026 time 00:00:00 "
          "ending date 12/05/2026 time 23:59:59")


def _fabric_captures(data, keys=()):
    if isinstance(data, dict):
        if isinstance(data.get("command"), str) and isinstance(data.get("text"), str):
            yield keys, data
        else:
            for key, value in data.items():
                yield from _fabric_captures(value, (*keys, key))


def xt_bindings(root, files, reasons, unbound):
    """Pairs and commands documented by the Switch Engine and Fabric Engine capture sets. An answer in an index.json
    has the exit status recorded there, without one it goes to `unbound`; the other documents hold only successful
    reads and record none."""
    inputs = []

    def add(kind, os_id, paths, suffix="", **fields):
        if files.issuperset(paths):
            inputs.append(dict(id=paths[0] + suffix, kind=kind, os=os_id, family=os_id,
                               path=paths[0], files=list(dict.fromkeys(paths)), **fields))

    for path in sorted(files):
        if path.startswith(XT_HELPER + "real/switch_services_exos_") and path.endswith("/commands.json"):
            for key, item in (_json(Path(root) / path) or {}).items():
                answer = path.removesuffix("commands.json") + key + ".out"
                if answer not in files:
                    continue
                if not isinstance(item, dict) or not isinstance(item.get("command"), str) or "rc" not in item:
                    reasons[answer] = "binding_incomplete"
                elif item.get("bytes") != (Path(root) / answer).stat().st_size:
                    reasons[answer] = "binding_unreliable"
                else:
                    add("helper_read", "exos", [answer, path], command=item["command"], rc=item["rc"],
                        profile="extreme_exos")
        if path.startswith(XT_HELPER + "fabric_engine/") and path.endswith(".json"):
            for keys, item in _fabric_captures(_json(Path(root) / path)):
                suffix = "#" + "/".join(keys)
                if path.endswith("/index.json") and "rc" not in item:
                    unbound[path + suffix] = "binding_incomplete"
                    continue
                add("helper_read", "fabric_engine", [path], suffix, keys=list(keys),
                    profile="fabric_engine", command=item["command"], rc=item.get("rc", 0))
        if path.startswith(XT_HELPER + "real/exos/") and path.endswith("/version.txt"):
            add("identity", "exos", [path, path.removesuffix("version.txt") + "switch.txt"], "#identity")
        if path.startswith(XT_CORE + "fabric-engine-") and re.search(r"/sys-info(-4220)?\.txt$", path):
            add("identity", "fabric_engine", [path, path.replace("sys-info", "software")])
    for directory in (XT_CORE.rstrip("/") + SWITCH_ENGINE, XT_HELPER + "real/exos" + SWITCH_ENGINE):
        for model in ("4220", "5320"):
            version, switch = (directory + model + name for name in ("-version.out", "-switch.out"))
            add("identity", "exos", [version, switch], "#identity")
            commands = {version: "show version", switch: "show switch"}
            if model == "4220":
                # Same negative transport case as the public log_history test.
                commands.update({directory + name: XT_LOG
                                 for name in ("4220-log-nvram-warning.out", "log-iso-date-refused.out")})
            for path, command in commands.items():
                add("helper_read", "exos", [path, version, switch], command=command, rc=0,
                    profile="extreme_exos", identity=version, switch=switch)
            if directory.startswith(XT_HELPER):
                for dump in sorted(files):
                    if dump.startswith(XT_AUDITOR + "exos-switch-engine/" + model) and dump.endswith(".conf"):
                        add("collector", "exos", [dump, version, switch])
    core = XT_CORE + "fabric-engine-9.3.1.0/"
    live = XT_AUDITOR + "fabric-engine/"
    add("collector", "fabric_engine",
        [live + f for f in ("running-defaults.conf", "running-verbose.conf", "ntp-down.txt", "vist-empty.txt",
                            "access-policy-disabled.txt")] +
        [core + f for f in ("sys-info.txt", "software.txt", "cli-info.txt", "boot-flags.txt")])
    return inputs


# Linux, Ruckus and Catalyst 9800: what the scenario files, transcripts, manifests and rule cases record.
AUDITOR_FIXTURES = "components/netops-auditor/tests/fixtures/"
DEVICE_OS = ("linux", "ruckus", "ruckus_unleashed", "ruckus_zoneflex", *CLI_OS)
LINUX_VARIANTS = AUDITOR_FIXTURES + "linux/variants.json"
UNLEASHED_LIVE = AUDITOR_FIXTURES + "ruckus-unleashed-live/"
UNLEASHED_COMMANDS = {"show sysinfo": "show_sysinfo.out", "show wlan all": "show_wlan_all.out",
                      "show config": "show_config.out", "show mgmt-acl all": "show_mgmt_acl_all.out"}
ZONEFLEX_AUDIT = AUDITOR_FIXTURES + "ruckus-zoneflex/baseline.json"
ZONEFLEX_CORE = "components/netops-core/tests/fixtures/ruckus-zoneflex/pty.json"
ZONEFLEX_HELPER = HELPER_FIXTURES + "ruckus-zoneflex/pty.json"
ZONEFLEX_SECURITY = HELPER_FIXTURES + "ruckus-zoneflex/security-live.json"
# The Helper query that asks for a ZoneFlex answer; `wlan` narrows the captured WLAN list to that one WLAN.
ZONEFLEX_QUERY = ((re.compile(r"get (?:ssid|encryption|pmf) (?P<wlan>wlan\d+)"), "wlans"),
                  (re.compile(r"get station (?P<wlan>wlan\d+) list all"), "clients"),
                  (re.compile(r"get snmp(?:v3)?"), "snmp"))
ZONEFLEX_LIST = "get wlanlist"
ZONEFLEX_LIST_QUERIES = ("wlans", "clients")  # each is replayed over the complete captured list, too
# Directories with a commands.json manifest and the Helper profile of their captures
MANIFESTS = (
    (re.compile(re.escape(HELPER_FIXTURES) + r"real/linux[^/]*/commands\.json"), "linux"),
    (re.compile(re.escape(HELPER_FIXTURES) + r"(?:real/ruckus_history_\d+|ruckus_wireless_\w+)/commands\.json"),
     "ruckus_unleashed"),
    (re.compile(re.escape(C9800_DIR) + r"commands\.json"), "cisco_xe"),
)


def device_bindings(root, files, rules):
    """(inputs, reasons) of the lx and ru families and the Catalyst 9800 set; adds the intent to Linux rule cases."""
    root = Path(root)
    inputs, reasons = [], {}

    def add(kind, os_id, paths, suffix="", **fields):
        if files.issuperset(paths):
            inputs.append(dict(id=paths[0] + suffix, kind=kind, os=os_id, family=fixture_family(paths[0]),
                               path=paths[0], files=list(dict.fromkeys(paths)), **fields))

    for path in sorted(files):
        if re.fullmatch(re.escape(HELPER_FIXTURES) + r"real/scenarios/linux_[^/]*\.json", path):
            scenario = _json(root / path) or {}
            version = ((scenario.get("environment") or {}).get("version") or {}).get("stdout")
            for index, item in enumerate(scenario.get("captures") or ()):
                add("helper_read", item["platform"], [path], f"#{index}/{item['command']}", profile=item["platform"],
                    keys=["captures", index], field="stdout", command=item["command"], rc=item["rc"],
                    identity_keys=["environment", "version", "stdout"] if version else None)
        profile = next((name for rx, name in MANIFESTS if rx.fullmatch(path)), None)
        if profile:
            directory = path.rsplit("/", 1)[0] + "/"
            listed = _json(root / path) or {}
            identity_command = {"ruckus_unleashed": "show sysinfo", "cisco_xe": "show version"}.get(profile)
            broken = {}  # {file: reason}: only an entry that agrees with its file may bind or serve as the identity
            for name, item in sorted(listed.items()):
                answer = directory + name
                if not isinstance(item.get("command"), str) or "rc" not in item:
                    broken[answer] = "binding_incomplete"
                elif answer not in files or item.get("bytes") != (root / answer).stat().st_size:
                    broken[answer] = "binding_unreliable"
            identities = [directory + name for name, item in sorted(listed.items())
                          if identity_command and item.get("command") == identity_command]
            shared = next((answer for answer in identities if answer not in broken), None)
            lost = identities[0] if identities and shared is None else None
            for name, item in sorted(listed.items()):
                answer = directory + name
                if lost and (answer == lost or answer not in broken):
                    # The recorded identity is not usable: neither it nor the reads that need it can be replayed.
                    add("helper_read", profile, [path] if answer not in files else [answer, path], profile=profile,
                        command=item["command"], rc=item.get("rc"),
                        incomplete={"reason": broken[lost], "identity": lost})
                    inputs[-1].update(id=answer, path=answer)
                elif answer in broken:
                    reasons[answer] = broken[answer]
                else:
                    add("helper_read", profile, [answer, path] + ([shared] if shared else []), profile=profile,
                        command=item["command"], rc=item["rc"], identity=shared)
        if re.fullmatch(re.escape(AUDITOR_FIXTURES) + r"linux/live/[^/]+\.snapshot", path):
            add("auditor_run", "linux", [path], rule="snapshot", policy=None)
    transcript = [ZONEFLEX_HELPER, ZONEFLEX_CORE, ZONEFLEX_AUDIT]
    captured = {(): _json(root / ZONEFLEX_HELPER) or {}} if ZONEFLEX_HELPER in files else {}
    if ZONEFLEX_SECURITY in files:
        captured.update({("shapes", shape): answers for shape, answers in
                         ((_json(root / ZONEFLEX_SECURITY) or {}).get("shapes") or {}).items()})
    for keys, answers in captured.items():
        path = ZONEFLEX_SECURITY if keys else ZONEFLEX_HELPER
        for command in sorted(answers):
            match, query = next(((m, q) for rx, q in ZONEFLEX_QUERY if (m := rx.fullmatch(command))), (None, None))
            if match:
                add("helper_read", "ruckus_zoneflex", [path, *transcript], "#" + "/".join((*keys, command)),
                    profile="ruckus_zoneflex", shape=list(keys), command=command, query=query,
                    wlan=match.groupdict().get("wlan"))
    if () in captured:
        for query in ZONEFLEX_LIST_QUERIES:
            add("helper_read", "ruckus_zoneflex", transcript, f"#{query}/{ZONEFLEX_LIST}", profile="ruckus_zoneflex",
                shape=[], command=ZONEFLEX_LIST, query=query, wlan=None)
    add("collector", "ruckus_unleashed", [UNLEASHED_LIVE + name for name in UNLEASHED_COMMANDS.values()], "#collect")
    add("collector", "ruckus_zoneflex", [ZONEFLEX_AUDIT, ZONEFLEX_CORE], "#collect")
    variants = (_json(root / LINUX_VARIANTS) or {}) if LINUX_VARIANTS in files else {}
    for entry in rules:
        if entry["os"] == "linux" and (variants.get(entry["rule"].removeprefix("linux.")) or {}).get("intent"):
            entry["intent"] = LINUX_VARIANTS
            entry["files"].append(LINUX_VARIANTS)
    for path in files:
        if path.startswith(HELPER_FIXTURES + "ruckus_wireless_path/switch-"):
            reasons[path] = "foreign_device"
        elif path.startswith(HELPER_FIXTURES + "real/linux-") and path.endswith("/rc.txt"):
            reasons[path] = "manifest"  # the exit statuses of the captures of its directory
        elif path.startswith(HELPER_FIXTURES) and path.endswith((".out", ".txt")) and (
                path.startswith(C9800_DIR) or fixture_family(path) in ("lx", "ru")):
            reasons.setdefault(path, "command_not_recorded")
    return inputs, reasons


def make_plan(root, selected="ft"):
    files = inventory(root, selected, evidence=True)
    present = set(files)
    helper, reasons, used = helper_bindings(root, files)
    if selected not in ("ft", "xt"):
        documents, document_reasons = document_bindings(root, present, used)
        helper += documents
        reasons.update(document_reasons)
        used.update(f for e in documents for f in e["files"])
        add_cli_identities([e for e in helper if e["os"] in CLI_OS])
    # Answers left out of a JSON file whose other answers are bound: the file itself is not unreplayable.
    unbound = {key: reason for key, reason in sorted(reasons.items()) if "#" in key and key.split("#")[0] in used}
    for entry in helper:
        if entry["os"] in CLI_OS:
            continue
        if entry["os"] == "exos":
            directory = entry["path"].rsplit("/", 1)[0]
            entry["identity"] = next((directory + name for name in ("/version.txt", "/version.out")
                                      if directory + name in present), None)
        else:
            entry["identity"] = directory_identity(root, files, entry["path"])
        if entry["identity"]:
            entry["files"] = sorted(set(entry["files"]) | {entry["identity"]})
    rules, rule_files = rule_bindings(present)
    used |= rule_files
    collector, collector_reasons, collector_files = collector_bindings(root, files)
    used |= collector_files
    reasons.update(collector_reasons)
    identities = identity_bindings(root, [f for f in files if is_fortinet(f)], used)
    if selected in ("xt", "all"):
        extra = xt_bindings(root, present, reasons, unbound)
        used.update(f for e in extra for f in e["files"])
        identities.extend(extra)
    if selected not in ("ft", "xt"):
        extra, extra_reasons = device_bindings(root, present, rules)
        used.update(f for e in extra + rules for f in e["files"])
        reasons.update(extra_reasons)
        identities.extend(extra)
    used |= {entry["path"] for entry in identities}
    unreplayable = {}
    for path in files:
        if path in used:
            continue
        unreplayable[path] = reasons.get(path) or unbound_reason(path, root)
    # A manifest that bound an input is part of it; captures.json bound by key is the input file itself.
    inputs = helper + rules + collector + identities
    plan = {"files": files, "inputs": sorted(inputs, key=lambda e: e["id"]), "unreplayable": unreplayable}
    if unbound:
        plan["unbound_answers"] = unbound
    if selected != "ft":
        plan["family"] = selected
    return plan


# --------------------------------------------------------------------------- worker (runs inside one tree)

def sha(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                                     default=str).encode()).hexdigest()


ADDRESS = re.compile(r" at 0x[0-9a-fA-F]+")


def stable(value, depth=0):
    """A JSON form of a parsed result that does not depend on object identity."""
    if depth > 60:
        return "<deep>"
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Enum):
        return stable(value.value, depth + 1)
    if isinstance(value, bytes):
        return {"bytes_sha256": hashlib.sha256(value).hexdigest()}
    if isinstance(value, dict):
        return {str(k): stable(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [stable(v, depth + 1) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((stable(v, depth + 1) for v in value), key=lambda v: json.dumps(v, sort_keys=True, default=str))
    fields = getattr(value, "__dataclass_fields__", None)
    if fields is not None:
        return {"__type__": type(value).__name__, **{k: stable(getattr(value, k, None), depth + 1) for k in fields}}
    slots = getattr(type(value), "__slots__", None)
    if hasattr(value, "__dict__") or slots:
        names = list(vars(value)) if hasattr(value, "__dict__") else list(slots)
        return {"__type__": type(value).__name__, **{k: stable(getattr(value, k, None), depth + 1) for k in names}}
    return ADDRESS.sub("", repr(value))


def _error(exc):
    return {"error": type(exc).__name__, "error_sha256": hashlib.sha256(str(exc).encode()).hexdigest()}


# Errors of a call itself (a changed signature, a missing attribute or module, a lookup bug): never a refusal of the
# product, always a harness error (the input is incomplete, rc 1).
HARNESS_ERRORS = (TypeError, AttributeError, NameError, ImportError, AssertionError, LookupError, RecursionError,
                  SyntaxError)
HARNESS_ERROR_NAMES = frozenset(cls.__name__ for cls in HARNESS_ERRORS) | {
    "KeyError", "IndexError", "ModuleNotFoundError", "UnboundLocalError"}
_PRODUCT_ROOTS = []


class HarnessError(Exception):
    """A failure of the replay harness (not of the product): the input is incomplete."""


def product_roots(root):
    return [str((Path(root) / r).resolve()) + os.sep for r in SOURCE_ROOTS]


def refusal(exc, roots=None):
    """The record of a product refusal: an error raised inside the product code of this tree whose class is not a
    harness error. Anything else raises HarnessError, so a broken call is never counted as a matching refusal."""
    roots = _PRODUCT_ROOTS if roots is None else roots
    if isinstance(exc, HARNESS_ERRORS) or not isinstance(exc, Exception):
        raise HarnessError("%s in the harness call" % type(exc).__name__) from exc
    frames = traceback.extract_tb(exc.__traceback__)
    origin = str(Path(frames[-1].filename).resolve()) if frames else ""
    if not any(origin.startswith(root) for root in roots):
        raise HarnessError("%s raised outside the product code" % type(exc).__name__) from exc
    return _error(exc)


def _text(inputs_root, entry):
    data = (Path(inputs_root) / entry["path"]).read_bytes()
    if "keys" in entry:
        item = json.loads(data)
        for key in entry["keys"]:
            item = item[key]
        return item[entry.get("field", "text")]
    if entry.get("key"):
        return json.loads(data)[entry["key"]]
    return data.decode("utf-8", "replace")


def _query_for(pr, profile, command):
    from netops_helper.query_catalog import READ_QUERIES
    from netops_helper.query_catalog.model import SequenceQuery
    catalog = READ_QUERIES[profile]
    match = [m for m in pr.najdi_dotaz(catalog, command) if not m[2] and pr.vykresli(profile, m[0], m[1])[0] == command]
    if len(match) > 1:
        match = [m for m in match if not m[1]] or match
    if not match:
        sequence = [m for m in pr.najdi_dotaz(catalog, command) if m[2]]
        return None, "query_sequence" if sequence else "query_not_in_catalogue"
    if len(match) > 1:
        return None, "query_ambiguous"
    if isinstance(catalog[match[0][0]], SequenceQuery):
        return None, "query_sequence"
    return match[0], None


def _harness_in(records):
    """Errors that the shared read rules recorded as results; a harness error class is never a result."""
    for item in records:
        if isinstance(item, dict) and item.get("error") in HARNESS_ERROR_NAMES:
            raise HarnessError("%s recorded by the read rules" % item["error"])


def identity_support(os_id, status):
    """verify_identity + firmware_support of this tree for a `get system status` capture."""
    if os_id == "fortiadc":
        from netops_core.plugins.ft.disclosure import config_fortiadc as config
    else:
        from netops_core.plugins.ft.disclosure import config_fortios as config
    try:
        found, identity = config.verify_identity(status)
    except Exception as exc:
        return {"verify_identity": {"refused": refusal(exc)}}
    try:
        support = config.firmware_support(found)
    except Exception as exc:
        support = {"refused": refusal(exc)}
    return {"verify_identity": {"found": stable(found), "identity": stable(identity)},
            "firmware_support": stable(support)}


IDENTITY_COMMAND = "get system status"
PAGE_LENGTHS = ("total_bytes", "returned_bytes")  # reported by the product with every page, next to content_sha256


def query_path(pr, entry, query, parameters, text, identity):
    """The Helper read path (`read_visibility.ssh_read`: policy, read, redaction, audit, firmware_support) with the
    transport answering the identity capture of the session and the capture itself; nothing else is answered."""
    from netops_core import security_modes
    from netops_helper import disclosure, engine, read_visibility
    version_command = "show version" if entry["os"] == "exos" else IDENTITY_COMMAND
    replies = {version_command: (0, identity), entry["command"]: (entry["rc"], text)}
    if "switch_text" in entry:
        replies["show switch"] = (0, entry["switch_text"])
        replies["show log messages nvram"] = (0, text)
    asked, audit = [], []

    def transport(_auth, _profile, command, **_kwargs):
        asked.append(command)
        if command not in replies:
            raise TimeoutError("replay: the session has no capture of this command")
        return replies[command]

    def record(event, **fields):
        if entry["os"] == "exos" and fields.get("platform") == entry["profile"]:
            fields["platform"] = {"same_as_normalized_profile": True}
        audit.append({"event": event, "keys": sorted(fields),
                      "fields_sha256": pr.sha_obj(pr.normalizuj(json.loads(json.dumps(fields, default=str))))})

    boundary = "_exec_read" if entry["os"] == "exos" else "read_from_device"
    saved = getattr(engine, boundary), engine.record
    setattr(engine, boundary, transport)
    engine.record = record
    try:
        target = pr._cil(entry["profile"], query, parameters)
        with disclosure.use(disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "standard"})):
            page = read_visibility.ssh_read(target, "wire-test", entry["profile"], query, parameters or None, 0,
                                            pr.STRANKA_BAJTU, None)
    except Exception as exc:
        failure = refusal(exc)
        return {"asked": asked, "events": audit, "refused": failure}, {"refused": failure}
    finally:
        setattr(engine, boundary, saved[0])
        engine.record = saved[1]
    first = pr.normalizuj(json.loads(json.dumps(page, default=str)))
    entry["read_page"] = page
    if entry["os"] == "exos":
        entry["read_state"] = {"result_platform": first.get("platform"), "read_status": first.get("status"),
                               "read_complete": first.get("complete")}
    return ({"asked": asked if entry["os"] == "exos" else sorted(set(asked)), "events": audit,
             "ok": first.get("ok"), "error_code": first.get("error_code")},
            first.get("firmware_support"))


def replay_helper(pr, entry, text, inputs_root):
    if entry["command"] == XT_LOG:
        found = ("log_history", {"source": "nvram", "severity": "warning", "begin_date": "2026-12-05",
                                 "begin_time": "00:00:00", "end_date": "2026-12-05", "end_time": "23:59:59"}, False)
    else:
        found, reason = _query_for(pr, entry["profile"], entry["command"])
    if found is None:
        return {"unreplayable": reason}
    query, parameters, _ = found
    identity = (Path(inputs_root) / entry["identity"]).read_bytes().decode("utf-8", "replace") \
        if entry.get("identity") else None
    tables = pr.tabulky_dotazu(entry["profile"], query)
    if entry["os"] == "exos":
        # BINDINGS includes query selectors. The parser takes the public table, not a selector.
        from netops_helper import sanitize, tables as table_api
        public = {"route_all": "route", "route_v6": "route", "neighbor_l3_v6": "neighbor_l3"}
        out = pr.zpracuj(entry["profile"], query, parameters, entry["command"], entry["rc"], [], text)
        masked = sanitize.redact_response(text, ())
        for table in sorted({public.get(t, t) for t in tables}):
            parsed = pr.normalizuj(table_api.parse(entry["profile"], table, query, masked,
                                                  rc=entry["rc"], command=entry["command"]))
            # The profile ID is compared separately under state.normalized_profile.
            if parsed.get("profile") == entry["profile"]:
                parsed["profile"] = {"same_as_normalized_profile": True}
            out["parse"].append({"table": table, "status": parsed.get("status"),
                                 "complete": (parsed.get("coverage") or {}).get("complete"),
                                 "result_sha256": pr.sha_obj(parsed)})
    else:
        out = pr.zpracuj(entry["profile"], query, parameters, entry["command"], entry["rc"], tables, text)
    _harness_in(out["parse"])
    gap = {NOT_EVALUATED: "no identity capture (`get system status`) in the directory of the capture: the read "
                          "path writes its audit event and firmware_support only after a verified identity"}
    state = {"status": out["status"], "parse_status": [p.get("status") for p in out["parse"]]}
    if entry["os"] in ("exos", "fabric_engine"):
        state["normalized_profile"] = entry["profile"]
        gap = {NOT_EVALUATED: "no paired identity capture for this query"}
    if identity is None:
        audit, support = gap, gap
    elif entry["os"] == "exos":
        from netops_core import firmware_warnings
        if entry.get("switch"):
            entry["switch_text"] = (Path(inputs_root) / entry["switch"]).read_text()
        with firmware_warnings.firmware_result() as finish:
            audit, support = query_path(pr, entry, query, parameters, text, identity)
            support = {"read": support, "warnings": finish({}).get("warnings", [])}
        state.update(entry.get("read_state", {}))
    else:
        audit, read_support = query_path(pr, entry, query, parameters, text, identity)
        support = dict(identity_support(entry["os"], identity), read=stable(read_support))
    completeness, masking = {"complete": [p.get("complete") for p in out["parse"]]}, out["masking"]
    if "read_page" in entry:
        completeness.update({k: entry["read_page"].get(k) for k in PAGE_LENGTHS})
        masking = dict(masking, content_sha256=entry["read_page"].get("content_sha256"))
    return {"point": query, "aspects": {
        "command": {"query": query, "parameters": parameters, "policy": out["policy"]},
        "parser": [{k: v for k, v in item.items() if k != "complete"} for item in out["parse"]],
        "state": state,
        "completeness": completeness,
        "rejection": out["refusal"],
        "masking": masking,
        "audit": audit,
        "firmware_support": support,
    }}


# --- Linux, Ruckus and Catalyst 9800

# The operator policy under which the Ruckus rule cases are written (an input of the audit, not a device answer).
RUCKUS_POLICY = {"version": 1, "platform": "ruckus", "wpa3_required": True, "pmf_required": True,
                 "minimum_firmware": "200.15.6.212.27", "management_prefixes": ["192.0.2.0/25"]}


# Synthetic secrets in the Unleashed layout (the value is one of parity_record.ZNAME_TAJEMSTVI).
RUCKUS_PROBE = ("  Password= synthetic-canary\n  Passphrase = synthetic-canary\n"
                "  RW Community= synthetic-canary\n  Shared Secret= synthetic-canary\n")


# The edge port and the values of the audit intent under which the Cisco, Arista and Juniper rule cases are written
# (an input of the audit, not a device answer): (port, management prefix, native VLAN, snooping VLANs, trusted ports).
CLI_CASES = {
    "cisco-ios": ("GigabitEthernet0/1", "192.0.2.0/24", 40, [20, 22, 30], []),
    "cisco-nxos": ("Ethernet1/1", "192.0.2.0/24", 20, [20], ["Ethernet1/1"]),
    "arista-eos": ("Ethernet12", "192.0.2.0/24", 20, [21], ["Ethernet12"]),
    "juniper-junos": ("ge-0/0/1", "198.51.100.0/24", 20, [20], []),
}


def cli_intent(rule):
    """The audit intent of a Cisco, Arista or Juniper rule case; None: the rule needs none."""
    platform, _, name = rule.partition(".")
    port, prefix, native, vlans, trusted = CLI_CASES[platform]
    ports = {"services.edge-discovery": {"role": "edge", "discovery_allowed": False},
             "l2.bpdu-guard": {"role": "edge"},
             "l2.default-vlan": {"role": "edge", "default_vlan_allowed": False},
             "l2.trunk-native": {"role": "trunk", "native_vlan": native},
             "l2.storm-control": {"role": "edge", "storm_control_required": True},
             "ports.unused-up": {"role": "unused"}}
    if name in ports:
        return {"ports": {port: ports[name]}}
    return {"mgmt.access-acl": {"management_prefixes": [prefix]},
            "aaa.external-login": {"external_aaa_required": True},
            "time.ntp-auth": {"ntp_auth_required": True},
            "logging.syslog-level": {"syslog_severity": "info"},
            "l2.dhcp-snooping": {"dhcp_snooping_vlans": vlans, "trusted_dhcp_ports": trusted}}.get(name)


class ProvenSections(dict):
    """Every configuration section visible to a verified profile, except the unproven `hidden` one; `asked` collects
    the names the product asks for."""

    def __init__(self, visible, unproven, hidden=None):
        super().__init__(any=visible)
        self.unproven, self.hidden, self.asked = unproven, hidden, set()

    def get(self, section, _default=None):
        self.asked.add(section)
        # An explicit state, not the default: the IOS rules take a known section without a state as visible.
        return self.unproven if section == self.hidden else self["any"]


def verified_audit(platforms, cli, entry, platform, text, rules, intent, policy):
    """(findings, states, sections) of a rule case read as a complete snapshot by an account that sees the whole
    configuration; sections: {section: rules whose state or findings change when only this section is unproven}."""
    visible = platforms.SectionVisibility(platforms.VISIBLE, "verified-profile")
    unproven = platforms.SectionVisibility(platforms.UNPROVEN, "visibility-unproven")
    system = "juniper_junos_els" if entry["os"] == "juniper_junos" else entry["os"]
    tree = platforms.PLATFORMS[platform].parser.parse(text)

    def audit(hidden=None):
        sections = ProvenSections(visible, unproven, hidden)
        snapshot = platforms.SnapshotMetadata(system, sections, complete=True, tree=tree)
        findings, states = cli._audit(platform, text, "example", entry["rule"], rules, policy,
                                      platforms.AuditContext(intent, snapshot, True, policy))
        observed = {rule: (state, [hit for hit in _hits(findings) if hit["rule"] == rule])
                    for rule, state in states.items()}
        return sections.asked, findings, states, observed

    asked, findings, states, proven = audit()
    needs = {}
    for section in sorted(asked):
        without = audit(section)[3]
        changed = sorted(rule for rule in proven if proven[rule] != without[rule])
        if changed:
            needs[section] = changed
    return findings, states, needs


def rule_policy(entry, inputs_root, work):
    """The policy file of a rule case: next to the case, the recorded Linux intent, the fixed Ruckus policy or the
    intent of a Cisco, Arista or Juniper case."""
    if entry.get("policy"):
        return Path(inputs_root) / entry["policy"]
    if entry["kind"] != "auditor_rule" or entry["os"] == "linux" and not entry.get("intent"):
        return None
    if entry["os"] == "ruckus":
        document = RUCKUS_POLICY
    elif entry["os"] == "linux":
        variants = json.loads((Path(inputs_root) / entry["intent"]).read_text())
        document = {"audit_intent": variants[entry["rule"].removeprefix("linux.")]["intent"]}
    elif entry["os"] in CLI_OS and cli_intent(entry["rule"]):
        document = {"audit_intent": cli_intent(entry["rule"])}
    else:
        return None
    path = Path(tempfile.mkdtemp(prefix="policy-", dir=work)) / "policy.json"
    path.write_text(json.dumps(document))
    return path


def disclosed_reads(pr, target, profile, query, parameters):
    """`read_visibility.ssh_read` in both disclosure modes: {mode: page or refusal}, audit events, warnings."""
    from netops_core import firmware_warnings, security_modes
    from netops_helper import disclosure, engine, read_visibility
    events, pages, warnings = [], {}, {}

    def record(event, **fields):
        events.append({"event": event, "keys": sorted(fields),
                       "fields_sha256": pr.sha_obj(_scrub_times(json.loads(json.dumps(fields, default=str))))})

    saved, engine.record = engine.record, record
    try:
        for mode in ("standard", "strict"):
            engine._SSH_PAGE_CACHE.clear()
            try:
                with firmware_warnings.firmware_result() as finish, disclosure.use(
                        disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": mode})):
                    page = read_visibility.ssh_read(target, target.alias, profile, query, parameters or None, 0,
                                                    pr.STRANKA_BAJTU, None)
                    warnings[mode] = stable(finish({}).get("warnings", []))
                pages[mode] = _scrub_times(json.loads(json.dumps(page, default=str)))
            except Exception as exc:
                pages[mode] = {"refused": refusal(exc)}
    finally:
        engine.record = saved
    return pages, events, warnings


def _scrub_times(value):
    """Without the clock readings of this run (the snapshot digest names the text and stays)."""
    if isinstance(value, dict):
        return {k: _scrub_times(v) for k, v in value.items()
                if k not in ("captured_at", "operation_id", "started_at", "finished_at", "duration_ms")}
    return [_scrub_times(v) for v in value] if isinstance(value, list) else value


def _read_aspects(pr, pages, events, warnings, asked):
    """The aspects of a read in both modes. The returned text and its digest belong to masking, the page lengths to
    completeness, everything else to the parser."""
    text = {mode: page.get("untrusted_device_output") for mode, page in pages.items()}
    apart = (*PAGE_LENGTHS, "content_sha256", "untrusted_device_output", "firmware_support", "refused")
    parsed = {mode: {k: v for k, v in page.items() if k not in apart} for mode, page in pages.items()}
    return {
        "command": {"sent": asked},
        "parser": {mode: sha(page) for mode, page in parsed.items()},
        "state": {mode: {k: page.get(k) for k in ("ok", "status", "error_code", "rc")} for mode, page in pages.items()},
        "completeness": {mode: {k: page.get(k) for k in ("complete", *PAGE_LENGTHS)} for mode, page in pages.items()},
        "rejection": {mode: page.get("refused") for mode, page in pages.items()},
        "masking": {mode: {"text_sha256": sha(body), "content_sha256": pages[mode].get("content_sha256"),
                           "secret": bool(pr.TAJEMSTVI.search(body or "")),
                           "marks": sorted(Counter(MASK_MARK.findall(body or "")).items())}
                    for mode, body in text.items()},
        "audit": {"events": events},
        "firmware_support": {mode: {"read": page.get("firmware_support"), "warnings": warnings.get(mode)}
                             for mode, page in pages.items()},
    }


def replay_device_read(pr, entry, inputs_root):
    """A captured answer through the read rules and, when the read path can start, through `ssh_read`."""
    from dataclasses import replace
    from netops_helper import engine
    text = _text(inputs_root, entry)
    found, reason = _query_for(pr, entry["profile"], entry["command"])
    if found is None:
        return {"unreplayable": reason}
    query, parameters, _ = found
    profile = entry["profile"]
    # BINDINGS also lists the selectors of a query; the parser takes the public table name.
    tables = sorted({{"route_all": "route"}.get(table, table) for table in pr.tabulky_dotazu(profile, query)})
    probe = text.rstrip("\n") + "\n" + (RUCKUS_PROBE if profile == "ruckus_unleashed" else pr.SYNTETICKE_RADKY)
    rules = {name: pr.zpracuj(profile, query, parameters, entry["command"], entry["rc"], tables, body)
             for name, body in (("capture", text), ("probe", probe))}
    for out in rules.values():
        _harness_in(out["parse"])
    out = rules["capture"]
    aspects = {
        "command": {"query": query, "parameters": parameters, "policy": out["policy"]},
        "parser": {"tables": [{k: v for k, v in item.items() if k != "complete"} for item in out["parse"]]},
        "state": {"status": out["status"], "parse_status": [p.get("status") for p in out["parse"]]},
        "completeness": {"tables": [p.get("complete") for p in out["parse"]]},
        "rejection": out["refusal"],
        "masking": {name: item["masking"] for name, item in rules.items()},
    }
    identity = None
    if entry.get("identity"):
        identity = (Path(inputs_root) / entry["identity"]).read_text()
    elif entry.get("identity_keys"):
        identity = json.loads((Path(inputs_root) / entry["path"]).read_bytes())
        for key in entry["identity_keys"]:
            identity = identity[key]
    if identity is None and profile != "ruckus_unleashed":
        gap = {NOT_EVALUATED: "no identity capture of the same session: the read path stops before the query"}
        return {"point": query, "aspects": dict(aspects, audit=gap, firmware_support=gap)}
    # An Unleashed read has no identity gate; it only labels its result from `show sysinfo`.
    identity_command = {"linux": "uname -a", "ruckus_unleashed": "show sysinfo"}.get(profile, version_command(profile))
    target = pr._cil(profile, query, parameters)
    if profile == "ruckus_unleashed":
        target = replace(target, enabled_queries=tuple(dict.fromkeys((query, "system_info"))))
    saved = engine.read_from_device
    try:
        for name, body in (("capture", text), ("probe", probe)):
            replies = {} if identity is None else {identity_command: (None if profile == "ruckus_unleashed" else 0,
                                                                      identity)}
            replies[entry["command"]] = (entry["rc"], body)
            asked = []

            def transport(_auth, _profile, command, **_kwargs):
                asked.append(command)
                if command not in replies:
                    raise TimeoutError("replay: the session has no capture of this command")
                return replies[command]

            engine.read_from_device = transport
            read = _read_aspects(pr, *disclosed_reads(pr, target, profile, query, parameters), asked)
            for aspect, value in read.items():
                aspects.setdefault(aspect, {})["read_" + name] = value
    finally:
        engine.read_from_device = saved
    return {"point": query, "aspects": aspects}


DIALOG_SSH = r"""
import base64, json, os, sys, tty
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = json.loads((HERE / "session.json").read_text())


def record(value):
    with open(HERE / "client.log", "a") as log:
        log.write(value + "\n")


def write(data):
    data = base64.b64decode(data)
    while data:
        data = data[os.write(1, data):]


name = Path(sys.argv[0]).name
record(name)
if name == "ssh-keyscan":
    sys.exit(99)
record("strict_host_key_checking=%s" % ("StrictHostKeyChecking=yes" in sys.argv))
tty.setraw(0)
for step in DATA["login"][:-1]:
    write(step)
    sys.stdin.buffer.readline()
write(DATA["login"][-1])
while line := sys.stdin.buffer.readline():
    text = line.decode("utf-8", "replace").rstrip("\n")
    record("command: " + text)
    if text not in DATA["answers"]:
        record("unanswered: " + text)
        if not DATA["refusal"]:
            sys.exit(3)
        write(base64.b64encode(text.encode() + b"\r\n" + base64.b64decode(DATA["refusal"])))
        continue
    write(DATA["answers"][text])
    if text == "exit":
        break
"""


def dialog_client(place, login, answers, refusal=b""):
    """The scripted ssh of one CLI login dialog on a private PATH directory; an answer not captured is refused."""
    import base64

    def coded(data):
        return base64.b64encode(data).decode()

    bin_dir = Path(place) / "bin"
    bin_dir.mkdir()
    (bin_dir / "session.json").write_text(json.dumps({
        "login": [coded(step) for step in login], "refusal": coded(refusal),
        "answers": {command: coded(frame) for command, frame in answers.items()}}))
    for name in ("ssh", "ssh-keyscan"):
        client = bin_dir / name
        client.write_text("#!%s\n%s" % (sys.executable, DIALOG_SSH))
        client.chmod(0o700)
    return bin_dir


def _client_lines(bin_dir, prefix):
    log = bin_dir / "client.log"
    lines = log.read_text().splitlines() if log.exists() else []
    return [line[len(prefix):] for line in lines if line.startswith(prefix)]


def _crlf(text):
    return text.replace("\n", "\r\n").encode()


def zoneflex_session(inputs_root):
    core = json.loads((Path(inputs_root) / ZONEFLEX_CORE).read_text())
    return [_crlf(core[step]) for step in ("login", "password", "banner")], core


def zoneflex_group(entry):
    """Answers of one WLAN (and security shape) that the same session reads."""
    return (entry["query"], entry["wlan"], *entry["shape"])


def replay_zoneflex_read(pr, entry, inputs_root, work, sessions):
    """The query that asks for the answer, over the real PTY session, with the captured answers of its WLAN (or, for
    the complete WLAN list, of all of them)."""
    group = zoneflex_group(entry)
    if group not in sessions:
        sessions[group] = zoneflex_read(pr, entry, inputs_root, work)
    if entry["command"] not in sessions[group]["aspects"]["command"]["sent"]:
        raise HarnessError("the session did not ask for the captured answer")
    return sessions[group]


def zoneflex_read(pr, entry, inputs_root, work):
    from dataclasses import replace
    root = Path(inputs_root)
    login, core = zoneflex_session(root)
    audit = json.loads((root / ZONEFLEX_AUDIT).read_text())
    frames = {**{k: v for k, v in audit.items() if k.startswith("get pmf ")}, **core["commands"],
              **json.loads((root / ZONEFLEX_HELPER).read_text())}
    shape = json.loads((root / entry["path"]).read_text())
    for key in entry["shape"]:
        shape = shape[key]
    if entry["shape"]:
        frames.update(shape)
    if entry["wlan"]:
        # The captured list without the rows of the other WLANs, so that the session reads only this one.
        frames[ZONEFLEX_LIST] = "".join(
            line for line in frames[ZONEFLEX_LIST].splitlines(keepends=True)
            if not re.search(r"\bwlan\d+\s+\d+\s+(?:[0-9a-f]{2}:){5}", line)
            or re.search(r"\s%s\s+\d+\s+(?:[0-9a-f]{2}:){5}" % entry["wlan"], line))
    frames = {command: _crlf(frame) for command, frame in frames.items()}
    place = Path(tempfile.mkdtemp(prefix="zoneflex-", dir=work))
    bin_dir = dialog_client(place, login, dict(frames, exit=_crlf(core["logout"])),
                            b"Command is not recognized: \r\nrkscli: ")
    target = pr._cil("ruckus_zoneflex", entry["query"], {})
    target = replace(target, host_key="ssh-ed25519 " + REPLAY_KEY_BLOB,
                     egress=replace(target.egress, tcp_ports=(target.port,)))
    saved_path = os.environ.get("PATH", "")
    os.environ["PATH"] = str(bin_dir)
    try:
        pages, events, warnings = disclosed_reads(pr, target, "ruckus_zoneflex", entry["query"], {})
    finally:
        os.environ["PATH"] = saved_path
    sent = _client_lines(bin_dir, "command: ")
    aspects = _read_aspects(pr, pages, events, warnings, sent)
    aspects["command"].update(query=entry["query"], unanswered=_client_lines(bin_dir, "unanswered: "),
                              strict_host_key_checking=sorted(set(_client_lines(bin_dir, "strict_"))))
    return {"point": entry["query"], "aspects": aspects}


def replay_ruckus_collector(entry, inputs_root, work):
    """`auditor collect --json` of an Unleashed or ZoneFlex AP over the scripted login dialog."""
    from netops_core.hostkey import fingerprint_of
    place = Path(tempfile.mkdtemp(prefix="collect-", dir=work))
    if entry["os"] == "ruckus_zoneflex":
        login, core = zoneflex_session(inputs_root)
        frames = json.loads((Path(inputs_root) / ZONEFLEX_AUDIT).read_text())
        answers = {command: _crlf(frame) for command, frame in frames.items()}
        answers["exit"] = _crlf(core["logout"])
    else:
        # The framing the PROVENANCE describes: CR LF after the echo, CR CR LF after every line of the answer and
        # the device's own spelling of the build.
        login = [b"\r\nPlease login: ", b"\r\nPassword: ", b"\r\nruckus> "]
        answers = {"enable": b"enable\r\nruckus# "}
        for command, name in UNLEASHED_COMMANDS.items():
            text = (Path(inputs_root) / UNLEASHED_LIVE / name).read_text()
            if command == "show sysinfo":
                text = re.sub(r"(Version= \d+(?:\.\d+){3})\.(\d+)", r"\1 build \2", text, count=1)
            echo, _, body = text.partition("\n")
            answers[command] = (echo + "\r\n" + body.replace("\n", "\r\r\n")).encode() + b"\r\nruckus# "
    bin_dir = dialog_client(place, login, answers)
    device = {"name": "ap", "platform": entry["os"], "address": REPLAY_HOST, "port": 22, "role": "lab",
              "credential": "ap-audit", "host_key_fingerprint": fingerprint_of(REPLAY_KEY_BLOB),
              "host_key": "ssh-ed25519 " + REPLAY_KEY_BLOB, "legacy_ssh": None, "helper": None,
              "auditor": {"channel": "ssh", "source": None, "required_sections": ["identity"],
                          "tls_fingerprint": None}}
    credentials = {"ap-audit": {"kind": "password", "login": "auditor", "value": "replay-not-a-password"}}
    return collect_report(entry, place, bin_dir, [device], credentials, "ap")


def _hits(findings):
    return sorted(({"rule": f.rule_id, "object": stable(getattr(f, "object_key", None)),
                    "fingerprint": f.fingerprint(), "finding_sha256": sha(stable(f))} for f in findings),
                  key=lambda h: (h["rule"], h["fingerprint"]))


def _states(states):
    return {rule: list(value) for rule, value in sorted(states.items())}


def replay_rule(entry, text, inputs_root, work=None):
    from netops_auditor import cli, management, platforms
    platform = {os_id: prefix for prefix, os_id in RULE_OS.items()}.get(entry["os"], entry["os"])
    rules, version = cli._load_rules(platform)
    policy, intent = (None, {})
    rejection = {"refused": False}
    policy_path = rule_policy(entry, inputs_root, work)
    if policy_path:
        try:
            policy, intent = management.load_audit_policy(policy_path, platform)
        except Exception as exc:  # the product refusal of the policy is the observed rejection
            rejection = {"refused": True, "policy": refusal(exc)}
    try:
        parsed = platforms.PLATFORMS[platform].parser.parse(text)
        parser = {"tree_sha256": sha(stable(parsed))}
    except Exception as exc:  # a product parse refusal is observed; a harness error leaves the input incomplete
        parser = refusal(exc)
    not_command = {NOT_EVALUATED: "a file audit sends no command"}
    not_masking = {NOT_EVALUATED: "a file audit returns findings, not device text"}
    not_support = {NOT_EVALUATED: "no device identity in a file audit"}
    try:
        context = platforms.AuditContext(intent, None, False, policy)
        findings, states = cli._audit(platform, text, "example", entry["rule"], rules, policy, context)
        status = cli._rule_status(platform, rules, states, policy)
        verified = verified_audit(platforms, cli, entry, platform, text, rules, intent, policy) \
            if entry["os"] in CLI_OS else None
    except Exception as exc:
        failure = refusal(exc)
        return {"point": entry["rule"], "aspects": {
            "command": not_command, "parser": parser,
            "state": failure, "completeness": failure, "rejection": dict(rejection, refused=True, audit=failure),
            "masking": not_masking, "audit": failure, "firmware_support": not_support}}
    hits, rule_states = _hits(findings), _states(states)
    audit, completeness = _audit_fields(platform, hits), {"states": rule_states}
    if verified:
        audit["verified"], completeness["verified"] = _hits(verified[0]), _states(verified[1])
        completeness["sections"] = verified[2]
    return {"point": entry["rule"], "aspects": {
        "command": not_command,
        "parser": parser,
        "state": {"rule_status_sha256": sha(stable(status)), "own_rule": stable(status.get(entry["rule"]))},
        "completeness": completeness,
        "rejection": rejection,
        "masking": not_masking,
        "audit": audit,
        "firmware_support": not_support,
    }}


# --- identity captures

class _SlbAuth:
    """A read-only FortiADC target of triage_slb (the fields the triage reads)."""
    alias = "replay-adc"
    port = 22
    login = "reader"
    legacy_ssh = None
    secrets = ()
    ssh_platform = "fortiadc"
    account_role = "read-only"

    def __init__(self):
        from types import SimpleNamespace
        self.egress = SimpleNamespace(allow_icmp=False)
        self.read_inventory = {"config_access": ("read",), "adc_virtual_servers": ("VS_REPLAY",),
                               "adc_vdoms": ("root",), "adc_health_checks": (), "addresses": (),
                               "diagnostic_recipes": ()}

    def require_tcp_port(self, port):
        return None


def replay_triage_slb(status):
    """triage_slb of this tree with a scripted device: the identity step answers the capture, every later read is
    not captured (an OSError of the transport). The identity step calls verify_identity and firmware_support."""
    from netops_helper import engine
    calls, events = [], []

    def identity(_auth, _platform, command, **_kwargs):
        calls.append(command)
        if command != "get system status":
            raise OSError("replay: not captured")
        return 0, status

    def not_captured(*args, **_kwargs):
        calls.append(" ".join(str(a) for a in args[2:4]))
        raise OSError("replay: not captured")

    def record(event, **fields):
        events.append({"event": event, "keys": sorted(fields)})

    saved = {name: getattr(engine, name) for name in ("read_from_device", "config_read", "ssh_read", "record")}
    for name, value in (("read_from_device", identity), ("config_read", not_captured), ("ssh_read", not_captured),
                        ("record", record)):
        setattr(engine, name, value)
    try:
        result = engine.triage_slb(_SlbAuth(), "VS_REPLAY", "root")
    except Exception as exc:
        return {"refused": refusal(exc)}, calls, events
    finally:
        for name, value in saved.items():
            setattr(engine, name, value)
    first = (result.get("missing") or [{}])[0]
    return {"ok": result.get("ok"), "error_code": result.get("error_code"), "failed_step": result.get("failed_step"),
            "firmware_support": stable(result.get("firmware_support")), "verdict": result.get("verdict"),
            "first_missing": {k: first.get(k) for k in ("step", "reason", "error_code")}}, calls, events


def replay_identity(entry, text):
    support = identity_support(entry["os"], text)
    aspects = {
        "command": {NOT_EVALUATED: "the identity rules read a capture, they send no command"},
        "parser": support["verify_identity"],
        "state": {"verified": "found" in support["verify_identity"]},
        "completeness": {NOT_EVALUATED: "an identity record is one line, there is nothing to complete"},
        "rejection": {"refused": "refused" in support["verify_identity"]},
        "masking": {NOT_EVALUATED: "the identity rules return no device text"},
        "audit": {NOT_EVALUATED: "verify_identity and firmware_support write no audit event"},
        "firmware_support": {"rules": support.get("firmware_support")},
    }
    if entry["os"] == "fortiadc":
        # The Helper call of firmware_support (triage_slb: plugin config.verify_identity, then firmware_support).
        triage, calls, events = replay_triage_slb(text)
        aspects["firmware_support"]["triage_slb"] = triage
        aspects["command"] = {"triage_slb": calls}
        aspects["audit"] = {"triage_slb": events}
    return {"point": "system_status", "aspects": aspects}


# --- collector sessions (Auditor `collect` with a scripted ssh client)

FAKE_SSH = r"""
import base64, json, os, sys, tty
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = json.loads((HERE / "session.json").read_text())


def record(value):
    with open(HERE / "client.log", "a") as log:
        log.write(value + "\n")


def write(data):
    while data:
        data = data[os.write(1, data):]


name = Path(sys.argv[0]).name
record(name)
if name == "ssh-keyscan":
    sys.exit(99)
record("strict_host_key_checking=%s" % ("StrictHostKeyChecking=yes" in sys.argv))
answers = {key: base64.b64decode(value) for key, value in DATA["answers"].items()}
prompt = base64.b64decode(DATA["prompt"])
tty.setraw(0)
write(base64.b64decode(DATA["login"]))
line = b""
while True:
    byte = os.read(0, 1)
    if not byte:
        break
    line += byte
    if not line.endswith(b"\n"):
        continue
    command, line = line[:-1], b""
    if not command:
        write(b"\r\r\n" + prompt)
        continue
    text = command.decode("utf-8", "replace")
    record("command: " + text)
    if text not in answers:
        record("unanswered: " + text)
        sys.exit(3)
    write(answers[text])
"""
REPLAY_HOST = "198.51.100.10"
REPLAY_KEY_BLOB = __import__("base64").b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))).decode()
REPLAY_KEY = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nreplay-not-a-key\n-----END " + "OPENSSH PRIVATE KEY-----\n"
# Report fields that name the time or the store of one run, not the result: removed only at their place in the
# collect report (its top level and the collection metadata), never by name deeper in findings, coverage or warnings.
VOLATILE_PLACES = ((), ("collection",))
VOLATILE = frozenset(("run_id", "started_at", "finished_at", "collected_at", "created_at", "generated_at",
                      "timestamp", "time", "duration", "duration_ms", "duration_seconds", "elapsed", "first_seen",
                      "last_seen", "age_seconds", "store", "database", "recorded_at", "observed_at", "at", "since",
                      "until", "audited_at", "run_at", "captured_at"))
MASK_MARK = re.compile(r"<[a-z][a-z-]*-redacted>|ENC <[^>]*>|\*{3,}|<redacted[^>]*>")


def _scrub(value, work, place=()):
    if isinstance(value, dict):
        drop = VOLATILE if place in VOLATILE_PLACES else ()
        return {k: _scrub(v, work, place + (k,)) for k, v in value.items() if k not in drop}
    if isinstance(value, list):
        return [_scrub(v, work, place + (None,)) for v in value]
    if isinstance(value, str):
        return value.replace(work, "<work>")
    return value


def session_answers(inputs_root, entry):
    """{command: answer bytes} of a session, matched by the echoed command; the derived steps of PROVENANCE."""
    root = Path(inputs_root)
    answers = {}
    for path in entry["steps"]:
        data = (root / path).read_bytes()
        answers.setdefault(_echo(data), data)
    status = next((data for echo, data in answers.items() if echo == "get system status"), b"")
    prompt = _prompt_of(status) or _prompt_of((root / entry["login"]).read_bytes())
    serial = entry["serial"]
    summary = answers.get(LLDP_SUMMARY + serial)
    if summary is not None and "/ha-secondary/" not in entry["session"]:
        # The neighbors-detail step came after the captures (PROVENANCE): the session's own refusal of the summary,
        # or the live answer of the same switch between the echo and the session's prompt.
        command = LLDP_DETAIL + serial
        rest = summary.partition(b"\r\r\n")[2]
        if b"Unknown action 0" in rest:
            answers.setdefault(command, command.encode() + b"\r\r\n" + rest)
        elif entry.get("live_detail"):
            live = (root / entry["live_detail"]).read_bytes()
            summary_prompt = _prompt_of(summary)
            answers.setdefault(command, command.encode() + b"\r\r\n"
                               + live[:live.rindex(b"\n") + 1].replace(b"\n", b"\r\n") + summary_prompt)
    replace = entry.get("replace")
    if replace:
        data = (root / replace["file"]).read_bytes()
        if replace["how"] == "live":
            old = answers[replace["echo"]]
            data = (replace["echo"].encode() + b"\r\r\n" + data[:data.rindex(b"\n") + 1].replace(b"\n", b"\r\n")
                    + _prompt_of(old))
        answers[replace["echo"]] = data
    return answers, (root / entry["login"]).read_bytes(), prompt


def replay_collector(entry, inputs_root, work):
    import base64
    from netops_core.hostkey import fingerprint_of
    answers, login, prompt = session_answers(inputs_root, entry)
    place = Path(tempfile.mkdtemp(prefix="collect-", dir=work))
    bin_dir = place / "bin"
    bin_dir.mkdir()
    (bin_dir / "session.json").write_text(json.dumps({
        "answers": {k: base64.b64encode(v).decode() for k, v in answers.items()},
        "login": base64.b64encode(login).decode(), "prompt": base64.b64encode(prompt).decode()}))
    for name in ("ssh", "ssh-keyscan"):
        client = bin_dir / name
        client.write_text("#!%s\n%s" % (sys.executable, FAKE_SSH))
        client.chmod(0o700)
    pin = fingerprint_of(REPLAY_KEY_BLOB)
    devices = [{"name": "fgt", "platform": "fortios", "address": REPLAY_HOST, "port": 22, "role": "lab",
                "credential": "fgt-audit", "host_key_fingerprint": pin, "host_key": "ssh-ed25519 " + REPLAY_KEY_BLOB,
                "legacy_ssh": None, "helper": None,
                "auditor": {"channel": "ssh", "source": None, "required_sections": ["system status"],
                            "tls_fingerprint": None}}]
    for index, serial in enumerate([entry["serial"], *entry["known"]]):
        devices.append({"name": "fsw-%d" % index, "platform": "fortiswitch", "address": None, "port": None,
                        "role": "lab", "credential": "fsw-audit", "host_key_fingerprint": None, "legacy_ssh": None,
                        "helper": None,
                        "auditor": {"channel": "ssh", "source": None,
                                    "required_sections": ["switch-controller managed-switch"],
                                    "tls_fingerprint": None, "fortilink": {"controller": "fgt", "serial": serial}}})
    credentials = {name: {"kind": "ssh-key", "login": "audit-ro", "value": REPLAY_KEY}
                   for name in ("fgt-audit", "fsw-audit")}
    return collect_report(entry, place, bin_dir, devices, credentials, "fsw-0")


def collect_report(entry, place, bin_dir, devices, credentials, device):
    """The aspects of `auditor collect --json` for one device with the scripted ssh client of `bin_dir`."""
    import contextlib
    import io
    from netops_auditor import cli
    (place / "inventory.json").write_text(json.dumps({"version": 2, "devices": devices}))
    vault = place / "vault.json"
    vault.write_text(json.dumps({"version": 2, "credentials": credentials}))
    os.chmod(vault, 0o600)
    argv = ["collect", "--inventory", str(place / "inventory.json"), "--vault", str(vault), "--device", device,
            "--tenant", "replay", "--store", str(place / "audit.sqlite"), "--json"]
    out, err = io.StringIO(), io.StringIO()
    saved_path = os.environ.get("PATH", "")
    os.environ["PATH"] = str(bin_dir)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
    except SystemExit as exc:
        raise HarnessError("the collect CLI exited (%s)" % exc.code) from None
    except Exception as exc:
        code, report = None, {"refused": refusal(exc)}
    finally:
        os.environ["PATH"] = saved_path
    log = (bin_dir / "client.log").read_text().splitlines() if (bin_dir / "client.log").exists() else []
    work_text = str(place)
    if code is not None:
        text = out.getvalue()
        try:
            report = json.loads(text) if text.strip() else {}
        except ValueError:
            raise HarnessError("the collect CLI printed no JSON report") from None
    report = _scrub(report, work_text)
    error = _scrub(err.getvalue(), work_text).strip()
    if code is not None and not report and not error:
        raise HarnessError("the collect CLI returned neither a report nor an error")
    report_text = json.dumps(report, sort_keys=True)
    return {"point": "collect:" + entry["os"], "aspects": {
        "command": {"sent": [line[len("command: "):] for line in log if line.startswith("command: ")],
                    "unanswered": [line[len("unanswered: "):] for line in log if line.startswith("unanswered: ")],
                    "clients": [line for line in log if line in ("ssh", "ssh-keyscan")],
                    "strict_host_key_checking": sorted({line for line in log if line.startswith("strict_")})},
        "parser": {"snapshot_sha256": report.get("snapshot_sha256"), "collection": report.get("collection")},
        "state": {"exit": code, "rule_status": report.get("rule_status")},
        "completeness": {"coverage": report.get("coverage"), "summary": report.get("summary")},
        "rejection": {"exit": code, "error": error or None, "refused": report.get("refused")},
        "masking": {"marks": sorted(Counter(MASK_MARK.findall(report_text)).items())},
        "audit": {"findings": sorted(report.get("findings") or [], key=lambda f: json.dumps(f, sort_keys=True))},
        "firmware_support": {"warnings": report.get("warnings") or []},
    }}


def _audit_fields(platform, hits):
    fields = {"findings": hits}
    if platform == "fabric-engine":
        from netops_auditor import platforms
        # The previous CLI printed its catalogue key directly.
        fields["report_platform"] = platforms.public_id(platform) if hasattr(platforms, "public_id") else platform
    return fields


def xt_identity(entry, inputs_root):
    from netops_core.disclosure import classes
    first, second = [(Path(inputs_root) / path).read_text() for path in entry["files"]]
    masking = {NOT_EVALUATED: "identity returns no device text"}
    if entry["os"] == "exos":
        try:
            from netops_core.plugins.xt.disclosure import config_exos_adapter as config
        except ModuleNotFoundError:
            from netops_helper import config_exos_adapter as config
        try:
            found, metadata = config.verify_identity(first, second)
            support = config.firmware_support(found)
            parsed = {"found": stable(found), "metadata": metadata}
        except Exception as exc:
            parsed, support = {"refused": refusal(exc)}, None
    else:
        try:
            from netops_core.plugins.xt.identity import fabric_engine
        except ModuleNotFoundError:
            from netops_core import fabric_engine
        found = fabric_engine.identity(first, second)
        parsed = {"found": stable(found)} if found else {"refused": True}
        support = found.firmware_support() if found else None
        key, = (k for k in classes.PLATFORMS if k in ("voss", "fabric_engine"))
        masking = {"masking_table_key": key}
    gap = {NOT_EVALUATED: "offline identity check"}
    return {"point": "identity", "aspects": {
        "command": gap, "parser": parsed, "state": {"verified": "found" in parsed},
        "completeness": gap, "rejection": {"refused": "refused" in parsed}, "masking": masking,
        "audit": gap, "firmware_support": stable(support)}}


def marks_without_pytest():
    """The scripted transports are defined in pytest modules. Where pytest is not installed (product image), only
    the marks those modules apply on import and the parameter sets inside them are supplied; any other use of pytest
    still fails."""
    try:
        import pytest  # noqa: F401
    except ModuleNotFoundError as exc:
        if exc.name != "pytest":
            raise
        marks = ModuleType("pytest")
        marks.mark = SimpleNamespace(parametrize=lambda *args, **kwargs: lambda test: test)
        marks.param = lambda *values, **kwargs: values  # parametrize above drops its arguments
        sys.modules["pytest"] = marks


def xt_collect(entry, inputs_root):
    """Reuse the Auditor's scripted SSH transports. Both trees consume the same candidate answers."""
    from netops_auditor import cli, platforms
    from netops_core import firmware_warnings
    data = [(Path(inputs_root) / path).read_bytes() for path in entry["files"]]
    platform = platforms.catalog_key(entry["os"])
    marks_without_pytest()
    with firmware_warnings.firmware_result() as finish:
        if platform == "exos":
            from test_multiplatform_collect import Transport, EXOS_SHOW, EXOS_SWITCH, EXOS_VERSION
            transport = Transport(EXOS_SHOW, data[0], {EXOS_VERSION: data[1], EXOS_SWITCH: data[2]})
            snap, _ = transport.collect("exos")
            commands = transport.commands
        else:
            import test_fabric_engine_auditor as fe
            c, f = fe.capture, fe.fe
            steps = (c.RUNNING, c.VERBOSE, c.NTP, c.VIST, c.ACCESS_POLICY, f.SYS_INFO, f.SOFTWARE,
                     f.CLI_INFO, f.BOOT_FLAGS)
            replies = dict(zip(steps, data, strict=True))
            replies[f.account_query("example-user")] = b"example-user ro\n"
            with ExitStack() as undo:
                patch = SimpleNamespace(setattr=lambda *args: undo.enter_context(mock.patch.object(*args)))
                commands = fe._fake_transport(patch, replies)
                snap, _ = fe._collect()
        warnings = finish({}).get("warnings", [])
    rules, version = cli._load_rules(platform)
    context = platforms.AuditContext(snapshot=snap.metadata, live=True)
    findings, states = cli._audit(platform, snap.text, "example", "device", rules, context=context)
    meta = snap.metadata
    return {"point": "collect:" + platform, "aspects": {
        "command": {"sent": commands},
        "parser": {"tree_sha256": sha(stable(meta.tree)), "snapshot_sha256": sha(snap.text)},
        "state": {"states": stable(states), "version": version},
        "completeness": {"complete": meta.complete, "sections": stable(meta.sections)},
        "rejection": {"reason": meta.integrity_reason},
        "masking": {NOT_EVALUATED: "collector returns no device text to the operator"},
        "audit": _audit_fields(platform, [sha(stable(f)) for f in findings]),
        "firmware_support": {"identity": stable(meta.identity), "auxiliary": stable(meta.auxiliary.get("identity")),
                             "warnings": stable(warnings)}}}


def replay_xt(pr, entry, inputs_root, root):
    if entry["kind"] == "identity":
        return xt_identity(entry, inputs_root)
    if entry["kind"] == "collector":
        tests = str(Path(root) / "components/netops-auditor/tests")
        sys.path.insert(0, tests)
        try:
            return xt_collect(entry, inputs_root)
        finally:
            sys.path.remove(tests)
    from netops_helper import read_policy
    profile = read_policy.normalize_platform(entry["profile"])
    return replay_helper(pr, dict(entry, profile=profile), _text(inputs_root, entry), inputs_root)


def worker(root, plan, inputs_root):
    """Replay every input of the plan with the product of `root` (imported from PYTHONPATH)."""
    sys.path.insert(0, str(SUPPORT))
    _PRODUCT_ROOTS[:] = product_roots(root)
    import parity_record as pr
    results, sessions = {}, {}
    with tempfile.TemporaryDirectory(prefix="ft-replay-") as work:
        for entry in plan["inputs"]:
            if "incomplete" in entry:
                continue
            try:
                if entry["os"] in ("exos", "fabric_engine") and entry["kind"] != "auditor_rule":
                    results[entry["id"]] = replay_xt(pr, entry, inputs_root, root)
                    continue
                if entry["os"] in DEVICE_OS and entry["kind"] in ("collector", "helper_read"):
                    if entry["kind"] == "collector":
                        results[entry["id"]] = replay_ruckus_collector(entry, inputs_root, work)
                    elif entry["os"] == "ruckus_zoneflex":
                        results[entry["id"]] = replay_zoneflex_read(pr, entry, inputs_root, work, sessions)
                    else:
                        results[entry["id"]] = replay_device_read(pr, entry, inputs_root)
                    continue
                if entry["kind"] == "collector":
                    results[entry["id"]] = replay_collector(entry, inputs_root, work)
                    continue
                text = _text(inputs_root, entry)
                if entry["kind"] == "helper_read":
                    results[entry["id"]] = replay_helper(pr, entry, text, inputs_root)
                elif entry["kind"] == "identity":
                    results[entry["id"]] = replay_identity(entry, text)
                else:
                    results[entry["id"]] = replay_rule(entry, text, inputs_root, work)
            except HarnessError as exc:
                cause = exc.__cause__ if exc.__cause__ is not None else exc
                results[entry["id"]] = {"harness_error": dict(_error(cause), detail=str(exc))}
            except Exception as exc:  # a harness failure leaves the input incomplete
                results[entry["id"]] = {"harness_error": _error(exc)}
    return {"root": str(root), "results": results}


# --------------------------------------------------------------------------- compare (pure)

def _api_changes():
    sys.path.insert(0, str(TOOL.parent))
    import api_changes
    return api_changes


def load_declared(path):
    """The behaviour section of a declaration file, validated by the shared reader."""
    return _api_changes().read(None, str(Path(path).resolve())).get("behavior", [])


def declaration_of(tree, old, new):
    return Path(tree).resolve() / _api_changes().declaration_path(old, new)


def _consistent(expected, observed):
    """A declared value covers an observed one: objects by the keys they share (at least one), anything else (a
    scalar, a list, objects without a shared key) only when equal."""
    if isinstance(expected, dict) and isinstance(observed, dict):
        shared = set(expected) & set(observed)
        if shared:
            return all(expected[k] == observed[k] for k in shared)
    return expected == observed


def declared_entry(declared, entry, aspect, point, old, new):
    operation = OPERATION[entry["kind"]]
    if entry["os"] in ("exos", "fabric_engine"):
        # Only the exact changed fields of the reviewed ID transition may vary.
        if not isinstance(old, dict) or not isinstance(new, dict) or old.keys() != new.keys():
            return None
        changed = {key for key in old if old[key] != new[key]}
        if entry["kind"] == "collector" and aspect == "audit":
            operation = "auditor_run"
        if entry["kind"] == "identity" and aspect == "masking":
            operation = "secret_classes"
        # Paired by the structured fields alone (the reason text is never a key): operation, aspect, a platform
        # or key point, the family and the declared before/after values of every changed field.
        for item in declared:
            if (item["operation"] != operation or item["aspect"] != aspect
                    or entry["os"] not in item.get("families", ()) or item.get("point") not in ("platform", "key")):
                continue
            if changed and all(isinstance(item[side], dict) and changed <= item[side].keys()
                               and all(item[side][k] == observed[k] for k in changed)
                               for side, observed in (("before", old), ("after", new))):
                return item
        return None
    for item in declared:
        if item.get("aspect") != aspect or item.get("operation") != operation or item.get("point") != point:
            continue
        if "families" in item and entry["os"] not in item["families"]:
            continue
        if _consistent(item["before"], old) and _consistent(item["after"], new):
            return item
    return None


def not_compared(value):
    """The reason when a tree recorded the aspect as not evaluated (a gap of the replay, never a match)."""
    if isinstance(value, dict) and set(value) == {NOT_EVALUATED}:
        return value[NOT_EVALUATED]
    return None


# The gap of a positive rule case whose own rule is not evaluated even in the verified snapshot.
OWN_RULE = "own rule"


def compare_input(entry, old, new, declared):
    """-> (status, details, gaps): match | declared | undeclared | incomplete | unreplayable; gaps are the aspects
    that neither tree evaluated ({aspect: reason}); a match covers only the compared aspects."""
    if "incomplete" in entry:
        return "incomplete", entry["incomplete"], {}
    for side, result in (("previous", old), ("candidate", new)):
        if result is None:
            return "incomplete", {"reason": f"no result from {side}"}, {}
        if "harness_error" in result:
            return "incomplete", {"reason": f"harness error in {side}", **result["harness_error"]}, {}
    if "unreplayable" in old and "unreplayable" in new:
        return "unreplayable", {"reason": new["unreplayable"]}, {}
    if ("unreplayable" in old) != ("unreplayable" in new):
        before = old.get("unreplayable") or old.get("point")
        after = new.get("unreplayable") or new.get("point")
        point = old.get("point") or new.get("point")
        item = declared_entry(declared, entry, "command", point, {"query": before}, {"query": after})
        detail = {"aspect": "command", "point": point, "before": before, "after": after}
        return ("declared", [dict(detail, reason=item["reason"])], {}) if item else ("undeclared", [detail], {})
    missing = [a for a in ASPECTS if a not in old["aspects"] or a not in new["aspects"]]
    if missing:
        return "incomplete", {"reason": "aspects missing", "aspects": missing}, {}
    differences, undeclared, gaps = [], [], {}
    for aspect in ASPECTS:
        before, after = old["aspects"][aspect], new["aspects"][aspect]
        if before == after:
            reason = not_compared(before)
            if reason is not None:
                gaps[aspect] = reason
            continue
        point = new.get("point") or old.get("point")
        item = declared_entry(declared, entry, aspect, point, before, after)
        detail = {"aspect": aspect, "point": point, "before_sha256": sha(before), "after_sha256": sha(after)}
        if item is None:
            undeclared.append(detail)
        else:
            if entry["os"] in ("exos", "fabric_engine"):
                detail["declaration"] = {k: item[k] for k in ("operation", "aspect", "point")}
                detail["changed"] = {k: [before[k], after[k]] for k in before if before[k] != after[k]}
            differences.append(dict(detail, reason=item["reason"]))
    if entry["kind"] == "auditor_rule" and entry.get("case", "").startswith("positive"):
        for result in (old, new):
            state = (result["aspects"]["completeness"].get("verified") or {}).get(entry["rule"])
            if state and state[0] != "evaluated":
                gaps[OWN_RULE] = state[1]
    if undeclared:
        return "undeclared", undeclared + differences, gaps
    if differences:
        return "declared", differences, gaps
    if len(gaps) == len(ASPECTS):
        return "incomplete", {"reason": "no aspect evaluated"}, gaps
    return "match", [], gaps


STATUSES = ("match", "declared", "undeclared", "incomplete", "unreplayable")
FAMILIES = ("FortiOS", "FortiADC", "FortiSwitch", "FortiAP", "FEX")


def compare(plan, old, new, declared):
    rows = []
    for entry in plan["inputs"]:
        status, details, gaps = compare_input(entry, old["results"].get(entry["id"]),
                                              new["results"].get(entry["id"]), declared)
        rows.append({"id": entry["id"], "kind": entry["kind"], "family": entry["family"], "os": entry["os"],
                     "status": status, "details": details, "files": entry["files"], "not_compared": gaps})
    # A file takes the worst status of the inputs it belongs to; unbound files keep their plan reason.
    rank = {s: i for i, s in enumerate(("match", "declared", "unreplayable", "incomplete", "undeclared"))}
    files, unused = {}, defaultdict(set)
    for entry, row in zip(plan["inputs"], rows):
        sent = set()
        for result in (old["results"].get(entry["id"]), new["results"].get(entry["id"])):
            command = ((result or {}).get("aspects") or {}).get("command")
            if isinstance(command, dict) and isinstance(command.get("sent"), list):
                sent.update(command["sent"])
        for path in row["files"]:
            current = files.get(path)
            if current is None or rank[row["status"]] > rank[current["status"]]:
                reason = row["details"].get("reason") if isinstance(row["details"], dict) else None
                files[path] = dict(current or {}, status=row["status"], family=row["family"], reason=reason)
            # Bound to an input is not the same as consumed: a collector step counts only when the session served
            # its answer to a command that the product sent (in either tree); other inputs read all their files.
            served = (entry.get("serves") or {}).get(path, LOGIN) if entry["kind"] == "collector" else LOGIN
            if served == LOGIN or served in sent:
                files[path]["consumed"] = True
            else:
                unused[path].add("duplicate_echo" if served is None else "step_not_sent")
    for path, item in files.items():
        if not item.get("consumed"):
            item["consumed"] = False
            item["not_consumed"] = sorted(unused[path])
    for path, reason in plan["unreplayable"].items():
        bucket = fixture_family(path)
        label = family(path, os_of(path)) if bucket in ("ft", "xt") or SWITCH_ENGINE in path else bucket
        files[path] = {"status": "unreplayable", "family": label, "reason": reason,
                       "consumed": False}
    result = {"inputs": rows, "files": dict(sorted(files.items()))}
    if "family" in plan:
        suites = defaultdict(Counter)
        for row in rows:
            suites[row["kind"]][row["status"]] += 1
        result.update(suites=dict(suites), summary=Counter(row["status"] for row in rows))
    return result


def table(counts, label, gaps=None, consumed=None):
    """consumed: {family: replayed files whose answer the product consumed}; given only for the files table."""
    head = ("| %s | replayed | %smatch | declared | undeclared | incomplete | aspects not compared | unreplayable |"
            % (label, "" if consumed is None else "answer consumed | "))
    lines = [head, "|---|---:|" + ("" if consumed is None else "---:|") + "---:|---:|---:|---:|---:|---:|"]
    total, total_gaps, total_consumed = Counter(), 0, 0
    for fam in (FAMILIES if set(counts) <= set(FAMILIES) else sorted(counts)):
        c = counts.get(fam, Counter())
        gap = (gaps or {}).get(fam, 0)
        replayed = c["match"] + c["declared"] + c["undeclared"]
        total.update(c)
        total_gaps += gap
        used = "" if consumed is None else "%d | " % consumed.get(fam, 0)
        total_consumed += 0 if consumed is None else consumed.get(fam, 0)
        lines.append("| %s | %d | %s%d | %d | %d | %d | %s | %d |" % (
            fam, replayed, used, c["match"], c["declared"], c["undeclared"], c["incomplete"],
            "-" if gaps is None else gap, c["unreplayable"]))
    replayed = total["match"] + total["declared"] + total["undeclared"]
    used = "" if consumed is None else "%d | " % total_consumed
    lines.append("| **total** | %d | %s%d | %d | %d | %d | %s | %d |" % (
        replayed, used, total["match"], total["declared"], total["undeclared"], total["incomplete"],
        "-" if gaps is None else total_gaps, total["unreplayable"]))
    return lines


def report(result, plan, commits=None):
    by_input = defaultdict(Counter)
    gaps_by_family = Counter()
    for row in result["inputs"]:
        by_input[row["family"]][row["status"]] += 1
        gaps_by_family[row["family"]] += len(row.get("not_compared") or {})
    by_file, consumed = defaultdict(Counter), Counter()
    reasons, family_reasons = Counter(), defaultdict(Counter)
    for path, item in result["files"].items():
        by_file[item["family"]][item["status"]] += 1
        if item["status"] in ("match", "declared", "undeclared") and item.get("consumed"):
            consumed[item["family"]] += 1
        if item["status"] == "unreplayable":
            reasons[item["reason"]] += 1
            family_reasons[item["family"]][item["reason"]] += 1
    label = plan.get("family", "Fortinet")
    lines = [f"# {label} fixture replay: previous release -> candidate", ""]
    if commits and label != "Fortinet":
        lines += [f"{name}: `{commits[name] or 'unknown'}`" for name in ("old", "new")] + [""]
    lines += [
             f"{label} fixture files in the candidate: {len(plan['files'])}; bound inputs: {len(plan['inputs'])}.",
             "", "A match means that every compared aspect is equal in both trees. Aspects that neither tree "
             "evaluated for an input are gaps (\"aspects not compared\", listed below), never a match.", "",
             "## Files by family", "", "Aspects are compared per input (next table); a file takes the worst "
             "status of the inputs it belongs to. \"replayed\" counts files bound to a compared input; \"answer "
             "consumed\" counts only those whose content the product actually read: a collector session step counts "
             "when the session served its answer to a command the product sent (files bound but not consumed are "
             "listed below).", ""] + table(by_file, "family (files)", consumed=consumed) + [
             "", "## Inputs by family", ""] + table(by_input, "family (inputs)", gaps_by_family) + [
             "", "## Inputs by kind", "", "| kind | inputs | match | declared | undeclared | incomplete | unreplayable |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    kinds = defaultdict(Counter)
    for row in result["inputs"]:
        kinds[row["kind"]][row["status"]] += 1
    for kind, c in sorted(kinds.items()):
        lines.append("| %s | %d | %d | %d | %d | %d | %d |" % (kind, sum(c.values()), c["match"], c["declared"],
                                                               c["undeclared"], c["incomplete"], c["unreplayable"]))
    lines += ["", "## Aspects compared and not compared (inputs)", "",
              "| aspect | compared | not compared | reasons (kind: inputs) |", "|---|---:|---:|---|"]
    for aspect in ASPECTS:
        compared, missing = 0, Counter()
        for row in result["inputs"]:
            if row["status"] not in ("match", "declared", "undeclared"):
                continue
            reason = (row.get("not_compared") or {}).get(aspect)
            if reason is None:
                compared += 1
            else:
                missing[(row["kind"], reason)] += 1
        text = "; ".join("%s: %d (%s)" % (kind, n, reason) for (kind, reason), n in sorted(missing.items()))
        lines.append("| %s | %d | %d | %s |" % (aspect, compared, sum(missing.values()), text or "-"))
    lines += ["", "## Unreplayable files by reason", "", "| reason | files | meaning |", "|---|---:|---|"]
    for reason, count in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0])):
        lines.append("| %s | %d | %s |" % (reason, count, REASONS.get(reason, reason)))
    lines += ["", "## Unreplayable files by family and reason", "", "| family | reason | files |", "|---|---|---:|"]
    for fam in (FAMILIES if "family" not in plan else sorted(family_reasons)):
        for reason, count in sorted(family_reasons.get(fam, Counter()).items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append("| %s | %s | %d |" % (fam, reason, count))
    bad = [row for row in result["inputs"] if row["status"] in ("undeclared", "incomplete")]
    lines += ["", "## Undeclared differences and incomplete inputs", ""]
    if not bad:
        lines.append("None.")
    for row in bad:
        lines.append("- %s `%s`: %s" % (row["status"], row["id"], json.dumps(row["details"], sort_keys=True)))
    declared = [row for row in result["inputs"] if row["status"] == "declared"]
    lines += ["", "## Declared differences", ""]
    if not declared:
        lines.append("None.")
    for row in declared:
        lines.append("- `%s`: %s" % (row["id"], "; ".join("%s %s" % (d["aspect"], d["point"]) for d in row["details"])))
    lines += ["", "## Aspects not compared per input", ""]
    for row in result["inputs"]:
        if row.get("not_compared"):
            lines.append("- `%s` (%s): %s" % (row["id"], row["kind"], ", ".join(
                f"{name} ({reason})" if name == OWN_RULE else name
                for name, reason in sorted(row["not_compared"].items()))))
    lines += ["", "## Replayed files whose answer was not consumed", ""]
    idle = [(path, item) for path, item in result["files"].items()
            if item["status"] in ("match", "declared", "undeclared") and not item.get("consumed")]
    if not idle:
        lines.append("None.")
    for path, item in idle:
        lines.append("- `%s`: %s" % (path, ", ".join(item.get("not_consumed") or ["-"])))
    lines += ["", "## Unreplayable files", ""]
    for path, item in result["files"].items():
        if item["status"] == "unreplayable":
            lines.append("- `%s`: %s" % (path, item["reason"]))
    if plan.get("unbound_answers"):
        lines += ["", "## Answers without a complete binding in replayed files", ""]
        lines += [f"- `{key}`: {reason}" for key, reason in plan["unbound_answers"].items()]
    if label == "xt":
        policies = [(e["policy"], e["path"]) for e in plan["inputs"] if e.get("policy")]
        if policies:
            lines += ["", "### Auditor policies that cannot be replayed independently", "",
                      "These files supply policy settings for a configuration. Each is counted with its case.", ""]
            for policy, config in policies:
                lines.append(f"- `{policy}`: policy only, loaded with `{config}`")
    return "\n".join(lines) + "\n"


def write_compare(plan, old, new, declared, out, *, commits=None):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    result = compare(plan, old, new, declared)
    (out / "replay-result.json").write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    if commits is not None:
        # Keep the default Fortinet report, result, plan and stdout byte-stable.
        (out / "replay-metadata.json").write_text(json.dumps(commits, indent=1) + "\n", encoding="utf-8")
    text = report(result, plan, commits)
    (out / "replay-report.md").write_text(text, encoding="utf-8")
    failed = [r for r in result["inputs"] if r["status"] in ("undeclared", "incomplete")]
    return result, text, 1 if failed else 0


# --------------------------------------------------------------------------- run (both trees)

def tree_commit(tree):
    """HEAD of a checkout, None when it is not known (an export, or git is not installed)."""
    if not (Path(tree) / ".git").exists():
        return None
    try:
        head = subprocess.run(["git", "-C", str(tree), "rev-parse", "--verify", "HEAD"],
                              capture_output=True, text=True)
    except FileNotFoundError:
        return None
    return head.stdout.strip() if head.returncode == 0 else None


def commit_sha(value):
    if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", value):
        raise argparse.ArgumentTypeError("expected a full Git commit SHA")
    return value


def worker_parts(inputs, jobs):
    """The inputs in at most `jobs` parts; the ZoneFlex answers of one session stay together and come first."""
    groups = defaultdict(list)
    for entry in inputs:
        slow = entry["os"] == "ruckus_zoneflex"
        key = (0, *map(str, zoneflex_group(entry))) if slow and entry["kind"] == "helper_read" else \
            (0 if slow else 1, entry["id"])
        groups[key].append(entry)
    ordered = [groups[key] for key in sorted(groups)]
    return [part for i in range(jobs) if (part := [entry for group in ordered[i::jobs] for entry in group])]


def worker_count(inputs):
    """One worker per CPU up to 8, but no more than one per 12 inputs: a worker spends seconds on loading the product."""
    return max(1, min(len(os.sched_getaffinity(0)), 8, inputs // 12))


def run_workers(python, tree, plan, inputs_root, out_path, state, jobs):
    """Parallel workers of one tree; each has its own temporary directory, where the Helper keeps its device locks."""
    with tempfile.TemporaryDirectory(prefix="replay-parts-") as work:
        running = []
        for i, part in enumerate(worker_parts(plan["inputs"], jobs)):
            place = Path(work, str(i))
            place.mkdir()
            (place / "plan.json").write_text(json.dumps({"inputs": part}))
            running.append((place / "out.json", subprocess.Popen(
                worker_command(python, tree, place / "plan.json", inputs_root, place / "out.json"),
                cwd=str(tree), env=dict(worker_environment(tree, state), TMPDIR=str(place)))))
        codes = [process.wait() for _, process in running]
        if any(codes):
            return next(code for code in codes if code)
        results = {}
        for out, _ in running:
            results.update(json.loads(out.read_text())["results"])
        Path(out_path).write_text(json.dumps({"root": str(tree), "results": results}, indent=1, sort_keys=True) + "\n")
    return 0


def worker_environment(tree, state=None):
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    env["PYTHONPATH"] = os.pathsep.join(str(Path(tree) / r) for r in SOURCE_ROOTS)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if state is not None:
        env["NETOPS_STATE_DIR"] = state
    return env


def worker_command(python, tree, plan_path, inputs_root, out_path):
    return [python, "-B", str(TOOL), "worker", "--root", str(tree), "--plan", str(plan_path),
            "--inputs", str(inputs_root), "--out", str(out_path)]


def run_worker(python, tree, plan_path, inputs_root, out_path, state=None):
    return subprocess.run(worker_command(python, tree, plan_path, inputs_root, out_path), cwd=str(tree),
                          env=worker_environment(tree, state)).returncode


def main(argv=None):
    selection = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    selection.add_argument("--family", choices=(*FAMILY_TOKENS, C9800, "all"), default="ft")
    selection.add_argument("--list", action="store_true")
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0], parents=[selection])
    options, argv = selection.parse_known_args(argv)
    if not argv or argv[0].startswith("-") and argv[0] not in ("-h", "--help"):
        argv.insert(0, "inventory" if options.list else "run")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("inventory")
    p.add_argument("--root", default=".")
    p = sub.add_parser("plan")
    p.add_argument("--root", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("worker")
    for name in ("--root", "--plan", "--inputs", "--out"):
        p.add_argument(name, required=True)
    p = sub.add_parser("compare")
    for name in ("--plan", "--old", "--new", "--declared", "--out"):
        p.add_argument(name, required=True)
    p = sub.add_parser("run")
    p.add_argument("--old", required=True)
    p.add_argument("--new", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--pair", nargs=2, required=True, metavar=("OLD", "NEW"))
    p.add_argument("--commits", nargs=2, type=commit_sha, metavar=("OLD_SHA", "NEW_SHA"),
                   help="source commits for exported trees (default: Git HEAD of each checkout)")
    p.add_argument("--python", default=sys.executable)
    args = parser.parse_args(argv)
    if options.list and args.command not in ("inventory", "run"):
        parser.error("--list requires inventory or run")
    try:
        if args.command == "inventory" or options.list:
            for path in inventory(args.root if args.command == "inventory" else args.new, options.family):
                print(path)
            return 0
        if args.command == "plan":
            Path(args.out).write_text(json.dumps(make_plan(args.root, options.family), indent=1, sort_keys=True) + "\n")
            return 0
        if args.command == "worker":
            plan = json.loads(Path(args.plan).read_text())
            Path(args.out).write_text(json.dumps(worker(args.root, plan, args.inputs), indent=1, sort_keys=True) + "\n")
            return 0
        if args.command == "compare":
            plan, old, new = (json.loads(Path(p).read_text()) for p in (args.plan, args.old, args.new))
            _, text, rc = write_compare(plan, old, new, load_declared(args.declared), args.out)
            print(text)
            return rc
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        commits = {}
        for i, name in enumerate(("old", "new")):
            head = tree_commit(getattr(args, name))
            if args.commits and head and args.commits[i] != head:
                parser.error(f"{name} commit differs from Git HEAD")
            commits[name] = head or (args.commits[i] if args.commits else None)
        plan = make_plan(args.new, options.family)
        old_files = inventory(args.old, options.family, evidence=True)
        plan["old_files"] = old_files
        (out / "plan.json").write_text(json.dumps(plan, indent=1, sort_keys=True) + "\n")
        with tempfile.TemporaryDirectory(prefix="replay-state-") as work:
            # Both workers must use the same ephemeral pseudonym root for failed-login log entries.
            state = work if options.family != "ft" else None
            if state:
                (Path(state) / "helper").mkdir(mode=0o700)
            for name, tree in (("old", args.old), ("new", args.new)):
                if options.family in ("ft", "xt"):
                    rc = run_worker(args.python, tree, out / "plan.json", args.new, out / f"{name}.json", state)
                else:
                    rc = run_workers(args.python, tree, plan, args.new, out / f"{name}.json", state,
                                     worker_count(len(plan["inputs"])))
                if rc:
                    print(f"worker {name} failed rc={rc}", file=sys.stderr)
                    return 2
        old, new = (json.loads((out / f"{n}.json").read_text()) for n in ("old", "new"))
        declared = load_declared(declaration_of(args.new, *args.pair))
        _, text, rc = write_compare(plan, old, new, declared, out, commits=commits)
        added = sorted(set(plan["files"]) - set(old_files))
        removed = sorted(set(old_files) - set(plan["files"]))
        print(text)
        print(f"{plan.get('family', 'Fortinet')} fixtures: previous {len(old_files)}, candidate {len(plan['files'])}, "
              f"added {len(added)}, removed {len(removed)}")
        for path in added:
            print(f"  added: {path} ({plan['unreplayable'].get(path, 'replayed')})")
        for path in removed:
            print(f"  removed: {path}")
        return rc
    except (OSError, ValueError, KeyError) as exc:
        print(f"ft_replay: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
