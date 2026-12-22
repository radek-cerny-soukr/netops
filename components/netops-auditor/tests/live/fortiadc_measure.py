"""Live FortiADC measurement for the operator of a lab run (a test tool, not part of the product).

Every mode prints numbers, digests of masked text, redacted paths or coverage results only. The password is read from a file named on the command
line; the host key is pinned (no first-contact trust, no ssh-keyscan).

  python -B fortiadc_measure.py measure  --target T --login L --password-file F
  python -B fortiadc_measure.py snapshot --target T --login L --password-file F --out paths.json
  python -B fortiadc_measure.py diff     BEFORE.json AFTER.json
  python -B fortiadc_measure.py scope    --target T --login L --password-file F --admin-login A --admin-password-file G

T is a JSON file: {"address": ..., "port": 22, "host_key_fingerprint": "SHA256:...", "host_key": "ssh-ed25519 ..."}.
"""
from __future__ import annotations

from netops_helper import configuration as config_host
import argparse
import json
import re
import sys
import time
from pathlib import Path
from types import SimpleNamespace

from netops_core.session import SessionError, fortinet_session
from netops_core.plugins.ft.disclosure import config_fortiadc
from netops_helper import configuration

from netops_auditor.plugin_host import capability
from netops_core.plugins.ft.identity import fortios as l1_fortios

checks_fortiadc = capability("checks_fortiadc", "fortiadc")
fortiadc_audit = capability("fortiadc_audit", "fortiadc")
STATUS, EXPORT = fortiadc_audit.STATUS, fortiadc_audit.EXPORT
PAGE_STEPS = (8, 16, 32, 64, 128)
PATH_ID = r"id-[0-9a-f]{16}"
EVIDENCE_PATH = re.compile(r"config " + PATH_ID + r"(?:/edit " + PATH_ID + r")?")
NORMALIZED_DIGEST = re.compile(r"[0-9a-f]{64}")
FAMILIES = (*checks_fortiadc.LIVE_FAMILIES, fortiadc_audit.ACCPROFILE)
# Attributes the catalog and assess read, per family; nested tables whose membership the rules read.
READ_ATTRIBUTES = {
    "system admin": ("trusted-hosts", "is-system-admin", "access-profile", "accprofile-override", "vdom-override"),
    "system interface": ("allowaccess",),
    "system vdom": (),
    "system accprofile": tuple(sorted(checks_fortiadc.AREAS)),
    "load-balance pool": ("health-check-ctrl",),
    "load-balance client-ssl-profile": ("ssl-allowed-versions", "forward-proxy",
                                        *checks_fortiadc.CERTIFICATE_BINDING_FIELDS),
}
NESTED = {"load-balance pool": ("pool_member",)}
AREA_OF = {"system admin": "system", "system accprofile": "system",
           "system interface": "networking", "system vdom": "system",
           "load-balance pool": "load-balance", "load-balance client-ssl-profile": "load-balance"}


class Credential:
    kind = "password"

    def __init__(self, login, path):
        self.login = login
        self._path = Path(path)

    def use(self):
        return self._path.read_text(encoding="utf-8").rstrip("\n")


def _target(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return SimpleNamespace(platform="fortiadc", address=data["address"], port=data.get("port", 22),
                           host_key_fingerprint=data["host_key_fingerprint"], host_key=data["host_key"],
                           legacy_ssh=None)


def _session(args, login=None, password=None):
    return fortinet_session(_target(args.target), Credential(login or args.login, password or args.password_file),
                            connect_timeout_seconds=20, timeout_seconds=600, idle_timeout_seconds=30,
                            capture_max_bytes=64 * 1024 * 1024, max_pages=1024)


def _timed(session, command, pages):
    stamps = []
    started = time.monotonic()
    before = session.seen_bytes
    chunks = []

    def consumer(data):
        stamps.append(time.monotonic())
        chunks.append(bytes(data))

    result = session.run(command, stdout_consumer=consumer, timeout_seconds=600, idle_timeout_seconds=30,
                         capture_max_bytes=64 * 1024 * 1024, max_pages=pages)
    ended = time.monotonic()
    points = [started, *stamps, ended]
    gaps = [b - a for a, b in zip(points, points[1:])] or [0.0]
    return result, b"".join(chunks), {
        "rc": result.rc,
        "body_bytes": sum(len(chunk) for chunk in chunks),
        "transport_bytes": session.seen_bytes - before,
        "seconds": round(ended - started, 3),
        # The interval between body deliveries of Core, not between transport blocks.
        "max_body_delivery_interval_seconds": round(max(gaps), 3),
    }


def measure(args):
    report = {}
    with _session(args) as session:
        report["login_transport_bytes"] = session.seen_bytes
        result, data, report["identity"] = _timed(session, STATUS, 0)
        try:
            identity = fortiadc_audit.check_identity(data)
            report["identity_check"] = "ok " + _public_identity(identity)
        except fortiadc_audit.IdentityError as error:
            report["identity_check"] = error.code
        result, data, report["export"] = _timed(session, EXPORT, 1024)
        text, tree, reason, duplicates = fortiadc_audit.validated(data)
        report["export_integrity"] = reason or "valid"
        report["export_duplicated_families"] = sorted(duplicates.intersection(FAMILIES))
        report["export_logical_lines"] = sum(1 for _ in l1_fortios.logical_lines(text)) if text else 0
    smallest = None
    for pages in PAGE_STEPS:
        with _session(args) as session:
            try:
                result = session.run(EXPORT, timeout_seconds=600, idle_timeout_seconds=30,
                                     capture_max_bytes=64 * 1024 * 1024, max_pages=pages)
                outcome = "ok rc %d" % result.rc
                if result.rc == 0 and smallest is None:
                    smallest = pages
            except SessionError as error:
                outcome = "error " + str(error.code)
        report["max_pages_%d" % pages] = outcome
    report["smallest_successful_max_pages"] = smallest
    print(json.dumps(report, indent=1, sort_keys=True))


def _public_identity(identity):
    model, version, build = identity
    label = model if model == checks_fortiadc.TESTED[0] else checks_fortiadc.TESTED_NAME
    return " ".join((label, version, build))


def normalized(text):
    """Digest the Helper's approved FortiADC redaction of complete logical values."""
    content, _, _ = configuration.redact(text, (), "all", policy=config_fortiadc.policy_for(config_fortiadc.SUPPORTED, configuration=config_host))
    return content.sha256


def _structure(node, include_entries=True):
    """Record attribute presence, set/unset states and child structure using redacted labels."""
    identify = checks_fortiadc.object_id
    return {
        "attributes": {identify("attribute", name): attr.unset for name, attr in node.attrs.items()},
        "tables": {identify("table", name): _structure(sub) for name, sub in node.sub.items()},
        "entries": ({identify("entry", name): _structure(row) for name, row in node.entries.items()}
                    if include_entries else {}),
    }


def object_paths(tree):
    """Top-level redacted paths and their structure, independent of configuration values."""
    identify = checks_fortiadc.object_id
    paths = {}
    for family, node in tree.sub.items():
        path = "config " + identify("config", family)
        paths[path] = _structure(node, include_entries=False)
        for name, entry in node.entries.items():
            paths[path + "/edit " + identify(family, name)] = _structure(entry)
    return paths


def snapshot(args):
    with _session(args) as session:
        result = session.run(EXPORT, timeout_seconds=600, idle_timeout_seconds=30,
                             capture_max_bytes=64 * 1024 * 1024, max_pages=1024)
    text, tree, reason, duplicates = fortiadc_audit.validated(result.stdout)
    if result.rc != 0 or result.continuation or reason or duplicates:
        print(json.dumps({"integrity": reason or "unverified"}))
        return 3
    try:
        digest = normalized(text)
    except configuration.ConfigurationRedactionError:
        print(json.dumps({"integrity": "redaction-unverified"}))
        return 3
    view = {"version": 2, "normalized_sha256": digest, "lines": text.count("\n"), "paths": object_paths(tree)}
    Path(args.out).write_text(json.dumps(view, sort_keys=True), encoding="utf-8")
    print(json.dumps({"integrity": "valid", "normalized_sha256": digest, "lines": view["lines"],
                      "objects": len(view["paths"])}))
    return 0


def _evidence_snapshot(path):
    view = json.loads(Path(path).read_text(encoding="utf-8"))
    if (not isinstance(view, dict) or view.get("version") != 2 or type(view.get("lines")) is not int
            or not isinstance(view.get("normalized_sha256"), str)
            or not NORMALIZED_DIGEST.fullmatch(view["normalized_sha256"])
            or not isinstance(view.get("paths"), dict) or not all(EVIDENCE_PATH.fullmatch(key) for key in view["paths"])):
        raise ValueError("unverified evidence snapshot")
    return view


def diff(args):
    try:
        before, after = (_evidence_snapshot(path) for path in (args.before, args.after))
    except (OSError, ValueError):
        print(json.dumps({"integrity": "unverified-evidence"}))
        return 3
    old, new = before["paths"], after["paths"]
    print(json.dumps({
        "normalized_sha256": [before["normalized_sha256"], after["normalized_sha256"]],
        "lines": [before["lines"], after["lines"]],
        "added": sorted(set(new) - set(old)),
        "removed": sorted(set(old) - set(new)),
        "changed": sorted(name for name in set(old) & set(new) if old[name] != new[name]),
    }, indent=1))
    return 0


def _view(tree):
    """Keep exact attribute states and nested membership in memory for L1 comparison."""
    view = {}
    for family in FAMILIES:
        node = tree.section(family)
        if node is None:
            view[family] = None
            continue
        entries = {}
        for name, entry in node.entries.items():
            attributes = {attr: (entry.attrs[attr].unset, entry.attrs[attr].values)
                          for attr in READ_ATTRIBUTES[family] if attr in entry.attrs}
            nested = {table: sorted(entry.sub[table].entries) for table in NESTED.get(family, ())
                      if table in entry.sub}
            entries[name] = (attributes, nested)
        view[family] = entries
    return view


def scope(args):
    exports = []
    for login, password in ((args.login, args.password_file), (args.admin_login, args.admin_password_file)):
        with _session(args, login, password) as session:
            identity = fortiadc_audit.check_identity(session.run(STATUS, max_pages=0).stdout)
            result = session.run(EXPORT, timeout_seconds=600, idle_timeout_seconds=30,
                                 capture_max_bytes=64 * 1024 * 1024, max_pages=1024)
        text, tree, reason, duplicates = fortiadc_audit.validated(result.stdout)
        exports.append((identity, tree, reason, duplicates))
    (identity, tree, reason, duplicates), (admin_identity, admin_tree, admin_reason, admin_duplicates) = exports
    report = {"identity": _public_identity(identity), "integrity": [reason or "valid", admin_reason or "valid"]}
    if (reason or admin_reason or identity != admin_identity
            or set(FAMILIES).intersection(duplicates | admin_duplicates)
            or fortiadc_audit.assess(admin_tree, args.admin_login, admin_identity, admin_duplicates)):
        report["result"] = "unverified"
        print(json.dumps(report))
        return 3
    report["assess"] = fortiadc_audit.assess(tree, args.login, identity, duplicates)
    mine, admin = _view(tree), _view(admin_tree)
    differences = {}
    for family in FAMILIES:
        if mine[family] is None or admin[family] is None:
            if mine[family] != admin[family]:
                differences[family] = "family presence differs"
            continue
        keys = set(mine[family]) ^ set(admin[family])
        values = sum(1 for name in set(mine[family]) & set(admin[family])
                     if mine[family][name] != admin[family][name])
        if keys or values:
            differences[family] = {"objects_only_on_one_side": len(keys), "objects_with_other_values": values,
                                   "area": AREA_OF[family]}
    report["families_compared"] = list(FAMILIES)
    report["objects_compared"] = {family: len(admin[family] or {}) for family in FAMILIES}
    report["differences"] = differences
    report["result"] = "same" if not differences else "differs"
    print(json.dumps(report, indent=1, sort_keys=True))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("measure", "snapshot", "scope"):
        item = sub.add_parser(name)
        item.add_argument("--target", required=True)
        item.add_argument("--login", required=True)
        item.add_argument("--password-file", required=True)
        if name == "snapshot":
            item.add_argument("--out", required=True)
        if name == "scope":
            item.add_argument("--admin-login", required=True)
            item.add_argument("--admin-password-file", required=True)
    item = sub.add_parser("diff")
    item.add_argument("before")
    item.add_argument("after")
    args = parser.parse_args(argv)
    try:
        return {"measure": measure, "snapshot": snapshot, "diff": diff, "scope": scope}[args.mode](args) or 0
    except SessionError as error:
        print(json.dumps({"session_error": error.code}))
        return 2
    except fortiadc_audit.IdentityError as error:
        print(json.dumps({"identity_error": error.code}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
