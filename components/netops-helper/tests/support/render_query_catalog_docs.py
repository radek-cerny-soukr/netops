#!/usr/bin/env python3
"""Validate query-source traceability and render the public query catalogue."""

from __future__ import annotations

import argparse
import html
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile
from typing import Any, Mapping
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[2]
SOURCE_REGISTRY = ROOT / "docs/query-sources.json"
OUTPUT = ROOT / "docs/query-catalog.md"
PROFILE_ORDER = (
    "linux",
    "fortinet",
    "exos",
    "fabric_engine",
    "cisco_ios",
    "cisco_xe",
    "cisco_nxos",
    "arista_eos",
    "juniper_junos",
    "juniper_junos_els",
    "ruckus_unleashed",
    "ruckus_zoneflex",
    "fortiadc",
)
# Recorded query declarations of the native plugins (profile -> directory under tests/fixtures/real). The Extreme,
# Linux and Ruckus recordings are kept outside the capture directories, whose entries the capture tests enumerate.
RECORDED_CATALOGUES = {
    "fortinet": "fortinet",
    "fortiadc": "fortiadc",
    "exos": "extreme_exos_catalogue",
    "fabric_engine": "fabric_engine_catalogue",
    "linux": "linux_catalogue",
    "arista_eos": "arista_eos_catalogue",
    "juniper_junos": "juniper_junos_catalogue",
    "juniper_junos_els": "juniper_junos_els_catalogue",
    "ruckus_unleashed": "ruckus_unleashed_catalogue",
    "ruckus_zoneflex": "ruckus_zoneflex_catalogue",
}
COMMUNITY_HOST = "community.fortinet.com"
LOGIN_PROFILES = ("ruckus_unleashed",)
OFFICIAL_HOSTS = {
    "docs.fortinet.com",
    "documentation.extremenetworks.com",
    "www.cisco.com",
    "developer.cisco.com",
    "www.arista.com",
    "labguides.testdrive.arista.com",
    "www.juniper.net",
    "support.ruckuswireless.com",
}
SOURCE_ID_RE = re.compile(r"[A-Z][A-Z0-9-]{2,63}\Z")
VERIFIED_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
PROJECT_NOTE = "Project contract; upstream source audit pending."
LOGIN_NOTE = (
    "Vendor guide behind a support login; documented command syntax; verify exact firmware and account permissions."
)
LOGIN_ACCESS = "login_required"


class RegistryError(ValueError):
    """Raised when the source registry is incomplete or inconsistent."""


class _DuplicateKey(ValueError):
    pass


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKey(key)
        result[key] = value
    return result


def _fail(condition: bool, message: str) -> None:
    if not condition:
        raise RegistryError(message)


def _source_type(profile: str) -> str:
    if profile == "linux":
        return "project_contract"
    if profile in LOGIN_PROFILES:
        return "vendor_login_required"
    return "official_vendor"


def load_registry(path: Path = SOURCE_REGISTRY) -> dict[str, Any]:
    try:
        document = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_object_without_duplicates,
        )
    except (OSError, UnicodeError, json.JSONDecodeError, _DuplicateKey) as exc:
        raise RegistryError("query source registry is unavailable or invalid") from exc
    _fail(isinstance(document, dict), "query source registry root must be an object")
    return document


def load_catalog() -> Mapping[str, Mapping[str, Any]]:
    for source_root in (ROOT / "src", ROOT.parent / "netops-core" / "src", ROOT.parents[1] / "src"):
        if str(source_root) not in sys.path:
            sys.path.insert(0, str(source_root))
    from netops_core.api import Family
    from netops_core.domain import Operation, Role
    from netops_core.platforms import MANIFEST
    from netops_helper import legacy, plugin_host
    from netops_helper.query_catalog import READ_QUERIES, slot_contract

    # The recorded declarations are independent of the registered plugin.
    originals = {profile: json.loads((ROOT / "tests/fixtures/real" / directory / "catalogue.json").read_text())
                 for profile, directory in RECORDED_CATALOGUES.items()}
    registry = plugin_host.registry()
    for spec in MANIFEST.values():
        profile = spec.helper
        if profile is None:
            continue
        original = None
        if not Family[spec.vendor.upper()].adapted:
            _fail(profile in originals, f"no independent declaration: {profile}")
            original = originals[profile]
            _fail(list(original) == list(READ_QUERIES[profile]), f"registered queries differ: {profile}")
        for name, query in READ_QUERIES[profile].items():
            if original is None:
                # Slot metadata needs no host services. The release renderer runs with -I -S.
                slots = plugin_host.plugin_call(name, spec.os, legacy.Slots(), services=())
                _fail(slots == slot_contract(query), f"registered slots differ: {profile}/{name}")
            else:
                capability = registry.select(Operation(Role.HELPER, spec.os, name))
                expected = original[name]["values"]
                slots = [[k, v.inventory, v.kind, v.lookup_only] for k, v in query.slots.items()]
                _fail(capability.slots == tuple(slot[0] for slot in expected["slots"])
                      and slots == expected["slots"]
                      and query.optional_slots == set(expected["optional_slots"])
                      and query.filter_slots == set(expected["filter_slots"]),
                      f"registered slots differ: {profile}/{name}")
    return READ_QUERIES


def _expected_keys(catalog: Mapping[str, Mapping[str, Any]]) -> set[str]:
    return {
        f"{profile}/{query_name}"
        for profile, queries in catalog.items()
        for query_name in queries
    }


def _reference_text(relative: str) -> str:
    pure = PurePosixPath(relative)
    _fail(
        not pure.is_absolute()
        and ".." not in pure.parts
        and len(pure.parts) >= 2
        and pure.parts[0] == "docs",
        f"invalid reference document path: {relative}",
    )
    path = ROOT.joinpath(*pure.parts)
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise RegistryError(f"reference document is unavailable: {relative}") from exc


def validate_registry(
    registry: Mapping[str, Any],
    catalog: Mapping[str, Mapping[str, Any]] | None = None,
) -> None:
    catalog = load_catalog() if catalog is None else catalog
    _fail(
        set(registry) == {"schema", "profiles", "sources", "queries"},
        "registry root fields do not match schema",
    )
    _fail(registry.get("schema") == 1, "unsupported registry schema")
    profiles = registry.get("profiles")
    sources = registry.get("sources")
    queries = registry.get("queries")
    _fail(isinstance(profiles, dict), "profiles must be an object")
    _fail(isinstance(sources, dict), "sources must be an object")
    _fail(isinstance(queries, dict), "queries must be an object")
    _fail(tuple(catalog) == PROFILE_ORDER, "runtime profile order or keyset changed")
    _fail(set(profiles) == set(PROFILE_ORDER), "registry profile keyset changed")
    expected_query_keys = _expected_keys(catalog)
    _fail(set(queries) == expected_query_keys, "registry composite query keyset changed")
    _fail(list(sources) == sorted(sources), "source IDs must be sorted")
    _fail(list(queries) == sorted(queries), "composite query keys must be sorted")

    reference_texts: dict[str, str] = {}
    profile_vendors: dict[str, str | None] = {}
    for profile in PROFILE_ORDER:
        record = profiles[profile]
        _fail(isinstance(record, dict), f"profile record is not an object: {profile}")
        expected_fields = {
            "source_type", "vendor", "baseline", "reference_document"
        }
        if profile == "linux" or profile in LOGIN_PROFILES:
            expected_fields.add("source_note")
        _fail(set(record) == expected_fields, f"invalid profile fields: {profile}")
        expected_type = _source_type(profile)
        _fail(record.get("source_type") == expected_type, f"invalid source type: {profile}")
        vendor = record.get("vendor")
        _fail(
            vendor is None if profile == "linux" else isinstance(vendor, str) and bool(vendor),
            f"invalid profile vendor: {profile}",
        )
        profile_vendors[profile] = vendor
        _fail(
            isinstance(record.get("baseline"), str) and bool(record["baseline"].strip()),
            f"missing profile baseline: {profile}",
        )
        reference = record.get("reference_document")
        _fail(isinstance(reference, str), f"invalid reference document: {profile}")
        reference_texts[profile] = _reference_text(reference)
        if profile == "linux":
            _fail(record.get("source_note") == PROJECT_NOTE, "invalid Linux source marker")
        elif profile in LOGIN_PROFILES:
            _fail(record.get("source_note") == LOGIN_NOTE, f"invalid login-source marker: {profile}")

    source_urls: set[str] = set()
    source_titles: set[str] = set()
    for source_id, record in sources.items():
        _fail(isinstance(source_id, str) and SOURCE_ID_RE.fullmatch(source_id) is not None,
              f"invalid source ID: {source_id}")
        _fail(isinstance(record, dict), f"source record is not an object: {source_id}")
        behind_login = "access" in record
        expected_source_fields = (
            {"vendor", "title", "baseline", "access", "verified_on_device"}
            if behind_login
            else {"vendor", "title", "baseline", "url"}
        )
        _fail(
            set(record) == expected_source_fields,
            f"invalid source fields: {source_id}",
        )
        for field in sorted(expected_source_fields):
            _fail(
                isinstance(record.get(field), str) and bool(record[field].strip()),
                f"source {source_id} has invalid {field}",
            )
        if behind_login:
            _fail(record["access"] == LOGIN_ACCESS, f"invalid source access: {source_id}")
            _fail(
                VERIFIED_DATE_RE.fullmatch(record["verified_on_device"]) is not None,
                f"source behind a login has no measured verification date: {source_id}",
            )
            _fail(
                record["title"] not in source_titles,
                f"duplicate source title: {source_id}",
            )
            source_titles.add(record["title"])
            continue
        url = record["url"]
        parsed = urlsplit(url)
        _fail(parsed.scheme == "https", f"source URL is not HTTPS: {source_id}")
        fortinet_kb = (
            record["vendor"] == "Fortinet" and parsed.hostname == COMMUNITY_HOST
            and re.fullmatch(r"/fortigate-3/(?:technical-tip|troubleshooting-(?:guide|tip))-[a-z0-9-]+-[0-9]+",
                             parsed.path)
        )
        _fail(parsed.hostname in OFFICIAL_HOSTS or fortinet_kb, f"source host is not allowlisted: {source_id}")
        _fail(parsed.username is None and parsed.password is None,
              f"source URL contains user information: {source_id}")
        _fail(parsed.port in (None, 443), f"source URL uses an invalid port: {source_id}")
        _fail(not parsed.fragment, f"source URL contains an unstable fragment: {source_id}")
        _fail(
            not any(
                character.isspace()
                or ord(character) < 32
                or character in "<>|"
                for character in url
            ),
            f"source URL contains invalid characters: {source_id}",
        )
        _fail(url not in source_urls, f"duplicate source URL: {source_id}")
        source_urls.add(url)

    referenced_sources: set[str] = set()
    for composite, record in queries.items():
        _fail(isinstance(record, dict), f"query record is not an object: {composite}")
        profile, query_name = composite.split("/", 1)
        expected_fields = {"profile", "query", "source_type", "source_ids"}
        if profile == "linux" or profile in LOGIN_PROFILES:
            expected_fields.add("source_note")
        _fail(set(record) == expected_fields, f"invalid query fields: {composite}")
        _fail(record.get("profile") == profile, f"profile mismatch: {composite}")
        _fail(record.get("query") == query_name, f"query-name mismatch: {composite}")
        _fail(query_name in catalog[profile], f"unknown runtime query: {composite}")
        source_ids = record.get("source_ids")
        _fail(isinstance(source_ids, list), f"source IDs are not a list: {composite}")
        _fail(
            all(isinstance(source_id, str) for source_id in source_ids),
            f"source ID is not a string: {composite}",
        )
        _fail(len(source_ids) == len(set(source_ids)), f"duplicate source ID: {composite}")
        expected_type = profiles[profile]["source_type"]
        if profile == "fortinet" and any(
            urlsplit(sources.get(source_id, {}).get("url", "")).hostname == COMMUNITY_HOST
            for source_id in source_ids
        ):
            expected_type = "community_reference"
        _fail(record.get("source_type") == expected_type, f"source-type mismatch: {composite}")
        if profile == "linux":
            _fail(not source_ids, f"Linux query falsely claims a vendor source: {composite}")
            _fail(record.get("source_note") == PROJECT_NOTE,
                  f"Linux query lacks pending-audit marker: {composite}")
            continue
        _fail(bool(source_ids), f"vendor query has no source: {composite}")
        if profile in LOGIN_PROFILES:
            _fail(record.get("source_note") == LOGIN_NOTE,
                  f"login-source query lacks its marker: {composite}")
        for source_id in source_ids:
            _fail(source_id in sources, f"unknown source ID {source_id}: {composite}")
            source = sources[source_id]
            _fail(source["vendor"] == profile_vendors[profile],
                  f"source vendor mismatch {source_id}: {composite}")
            anchor = source["title"] if "access" in source else source["url"]
            _fail(anchor in reference_texts[profile],
                  f"source is absent from narrative {source_id}: {composite}")
            referenced_sources.add(source_id)

    _fail(set(sources) == referenced_sources, "registry contains an unreferenced source record")


def _text(value: str) -> str:
    return html.escape(value, quote=False).replace("|", "&#124;")


def _code(value: str) -> str:
    return f"<code>{_text(value)}</code>"


def _slot_cell(query: Any) -> str:
    if not query.slots:
        return "none"
    return "<br>".join(
        _code(f"{parameter} -> {slot.inventory}.{slot.kind}")
        for parameter, slot in query.slots.items()
    )


def _source_cell(registry: Mapping[str, Any], composite: str) -> str:
    record = registry["queries"][composite]
    if record["source_type"] == "project_contract":
        return _text(record["source_note"])
    if record["source_type"] == "vendor_login_required":
        return "<br>".join(
            _text(
                "%s - %s (behind a vendor login; documented command syntax; verify exact firmware and account permissions)"
                % (
                    source_id,
                    registry["sources"][source_id]["title"],
                )
            )
            for source_id in record["source_ids"]
        )
    return "<br>".join(
        f"[{source_id}]({registry['sources'][source_id]['url']})"
        + (" (community KB)" if record["source_type"] == "community_reference" else "")
        for source_id in record["source_ids"]
    )


def render_document(
    registry: Mapping[str, Any],
    catalog: Mapping[str, Mapping[str, Any]] | None = None,
) -> str:
    catalog = load_catalog() if catalog is None else catalog
    validate_registry(registry, catalog)
    total = sum(len(queries) for queries in catalog.values())
    lines = [
        "# NetOps query catalog",
        "",
        "Shared [identity, profiles, typed slots and result states](normalization.md).",
        "Normalized tables and bounded endpoint correlation use these templates and permissions: [switch_read / locate_endpoint](tools.md#normalized-tables-switch_read). No separate command catalogue is maintained.",
        "",
        "This file is generated by `tests/support/render_query_catalog_docs.py` from the runtime query authority and `docs/query-sources.json`. Do not edit it manually.",
        "",
        f"It records {total} exact named query templates across {len(PROFILE_ORDER)} canonical profiles. Parameters follow the type and enrollment rules of the listed slots. `high-volume: yes` is a maintainer advisory that the fixed command returns a variable collection or history known or conservatively expected to require continuation pages. It does not change authorization, opt-in, rate accounting, timeout, snapshot or cache behavior, or the 2,000,000-byte capture cap. `high-volume: no` is not a promise that output is small, cheap, or bounded.",
        "",
        "The Phase-1 catalog excludes configuration writes, software installation, arbitrary CLI, running or startup configuration dumps, debug changes, support bundles, packet capture, file contents and shell access. Fixed configuration views, the Extreme Fabric Engine (VOSS) snapshot projection and selected log views have individual redaction and authorization rules. NX-OS `upgrade_impact` is an explicit opt-in installer precheck with potential CPU and installer-lock impact.",
        "",
        "Use `config_read` for [Cisco configuration sections](tools.md#cisco-configuration-sections) and `snmp_walk` for [SNMP table reads](tools.md#snmp-table-reads).",
        "",
        "Source links establish reviewed syntax and purpose. Community KB links are labelled separately from official vendor documentation. Source links do not prove support, output shape, read-only AAA behavior, or transmitted bytes on a particular target. A source named without a link is a vendor guide that is only reachable behind a vendor login; its row carries the date the syntax was run on a device instead. See the [vendor audit index](vendor-cli-references.md) for limitations and exclusions.",
        "",
    ]
    for profile in PROFILE_ORDER:
        profile_record = registry["profiles"][profile]
        lines.extend((
            f"## `{profile}`",
            "",
            f"Baseline: {profile_record['baseline']}",
            "",
            "| Profile | Query | Exact command template | Parameter -> inventory.kind | High-volume | Description | Source |",
            "|---|---|---|---|---|---|---|",
        ))
        for query_name in sorted(catalog[profile]):
            query = catalog[profile][query_name]
            composite = f"{profile}/{query_name}"
            lines.append(
                "| "
                + " | ".join((
                    _code(profile),
                    _code(query_name),
                    _code(query.command),
                    _slot_cell(query),
                    "yes" if query.high_volume else "no",
                    _text(query.description + (f" Requires {query.requires_device_permission}; read-only account: {query.read_only_account}." if query.requires_device_permission else "")),
                    _source_cell(registry, composite),
                ))
                + " |"
            )
        lines.append("")
    return "\n".join(lines)


def validate_document(
    document: str,
    registry: Mapping[str, Any],
    catalog: Mapping[str, Mapping[str, Any]] | None = None,
) -> None:
    expected = render_document(registry, catalog)
    if document != expected:
        raise RegistryError("generated query catalog differs from runtime authority or registry")


def _require_replaceable(path: Path) -> None:
    try:
        mode = os.stat(path).st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISREG(mode):
        raise RegistryError("output must be absent or a regular file")


def _write_atomic(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o644)
        _require_replaceable(path)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail unless the registry is valid and the generated document is byte-for-byte current",
    )
    args = parser.parse_args()
    try:
        registry = load_registry()
        rendered = render_document(registry)
        if args.check:
            validate_document(OUTPUT.read_text(encoding="utf-8"), registry)
            print("query_catalog_docs=passed")
            return 0
        _write_atomic(OUTPUT, rendered)
    except (OSError, UnicodeError, RegistryError) as exc:
        print(f"query_catalog_docs=failed detail={exc}", file=sys.stderr)
        return 1
    print("query_catalog_docs=rendered")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
