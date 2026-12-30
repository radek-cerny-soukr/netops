from __future__ import annotations

import asyncio
from copy import deepcopy
from dataclasses import replace
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests/support/render_query_catalog_docs.py"
CISCO = ("cisco_ios", "cisco_xe", "cisco_nxos")


def _load(name, path):
    specification = importlib.util.spec_from_file_location(name, path)
    assert specification is not None and specification.loader is not None
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


RENDERER = _load("render_query_catalog_docs", SCRIPT)


@pytest.fixture(scope="module")
def catalog_schema():
    from fastmcp import Client
    from netops_helper import server

    async def fetch():
        async with Client(server.mcp) as client:
            tools = await client.list_tools()
            return next(tool.input_schema for tool in tools if tool.name == "read_query_catalog")

    return asyncio.run(fetch())


def test_query_prefix_declaration(catalog_schema) -> None:
    prefix = catalog_schema["properties"]["query_prefix"]
    assert prefix["default"] == ""
    assert prefix.get("pattern") == "^[a-z0-9_]*$"
    assert prefix.get("maxLength") == 64


@pytest.mark.parametrize(("prefix", "valid"), [
    ("", True), ("system_", True), ("a0_" * 21 + "z", True),
    ("x" * 65, False), ("System_", False), ("systém_", False),
])
def test_query_prefix_schema_matches_public_call(catalog_schema, prefix, valid) -> None:
    from jsonschema import Draft202012Validator
    from netops import worker
    from netops_helper import server

    arguments = {"platform": "fortios", "query_prefix": prefix, "limit": 1}
    result = asyncio.run(worker.HelperBridge().call(server.mcp, "read_query_catalog", arguments))
    assert result["isError"] is not valid
    if valid:
        page = result["structuredContent"]
        assert page == server._query_catalog_payload(**arguments)
        if prefix == "":
            assert page == server._query_catalog_payload(platform="fortios", limit=1)
        if prefix == "system_":
            assert page["returned"] == 1
            assert next(iter(page["queries"]["fortinet"])).startswith(prefix)
    else:
        error = json.loads(result["content"][0]["text"])
        assert error["code"] == -32602
        assert error["data"]["field"] == "platform/query_prefix/offset/limit"
    assert Draft202012Validator(catalog_schema).is_valid(arguments) is valid


def _must_reject(function, *args) -> None:
    try:
        function(*args)
    except (RENDERER.RegistryError, OSError, UnicodeError):
        return
    raise AssertionError("unsafe query-catalog mutation was accepted")


def _mutate_row(document: str, profile: str, query_name: str, mutation) -> str:
    prefix = f"| <code>{profile}</code> | <code>{query_name}</code> |"
    lines = document.splitlines(keepends=True)
    matches = [index for index, line in enumerate(lines) if line.startswith(prefix)]
    assert len(matches) == 1, (profile, query_name, matches)
    index = matches[0]
    mutated = mutation(lines[index])
    assert mutated != lines[index]
    lines[index] = mutated
    return "".join(lines)


def test_native_catalogue_uses_the_registered_query_objects() -> None:
    catalog = RENDERER.load_catalog()
    from netops_core.platforms import MANIFEST
    from netops_helper import plugin_host

    for spec in MANIFEST.values():
        profile = spec.helper
        if profile is None:
            continue
        for name, query in catalog[profile].items():
            assert query is plugin_host.capability(name, spec.os), (profile, name)


def _check_native_cisco() -> None:
    """With the family registered, the catalogue has to match the recording in every compared property."""

    test_native_catalogue_uses_the_registered_query_objects()
    from netops_helper import query_catalog

    def refused():
        with pytest.raises(RENDERER.RegistryError) as caught:
            RENDERER.load_catalog()
        return str(caught.value)

    catalog = query_catalog.READ_QUERIES
    for profile in CISCO:
        recorded = {key: value for key, value in RENDERER.RECORDED_CATALOGUES.items() if key != profile}
        with patch.object(RENDERER, "RECORDED_CATALOGUES", recorded):
            assert refused() == f"no independent declaration: {profile}"
        queries = catalog[profile]
        with patch.object(query_catalog, "READ_QUERIES", {**catalog, profile: dict(reversed(list(queries.items())))}):
            assert refused() == f"registered queries differ: {profile}"
        name, query = next((name, query) for name, query in queries.items() if query.slots)
        slot = next(iter(query.slots))
        for change in ({"slots": {**query.slots, slot: replace(query.slots[slot],
                                                              lookup_only=not query.slots[slot].lookup_only)}},
                       {"optional_slots": query.optional_slots ^ {slot}}, {"filter_slots": query.filter_slots ^ {slot}}):
            changed = {**queries, name: replace(query, **change)}
            with patch.object(query_catalog, "READ_QUERIES", {**catalog, profile: changed}):
                assert refused() == f"registered slots differ: {profile}/{name}"


def test_recorded_cisco_catalogues_hold_once_the_family_is_native() -> None:
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path))
    subprocess.run([sys.executable, "-B", __file__, "native"], env=env, check=True, timeout=60)


def test_renderer_rejects_reordered_native_queries() -> None:
    RENDERER.load_catalog()
    from netops_helper import query_catalog

    catalog = query_catalog.READ_QUERIES
    reordered = dict(reversed(list(catalog["fortinet"].items())))
    with patch.object(query_catalog, "READ_QUERIES", {**catalog, "fortinet": reordered}):
        with pytest.raises(RENDERER.RegistryError) as caught:
            RENDERER.load_catalog()
        assert str(caught.value) == "registered queries differ: fortinet"


def test_renderer_rejects_a_cisco_slot_mismatch() -> None:
    catalog = RENDERER.load_catalog()
    from netops_helper import query_catalog

    cisco = dict(catalog["cisco_ios"])
    cisco["route_lookup"] = replace(cisco["route_lookup"], slots={})
    with patch.object(query_catalog, "READ_QUERIES", {**catalog, "cisco_ios": cisco}):
        with pytest.raises(RENDERER.RegistryError) as caught:
            RENDERER.load_catalog()
        assert str(caught.value) == "registered slots differ: cisco_ios/route_lookup"


def test_renderer_reports_a_missing_native_declaration() -> None:
    RENDERER.load_catalog()
    from netops_core import platforms

    spec = replace(platforms.MANIFEST["fortios"], helper="undeclared")
    with patch.object(platforms, "MANIFEST", {spec.os: spec}):
        with pytest.raises(RENDERER.RegistryError) as caught:
            RENDERER.load_catalog()
        assert str(caught.value) == "no independent declaration: undeclared"


def test_renderer_rejects_a_mutated_plugin_slot(tmp_path) -> None:
    helper = tmp_path / "components/netops-helper"
    core = Path("components/netops-core/src")
    shutil.copytree(ROOT.parents[1] / core, tmp_path / core)
    (tmp_path / "src").symlink_to(ROOT.parents[1] / "src")
    (helper / "tests/support").mkdir(parents=True)
    for name in ("src", "docs"):
        (helper / name).symlink_to(ROOT / name)
    script = helper / "tests/support" / SCRIPT.name
    shutil.copyfile(SCRIPT, script)
    (helper / "tests/fixtures").symlink_to(ROOT / "tests/fixtures")
    source = tmp_path / core / "netops_core/plugins/ft/read/query_catalog/fortinet.py"
    text = source.read_text(encoding="utf-8")
    assert 'Slot("interfaces", "fortios_interface")' in text
    source.write_text(text.replace('Slot("interfaces", "fortios_interface")',
                                   'Slot("interfaces", "fortios_physical_interface")', 1), encoding="utf-8")
    result = subprocess.run([sys.executable, "-I", "-S", "-B", str(script), "--check"],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 1 and "registered slots differ: fortinet/" in result.stderr, result


def test_registry_has_exact_profile_and_composite_keysets() -> None:
    registry = RENDERER.load_registry()
    catalog = RENDERER.load_catalog()
    RENDERER.validate_registry(registry, catalog)
    assert tuple(catalog) == RENDERER.PROFILE_ORDER
    assert set(registry["queries"]) == {
        f"{profile}/{query}" for profile, queries in catalog.items() for query in queries
    }
    vendor = [
        record for record in registry["queries"].values()
        if record["source_type"] == "official_vendor"
    ]
    project = [
        record for record in registry["queries"].values()
        if record["source_type"] == "project_contract"
    ]
    behind_login = [
        record for record in registry["queries"].values()
        if record["source_type"] == "vendor_login_required"
    ]
    community = [record for record in registry["queries"].values() if record["source_type"] == "community_reference"]
    assert {record["query"] for record in community} == {"fortianalyzer_delivery_stats", "switch_poe_unit_temperature"}
    assert len(vendor) == sum(map(len, catalog.values())) - len(project) - len(behind_login) - len(community)
    assert all(
        "://community.fortinet.com/" not in registry["sources"][source_id]["url"]
        for record in vendor for source_id in record["source_ids"]
    )
    assert len(project) == len(catalog["linux"])
    assert len(behind_login) == sum(len(catalog[profile]) for profile in RENDERER.LOGIN_PROFILES)
    assert all(record["source_ids"] for record in vendor)
    reads = registry["queries"]
    assert reads["fortinet/dhcp_range_usage"]["source_ids"] == (
        reads["fortinet/dhcp_reservations"]["source_ids"] + reads["fortinet/dhcp_leases_all"]["source_ids"])
    assert all(not record["source_ids"] for record in project)
    assert all(record["source_note"] == RENDERER.PROJECT_NOTE for record in project)
    assert all(record["source_ids"] for record in behind_login)
    assert all(record["source_note"] == RENDERER.LOGIN_NOTE for record in behind_login)
    assert all(
        "url" not in registry["sources"][source_id]
        for record in behind_login
        for source_id in record["source_ids"]
    )


def test_registry_rejects_community_kb_claimed_as_official_vendor_documentation() -> None:
    registry = RENDERER.load_registry()
    record = registry["queries"]["fortinet/fortianalyzer_delivery_stats"]
    record["source_type"] = "official_vendor"
    _must_reject(RENDERER.validate_registry, registry, RENDERER.load_catalog())


def test_generated_document_is_byte_for_byte_current() -> None:
    registry = RENDERER.load_registry()
    catalog = RENDERER.load_catalog()
    document = (ROOT / "docs/query-catalog.md").read_text(encoding="utf-8")
    RENDERER.validate_document(document, registry, catalog)
    assert document == RENDERER.render_document(registry, catalog)
    for profile, queries in catalog.items():
        for query_name in queries:
            prefix = f"| <code>{profile}</code> | <code>{query_name}</code> |"
            assert document.count(prefix) == 1, f"{profile}/{query_name}"
    data_rows = [line for line in document.splitlines() if line.startswith("| <code>")]
    assert len(data_rows) == sum(map(len, catalog.values()))
    assert all(line.count("|") == 8 for line in data_rows)


def test_catalogue_cli_works_without_installed_packages(tmp_path) -> None:
    result = subprocess.run([sys.executable, "-I", "-S", "-B", str(SCRIPT), "--check"],
                            cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr


def test_helper_configuration_parameter_counts_follow_the_catalog() -> None:
    import re

    catalog = RENDERER.load_catalog()
    queries = [query for profile in catalog.values() for query in profile.values()]
    document = (ROOT.parents[1] / "docs/helper-configuration.md").read_text(encoding="utf-8")
    paragraph = next(line for line in document.splitlines() if "inventory-bound parameter (" in line)
    total = sum(bool(query.slots) for query in queries)
    from netops_helper.query_catalog.model import LITERAL
    from netops_helper.read_policy import LOOKUP_KINDS

    bound = sum(
        any(slot.inventory not in (None, LITERAL) and slot.kind not in LOOKUP_KINDS
            for slot in query.slots.values())
        for query in queries
    )
    lookups = sum(any(slot.kind in LOOKUP_KINDS for slot in query.slots.values()) for query in queries)
    literals = sum(any(slot.inventory in (None, LITERAL) for slot in query.slots.values()) for query in queries)
    literal_description = next(line for line in document.splitlines() if line.startswith("- Literal parameters"))
    lookup_description = next(line for line in document.splitlines() if line.startswith("- Lookup parameters"))
    assert f"({literals} queries)" in literal_description
    assert f"({lookups} queries)" in lookup_description
    assert re.search(rf"\b{total} of the {len(queries)} catalogue queries take a parameter", paragraph)
    assert f"inventory-bound parameter ({bound} queries have one)" in paragraph
    assert f"**{len(queries):,} query templates across {len(catalog)} platform profiles**" in document
    for row in document.splitlines():
        match = re.match(r"^\| `(\w+)` \| .* \| (\d+) (?:catalogue |FortiOS |FortiADC )?quer(?:y|ies)\b", row)
        if match is None:
            continue
        inventory, documented = match.groups()
        count = sum(any(slot.inventory == inventory for slot in query.slots.values()) for query in queries)
        assert int(documented) == count, inventory


def test_document_drift_in_command_slot_volume_and_description_is_rejected() -> None:
    registry = RENDERER.load_registry()
    catalog = RENDERER.load_catalog()
    document = RENDERER.render_document(registry, catalog)
    command = catalog["fortinet"]["system_status"].command
    command_drift = _mutate_row(
        document,
        "fortinet",
        "system_status",
        lambda line: line.replace(RENDERER._code(command), RENDERER._code(command + " altered"), 1),
    )
    _must_reject(RENDERER.validate_document, command_drift, registry, catalog)

    slot_text = RENDERER._slot_cell(catalog["fortinet"]["interface_details"])
    slot_drift = _mutate_row(
        document,
        "fortinet",
        "interface_details",
        lambda line: line.replace(slot_text, slot_text.replace("interfaces.", "wrong."), 1),
    )
    _must_reject(RENDERER.validate_document, slot_drift, registry, catalog)

    volume_drift = _mutate_row(
        document,
        "fortinet",
        "routing_table",
        lambda line: line.replace(" | yes | ", " | no | ", 1),
    )
    _must_reject(RENDERER.validate_document, volume_drift, registry, catalog)

    description = catalog["fortinet"]["system_status"].description
    description_drift = _mutate_row(
        document,
        "fortinet",
        "system_status",
        lambda line: line.replace(description, description + " Altered.", 1),
    )
    _must_reject(RENDERER.validate_document, description_drift, registry, catalog)


def test_missing_same_name_records_in_distinct_profiles_are_rejected() -> None:
    registry = RENDERER.load_registry()
    for composite in ("cisco_xe/version", "juniper_junos_els/version"):
        mutated = deepcopy(registry)
        del mutated["queries"][composite]
        _must_reject(RENDERER.validate_registry, mutated)


def test_unknown_missing_and_duplicate_source_ids_are_rejected() -> None:
    registry = RENDERER.load_registry()
    composite = "fortinet/system_status"

    unknown = deepcopy(registry)
    unknown["queries"][composite]["source_ids"][0] = "F-UNKNOWN-SOURCE"
    _must_reject(RENDERER.validate_registry, unknown)

    missing = deepcopy(registry)
    source_id = missing["queries"][composite]["source_ids"][0]
    del missing["sources"][source_id]
    _must_reject(RENDERER.validate_registry, missing)

    duplicate = deepcopy(registry)
    duplicate["queries"][composite]["source_ids"].append(
        duplicate["queries"][composite]["source_ids"][0]
    )
    _must_reject(RENDERER.validate_registry, duplicate)


def test_duplicate_json_keys_and_unofficial_urls_are_rejected() -> None:
    with tempfile.TemporaryDirectory(prefix="query-registry-negative-") as temporary:
        duplicate = Path(temporary) / "duplicate.json"
        duplicate.write_text(
            '{"schema":1,"schema":1,"profiles":{},"sources":{},"queries":{}}\n',
            encoding="utf-8",
        )
        _must_reject(RENDERER.load_registry, duplicate)

    registry = RENDERER.load_registry()
    source_id = next(iter(registry["sources"]))
    for url in (
        "http://www.cisco.com/reference",
        "https://www.cisco.com.evil.example/reference",
        "https://user:password@www.cisco.com/reference",
        "https://www.cisco.com:8443/reference",
        "https://www.cisco.com/reference#mutable-fragment",
    ):
        mutated = deepcopy(registry)
        mutated["sources"][source_id]["url"] = url
        _must_reject(RENDERER.validate_registry, mutated)


def test_manual_document_edit_is_rejected() -> None:
    registry = RENDERER.load_registry()
    document = RENDERER.render_document(registry)
    _must_reject(
        RENDERER.validate_document,
        document + "\nManual undocumented line.\n",
        registry,
    )


def test_atomic_writer_creates_a_regular_document() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / "docs" / "catalog.md"
        RENDERER._write_atomic(output, "catalog\n")
        assert output.read_text(encoding="utf-8") == "catalog\n"
        assert stat.S_IMODE(output.stat().st_mode) == 0o644
        assert list(output.parent.iterdir()) == [output]


def test_atomic_writer_replaces_a_regular_document() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / "catalog.md"
        output.write_text("previous\n", encoding="utf-8")
        RENDERER._write_atomic(output, "current\n")
        assert output.read_text(encoding="utf-8") == "current\n"
        assert stat.S_IMODE(output.stat().st_mode) == 0o644
        assert list(output.parent.iterdir()) == [output]


def test_atomic_writer_rejects_a_nonregular_output() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / "catalog.md"
        output.write_text("previous\n", encoding="utf-8")
        original_stat = RENDERER.os.stat
        for mode in (stat.S_IFDIR, stat.S_IFIFO, stat.S_IFSOCK):
            def checked_stat(candidate, *args, **kwargs):
                if Path(candidate) == output:
                    return SimpleNamespace(st_mode=mode)
                return original_stat(candidate, *args, **kwargs)

            with patch.object(RENDERER.os, "stat", side_effect=checked_stat):
                with patch.object(RENDERER.os, "replace") as replace:
                    try:
                        RENDERER._write_atomic(output, "current\n")
                    except RENDERER.RegistryError as exc:
                        assert str(exc) == "output must be absent or a regular file"
                    else:
                        raise AssertionError("nonregular output was accepted")
                    replace.assert_not_called()
            assert output.read_text(encoding="utf-8") == "previous\n"
            assert list(output.parent.iterdir()) == [output]


def test_atomic_writer_preserves_a_target_when_stat_fails() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / "catalog.md"
        output.write_text("previous\n", encoding="utf-8")
        original_stat = RENDERER.os.stat
        failure = PermissionError("metadata unavailable")

        def checked_stat(candidate, *args, **kwargs):
            if Path(candidate) == output:
                raise failure
            return original_stat(candidate, *args, **kwargs)

        with patch.object(RENDERER.os, "stat", side_effect=checked_stat):
            with patch.object(RENDERER.os, "replace") as replace:
                try:
                    RENDERER._write_atomic(output, "current\n")
                except PermissionError as exc:
                    assert exc is failure
                else:
                    raise AssertionError("stat failure was suppressed")
                replace.assert_not_called()
        assert output.read_text(encoding="utf-8") == "previous\n"
        assert list(output.parent.iterdir()) == [output]


def _native() -> int:
    _check_native_cisco()
    return 0


if __name__ == "__main__":
    raise SystemExit(_native() if sys.argv[1:] == ["native"] else pytest.main([__file__]))
