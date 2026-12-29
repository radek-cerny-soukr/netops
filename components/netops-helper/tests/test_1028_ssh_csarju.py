"""What only Cisco, Arista EOS or Junos does in ssh_read lives in family_<name>_page.py; the replies stay the same."""

import ast
import hashlib
import importlib
from pathlib import Path

import pytest

from conftest import _target
from netops_helper import engine, engine_page

SOURCE = Path(engine.__file__).parent
FAMILIES = {
    "family_cisco_page": {"cisco_ios", "cisco_xe", "cisco_nxos"},
    "family_eos_page": {"arista_eos"},
    "family_junos_page": {"juniper_junos", "juniper_junos_els"},
}
# What each family did inside the common functions before the move.
MOVED = {
    "family_cisco_page": (
        'holder["ios_empty_allowed"]', 'holder["ios_qos_nat_vpn"]', 'holder["ios_management"]',
        'holder["xe_log_history"]', 'holder["xe_detail"]', 'holder["ios_security_read"]', "_nxos_firmware",
        "_ios_security_firmware", "_ios_xe_port_firmware", "c9800.DOCUMENTED_RELEASES", "15.9(3)M12",
        "hdiag.triage_health__XE_HEALTH_TESTED", 'holder.get("xe_source_privileged"', "etherchannel_load_balance",
        "redact_cisco_sa_keys", "redact_access_session_redirect", "redact_ios_management",
        "c9800_preserve_numeric_counters", "redact_nxos_snmp_communities", "nxos_management_output", "xe_redact_fhrp",
        "ios_log_warnings", "redact_boot_urls", "upgrade_impact", "log_cisco.xe_log_history", "nxos_log_history",
        "_nxos_probe_complete", "nxos_gateway_detail", "nxos_logging_info", "fhrp.xe_detail",
        "nxos_overlay_diagnostics", "parse_nxos_forwarding", "parse_nxos_qos_hardware", "ios_security_diagnostic",
        "ios_qos_nat_vpn_diagnostics", "summarize_c9800", "ios_xe_qfp_diagnostic", "_snmp_table_masked=",
        "NXOS_MANAGEMENT_QUERIES", "IOS_MANAGEMENT_QUERIES"),
    "family_eos_page": ("eos_management_status", "EOS_LOG_WINDOW_QUERIES", "eos_filter_log_interface"),
    "family_junos_page": (
        'holder["junos_firmware"]', 'holder["junos_redundancy"]', 'holder.get("junos_identity")', "simulation_refused",
        "redact_junos_sa_keys", "_junos_platform_output", "external_archive_unavailable", "junos_firewall_bindings",
        "_JUNOS_LAST_PAGER_MARK", "_junos_traceroute_rows_complete", "TESTED_JUNOS_PLATFORM",
        "junos_firewall_diagnostics", "_junos_count_matches"),
}


def _text(name):
    path = Path(_family(name).__file__)
    assert path.is_file(), path.name + " is missing"
    return path.read_text(encoding="utf-8")


def _family(name):
    packages = {"family_cisco_page": "netops_core.plugins.cs.read",
                "family_eos_page": "netops_core.plugins.ar.read", "family_junos_page": "netops_core.plugins.ju.read"}
    return importlib.import_module(packages.get(name, "netops_helper") + "." + name)


@pytest.mark.parametrize("name,line", [(name, line) for name, lines in MOVED.items() for line in lines])
def test_a_family_step_left_the_common_page(name, line):
    if line == "EOS_LOG_WINDOW_QUERIES":
        # The plugin supplies this catalogue object to the page step as a keyword argument.
        from netops_core.plugins.ar.read import hpage
        from netops_core.plugins.ar.read.query_catalog import arista

        assert hpage.LOG_WINDOW_QUERIES is arista.LOG_WINDOW_QUERIES
        assert "log_window_queries=LOG_WINDOW_QUERIES" in Path(hpage.__file__).read_text(encoding="utf-8")
        assert "p.query in log_window_queries" in _text(name)
        assert "log_window_queries" not in _text("engine_page")
    else:
        assert line in _text(name)
    assert line not in _text("engine_page")


def test_the_common_page_asks_for_every_step_of_the_families():
    asked = {node.args[1].value for node in ast.walk(ast.parse(_text("engine_page")))
             if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "_family_step"}
    for name in FAMILIES:
        offered = {node.name for node in ast.parse(_text(name)).body if isinstance(node, ast.FunctionDef)}
        assert offered and offered <= asked, name


@pytest.mark.parametrize("name", FAMILIES)
def test_the_platforms_of_a_family_have_no_other_family(name):
    assert _family(name).PLATFORMS == FAMILIES[name]
    for platform in FAMILIES[name]:
        assert [f for f in engine_page._FAMILIES if platform in f.PLATFORMS] == [_family(name)]


def test_only_the_common_page_imports_the_family_steps():
    def users(root, *, loaded=False):
        # `loaded` also counts a family step named for the layer loader.
        return {path.relative_to(root).as_posix() for path in root.rglob("*.py")
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
                if (isinstance(node, (ast.Import, ast.ImportFrom)) and any(name in ast.unparse(node) for name in FAMILIES))
                or (isinstance(node, ast.Attribute) and node.attr == "engine_page___page_families")
                or (loaded and isinstance(node, ast.Constant) and isinstance(node.value, str)
                    and node.value.removeprefix("read.") in FAMILIES)}

    assert users(SOURCE) == {"engine_page.py"}
    assert users(Path(_family("family_cisco_page").__file__).parent, loaded=True) == {"hpage.py"}


def _read(monkeypatch, platform, query, text, parameters=None, max_bytes=48000, rc=0):
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    monkeypatch.setattr(engine, "_verified_read", lambda *args, **kwargs: (rc, text))
    auth = _target(platform, query)
    return auth, engine._ssh_read_page(auth, platform, query, parameters or {}, 0, max_bytes)


@pytest.mark.parametrize("platform,name", [("cisco_ios", "family_cisco_page"), ("cisco_xe", "family_cisco_page"),
                                           ("cisco_nxos", "family_cisco_page"), ("arista_eos", "family_eos_page"),
                                           ("juniper_junos", "family_junos_page")])
def test_the_hash_and_the_cache_see_only_the_masked_text(monkeypatch, platform, name):
    family, seen = _family(name), []
    original = getattr(family, "masked_text")

    def masked_text(p, **services):
        seen.append(p.cleaned)
        return original(p, **services)

    monkeypatch.setattr(family, "masked_text", masked_text)
    secret = _target(platform, "version").secret
    raw = "".join("line %d %s\n" % (number, secret) for number in range(400))
    _, reply = _read(monkeypatch, platform, "version", raw, max_bytes=2000)
    assert len(seen) == 1 and secret not in seen[0]
    assert reply["content_sha256"] == hashlib.sha256(seen[0].encode()).hexdigest()
    assert reply["next_offset"] is not None and len(engine._SSH_PAGE_CACHE) == 1
    assert secret not in repr(reply) and secret not in repr(engine._SSH_PAGE_CACHE)


def test_the_flags_of_a_family_are_off_for_the_others():
    def flags(platform, query):
        p = engine_page._page_query(_target(platform, query), platform, query, {}, 0, 48000, None)
        return {name for name in engine_page._FAMILY_FLAGS if getattr(p, name)}

    assert flags("linux", "uptime") == set()
    assert flags("arista_eos", "version") == set()
    assert flags("cisco_nxos", "snmp_statistics") == {"nxos_management"}
    assert flags("cisco_ios", "snmp_statistics") == {"ios_management"}
    assert flags("cisco_ios", "log_warnings") == {"ios_warnings"}
