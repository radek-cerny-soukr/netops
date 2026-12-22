"""The configuration units in Core and the Fortinet plugin answer as the Helper `configuration` module did (1.0.23).

The reference results were recorded once from the Helper (`fixtures/k_parity/configuration1.json`, inputs and results);
this test does not import the Helper module. The services that stay in the role (`credential_header`,
`credential_attribute`, the response chain, the tag key) are test doubles in `support/configuration1_cases.py`.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from netops_core import api, config_snapshot as snap
from netops_core.disclosure import config_text
from netops_core.plugins.ft.disclosure import config_profile as ft
from support import configuration1_cases as cases

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'

PINNED = cases.pinned()
FILES = [(name, index) for name, rows in sorted(PINNED.items()) for index in range(len(rows))]


# The units carried over from the Helper `configuration` module (1.0.23), written out here and not derived from the
# pins or from `CASES`: a unit left out of the pins, the inputs or `call_k` fails `test_every_unit_has_inputs_and_results`.
PINNED_UNITS = {
    "quote_open", "closing_quote", "credential_headers", "header_value_continues", "cli_secret_positions",
    "json_secrets", "published_userinfo", "quoted_value", "public_value", "masked_value", "stored_words",
    "snmp_credential", "project_released", "require_single_vdom", "snapshot_profile", "profile_redaction_version",
    "require", "scope", "redaction_tag", "snapshot_redaction_current", "content_digest", "snapshot",
}
# Units checked by their own tests below (not by pinned inputs).
OTHER_UNITS = {
    "available_memory": "test_available_memory_is_the_smallest_limit",
    "RedactionVersionChanged": "test_redaction_version_text_and_busy_error",
    "ConfigurationCaptureBusy": "test_redaction_version_text_and_busy_error",
}


def test_every_unit_has_inputs_and_results():
    assert set(PINNED) == PINNED_UNITS
    assert set(cases.CASES) == PINNED_UNITS
    assert all(len(PINNED[name]) == len(cases.CASES[name]) for name in PINNED_UNITS)
    assert all(PINNED[name] for name in PINNED_UNITS)
    assert all(callable(globals().get(test)) for test in OTHER_UNITS.values())
    assert sum(len(rows) for rows in PINNED.values()) >= 200
    # each pinned unit is reachable through `call_k` (a unit without a dispatcher branch raises KeyError)
    for name in PINNED_UNITS:
        cases.call_k(name, PINNED[name][0][0])


def test_the_pinned_inputs_are_the_declared_inputs():
    for name in PINNED_UNITS:
        assert [args for args, _ in PINNED[name]] == [tuple(args) for args in cases.CASES[name]], name


@pytest.mark.parametrize("name,index", FILES)
def test_unit_matches_the_pinned_result(name, index):
    args, expected = PINNED[name][index]
    assert cases.call_k(name, args) == expected


def test_crypt_marker_is_not_a_public_value():
    # Keep the synthetic hash marker outside the fixture tree checked for credentials.
    assert cases.call_k("public_value", (["$1$salt$hash"], [])) == ["value", False]


SNMP_PATHS = [("system snmp community",), ("switch-controller snmp-community",),
              ("switch-controller managed-switch", "snmp-community"), ("wireless-controller snmp", "community")]


def test_private_pem_header_is_never_public():
    # Synthetic header only. No key data belongs in the reference fixture.
    assert ft.public_value([f"{_PEM_BEGIN} RSA PRIVATE KEY-----"], []) is False


def test_snmp_credential_names_every_community_path_with_and_without_a_prefix():
    for path in SNMP_PATHS:
        for prefix in ((), ("global",), ("vdom",)):
            assert ft.snmp_credential(prefix + path, "name") is True, (prefix, path)
            assert ft.snmp_credential(prefix + path, "community") is False, (prefix, path)
            assert ft.snmp_credential(prefix + path, "status") is False, (prefix, path)
    for prefix in ((), ("global",), ("vdom",)):
        assert ft.snmp_credential(prefix + ("system health-check",), "community") is True
        assert ft.snmp_credential(prefix + ("system health-check",), "name") is False


@pytest.mark.parametrize("context,field", [
    (("system admin",), "name"), (("system admin",), "community"), (("system snmp user",), "name"),
    (("system snmp sysinfo",), "community"), (("system health-check",), "status"),
    (("system snmp community", "hosts"), "name"), (("global", "global", "system snmp community"), "name"),
    (("system snmp community", "global"), "name"), (("firewall address",), "name"), ((), "name"), ((), "community"),
    (("global",), "name"), (("wireless-controller snmp",), "community"), (("switch-controller managed-switch",), "name"),
])
def test_snmp_credential_refuses_the_same_field_name_elsewhere(context, field):
    assert ft.snmp_credential(context, field) is False


def test_snmp_credential_is_pinned_with_both_outcomes():
    outcomes = {out[1] for _, out in PINNED["snmp_credential"]}
    assert outcomes == {True, False}
    assert len(PINNED["snmp_credential"]) >= 50


def test_main_branches_are_pinned_not_only_refusals():
    """Both outcomes are in the reference: a masking result and a refusal."""
    def kinds(name):
        return {out[0] for _, out in PINNED[name]}
    for name in ("project_released", "require_single_vdom", "snapshot_profile", "require", "scope"):
        assert kinds(name) == {"value", "error"}, name
    released = [out[1] for args, out in PINNED["project_released"] if out[0] == "value" and out[1][2]]
    assert released and all(text.count("<REDACTED:credential#") for text, _, _ in released)
    assert [out[1] for args, out in PINNED["require_single_vdom"] if out[0] == "value"]


def test_refusals_are_value_errors_with_the_original_text():
    for call, text in (
            (lambda: ft.require_single_vdom("x"), "configuration identity could not be verified"),
            (lambda: ft.project_released("x", "linux", credential_attribute=None), "invalid configuration record"),
            (lambda: ft.snapshot_profile("x", "fortios"), "invalid configuration profile"),
            (lambda: ft.snapshot_profile("x", "linux"), "invalid configuration profile"),
            (lambda: ft.require(None, "linux", "read"), "config_platform_not_supported"),
            (lambda: ft.check_scope(cases._scope_auth("linux"), "fortios"), "configuration platform is outside target policy")):
        with pytest.raises(ValueError) as caught:
            call()
        assert isinstance(caught.value, api.PluginError)
        assert str(caught.value) == text


def test_single_vdom_distinguishes_unverifiable_from_unsupported():
    status = cases.CASES["require_single_vdom"][1][0]
    with pytest.raises(api.UnsupportedPlatform, match="verified single-VDOM mode required"):
        ft.require_single_vdom(status)
    with pytest.raises(api.Unparsed):
        ft.require_single_vdom(None)


def test_tcp_port_is_checked_after_the_rights():
    auth, seen = cases._auth("fortinet", ["read"])
    ft.require(auth, "fortios", "read")
    assert seen == [22]
    auth, seen = cases._auth("fortinet", [])
    with pytest.raises(api.PolicyScopeError, match="config access is not enabled for this target"):
        ft.require(auth, "fortios", "read")
    assert seen == []


def test_redaction_version_text_and_busy_error():
    error = snap.RedactionVersionChanged()
    assert isinstance(error, ValueError)
    assert str(error) == ("configuration snapshots were produced with different redaction versions; rebase: take a fresh "
                          "capture or backup and compare it with another fresh one, or approve a new baseline")
    assert snap.REDACTION_VERSION_CHANGED == str(error)
    assert issubclass(snap.ConfigurationCaptureBusy, ValueError)
    assert str(snap.ConfigurationCaptureBusy("another configuration capture or comparison is active")) == (
        "another configuration capture or comparison is active")


@pytest.mark.parametrize("meminfo,limit,current,expected", [
    ("MemAvailable:    2000 kB\n", "max", "0", 2048000),
    ("MemAvailable:    2000 kB\n", "1000000", "400000", 600000),
    ("MemAvailable:    2000 kB\n", "1000000", "1500000", 0),
    ("MemAvailable:    2000 kB\n", "3000000", "0", 2048000),
    ("MemTotal: 5 kB\nMemAvailable: 8 kB\n", None, None, 8192),
    ("MemAvailable: x kB\n", None, None, 0),
    ("MemFree: 5 kB\n", "max", "0", 0),
    (None, None, None, 0),
])
def test_available_memory_is_the_smallest_limit(tmp_path, monkeypatch, meminfo, limit, current, expected):
    root = tmp_path
    (root / "proc").mkdir()
    (root / "sys" / "fs" / "cgroup").mkdir(parents=True)
    if meminfo is not None:
        (root / "proc" / "meminfo").write_text(meminfo)
    if limit is not None:
        (root / "sys" / "fs" / "cgroup" / "memory.max").write_text(limit + "\n")
        (root / "sys" / "fs" / "cgroup" / "memory.current").write_text(current + "\n")
    monkeypatch.setattr(snap, "Path", lambda value: Path(str(root) + value))
    assert snap.available_memory() == expected


def test_available_memory_on_this_host_is_a_count_of_bytes():
    assert type(snap.available_memory()) is int and snap.available_memory() >= 0


def test_modules_import_no_role_and_no_other_plugin():
    roots = {"netops_helper", "netops_admin", "netops_auditor", "netops"}
    for module in (snap, config_text, ft):
        tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = ([item.name for item in node.names] if isinstance(node, ast.Import)
                     else [node.module or ""] if isinstance(node, ast.ImportFrom) and not node.level else [])
            assert not [name for name in names if name.split(".")[0] in roots], module.__name__


@pytest.mark.parametrize("command,expected", cases.B1_CASES)
def test_backup_and_restore_passwords_by_protocol(command, expected):
    """B1: the password of an encrypted backup is masked for every protocol; the file name and the server stay."""
    words = command.split()
    found = ft.cli_secret_positions(words, set())
    assert sorted(found) == expected
    assert all(index < len(words) for index in found)
    masked = ["<M>" if index in found else word for index, word in enumerate(words)]
    assert not [word for word in masked if word.startswith("Demo")]
    for word in words:
        if word.endswith((".conf", ".txt", ".out")) or word.startswith("192.0.2."):
            assert word in masked, word


def test_tftp_backup_password_is_masked_after_the_server():
    words = ["execute", "backup", "config", "tftp", "fg.conf", "192.0.2.1", "DemoBackupPass"]
    assert ft.cli_secret_positions(words, set()) == {6}
    assert ft.cli_secret_positions(words[:-1], set()) == set()
