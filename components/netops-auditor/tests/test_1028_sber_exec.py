"""The collection by one configuration command: the shared order in collect_exec, the vendors in family_*."""
import ast
import importlib
from pathlib import Path

import pytest

from netops_auditor import collect, platforms
from netops_core import ssh_collection
from test_multiplatform_collect import Transport, exec_collect, payload, session

PACKAGES = {"family_cisco": "netops_core.plugins.cs.audit",
            "family_eos": "netops_core.plugins.ar.audit", "family_junos": "netops_core.plugins.ju.audit"}
MOVED = {
    "collect_exec": ("EXEC_PLATFORMS", "_frame", "_run_auxiliary", "_session_full", "_documented_end",
                     "_verified_exec", "_section_visibility", "_exec_identity", "_collect_exec"),
    "family_cisco": ("RUNNING", "SNMP_USERS", "IOS_HEADER", "NXOS_FULL_ROLES", "NXOS_VERSION", "NXOS_END"),
    "family_eos": ("EOS_HEADER", "EOS_DEVICE"),
    "family_junos": ("JUNOS_CONFIG", "JUNOS_INHERITANCE", "JUNOS_VERSION", "JUNOS_AUTHORIZATION",
                     "JUNOS_LAST_SECTION"),
}
FAMILY = {"cisco-ios": "family_cisco", "cisco-nxos": "family_cisco", "arista-eos": "family_eos",
          "juniper-junos": "family_junos"}
ALIASES = {"cisco-ios": "cisco_ios", "cisco-nxos": "cisco_nxos", "arista-eos": "arista_eos",
           "juniper-junos": "juniper_junos_els"}
RUNNING = "show running-config"
JUNOS = "show configuration | display set | no-more"


def _tree(name):
    module = importlib.import_module(f"{PACKAGES.get(name, 'netops_auditor')}.{name}")
    return ast.parse(Path(module.__file__).read_text(encoding="utf-8"))


def _defined(name):
    found = set()
    for node in _tree(name).body:
        if isinstance(node, ast.FunctionDef):
            found.add(node.name)
        elif isinstance(node, ast.Assign):
            found.update(target.id for target in node.targets if isinstance(target, ast.Name))
    return found


@pytest.mark.parametrize("module", MOVED)
def test_the_symbols_are_defined_in_their_new_module_only(module):
    assert set(MOVED[module]) <= _defined(module)
    assert not set(MOVED[module]) & _defined("collect")


def test_collector_defaults_are_forwarded_from_cisco():
    from netops_auditor import l1_cli
    from netops_core.plugins.cs.audit import family_cisco

    assert not {"RUNNING", "SNMP_USERS"} & _defined("l1_cli")
    assert l1_cli.RUNNING is family_cisco.RUNNING
    assert l1_cli.SNMP_USERS is family_cisco.SNMP_USERS


@pytest.mark.parametrize("module", ("collect", "collect_exec"))
def test_the_shared_modules_compare_no_vendor(module):
    named = {node.value for node in ast.walk(_tree(module)) if isinstance(node, ast.Constant)}
    assert not named & set(FAMILY)


def test_every_platform_asks_its_family_and_the_order_of_platforms_holds():
    shared = importlib.import_module("netops_auditor.collect_exec")
    assert {key: family.__name__.rpartition(".")[2] for key, family in shared.FAMILY.items()} == FAMILY
    assert collect.EXEC_PLATFORMS == shared.EXEC_PLATFORMS == set(FAMILY)
    assert tuple(collect.SSH_STEPS) == ssh_collection.SSH_PLATFORMS
    for key, family in shared.FAMILY.items():
        assert collect.SSH_STEPS[key] is family.SSH_STEPS[key]
        assert collect.SECTION_PARSERS[key] is platforms.PLATFORMS[key].parser.parse
    assert collect.SECTION_PLATFORMS[:4] == tuple(FAMILY)


@pytest.mark.parametrize("module", sorted(set(FAMILY.values())))
def test_a_family_imports_neither_the_collector_nor_another_family(module):
    imported = set()
    for node in ast.walk(_tree(module)):
        if isinstance(node, ast.ImportFrom) and node.level:
            imported.update([node.module] if node.module else [item.name for item in node.names])
    assert imported <= {"l1_cli", "l1_junos"}


@pytest.mark.parametrize("platform, text, line", [
    ("cisco-ios", 'banner motd ^C\nunfinished\n', 1), ("cisco-nxos", 'banner motd ^C\nunfinished\n', 1),
    ("arista-eos", "banner motd\nunfinished\n", 1), ("juniper-junos", "set system host-name a\nbroken\n", 2),
])
def test_the_unterminated_line_comes_from_the_parser_field_of_the_family(platform, text, line):
    assert collect.unterminated_line(text, platform) == line
    assert collect.unterminated_line("set system host-name a\n", platform) is None


@pytest.mark.parametrize("platform", FAMILY)
def test_a_cut_snapshot_is_one_event_and_asks_no_auxiliary_command(platform):
    primary = JUNOS if platform == "juniper-junos" else RUNNING
    transport = Transport(primary, payload(ALIASES[platform]).rstrip(b"\n"))
    snapshot, events = transport.collect(ALIASES[platform])
    assert snapshot.metadata.integrity_reason == "truncated" and not snapshot.metadata.complete
    assert transport.commands == [primary] and [event.outcome for event in events] == ["failed"]


def test_the_nexus_end_is_asked_after_the_frame():
    body = payload("cisco_nxos")
    snapshot, _ = Transport(RUNNING, body.rstrip(b"\n") + b"\n").collect("cisco_nxos")
    assert snapshot.metadata.integrity_reason == "unknown-end-format"


@pytest.mark.parametrize("platform", ("cisco-nxos", "arista-eos", "juniper-junos"))
def test_the_full_role_of_the_session_proves_the_silent_sections(platform):
    alias = ALIASES[platform]
    silent = {}
    for full in (True, False):
        snapshot = exec_collect(alias, payload(alias), session(alias, full=full))
        assert snapshot.metadata.complete
        silent[full] = {name for name, seen in snapshot.metadata.sections.items() if seen.reason == "verified-profile"}
    assert silent[True] and not silent[False]
