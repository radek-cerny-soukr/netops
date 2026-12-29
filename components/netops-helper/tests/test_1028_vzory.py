"""The Cisco, EOS and Junos interface patterns and canonical names have one definition in the family files."""

import ast
import importlib
from pathlib import Path

import pytest

from netops_core.plugins.cs.read import log_cisco
from netops_helper import proxy, read_policy

PACKAGES = {"family_cisco_slots": "netops_core.plugins.cs.read",
            "family_eos_slots": "netops_core.plugins.ar.read", "family_junos_slots": "netops_core.plugins.ju.read"}
MOVED = {
    "family_cisco_slots": (
        "_CISCO_IOS_RESERVED", "_CISCO_NXOS_RESERVED", "_canonical_cisco_ethernet", "_canonical_cisco_ios_interface",
        "_canonical_cisco_xe_physical", "_canonical_cisco_xe_interface", "_canonical_cisco_nxos_interface",
        "_CISCO_CANONICALIZERS"),
    "family_eos_slots": (
        "_EOS_ETHERNET", "_EOS_PHYSICAL", "_EOS_PC", "_EOS_LOOP", "_EOS_VLAN", "_EOS_INTERFACE",
        "_EOS_PHYSICAL_OR_PC"),
    "family_junos_slots": (
        "_JUNOS_LINE", "_JUNOS_BASE", "_JUNOS_INTERFACE", "_JUNOS_LOGICAL", "_JUNOS_LACP", "_JUNOS_VLAN_KEYWORDS"),
}
PAIRS = [(module, name) for module, names in MOVED.items() for name in names]


def _module(module):
    return importlib.import_module(PACKAGES.get(module, "netops_helper") + "." + module)


def defined(module):
    path = Path(_module(module).__file__)
    names = []
    for node in ast.parse(path.read_text(encoding="utf-8")).body if path.is_file() else ():
        if isinstance(node, ast.FunctionDef):
            names.append(node.name)
        elif isinstance(node, ast.Assign):
            names += [target.id for target in node.targets if isinstance(target, ast.Name)]
    return names


@pytest.mark.parametrize(("module", "name"), PAIRS)
def test_only_the_family_file_defines_the_name(module, name):
    assert defined(module).count(name) == 1
    assert name not in defined("read_policy") + defined("proxy")


@pytest.mark.parametrize("role", [read_policy, proxy])
def test_the_policy_and_the_proxy_use_the_objects_of_the_family_file(role):
    owners = {"family_cisco_slots": role, "family_eos_slots": role._ar, "family_junos_slots": role._ju}
    shared = [(module, name) for module, name in PAIRS if hasattr(owners[module], name)]
    assert {module for module, _ in shared} == set(MOVED)
    for module, name in shared:
        assert getattr(owners[module], name) is getattr(_module(module), name), name


def test_both_canonicalizer_tables_hold_the_same_cisco_functions():
    kinds = {kind for kind in proxy._VENDOR_INTERFACE_CANONICALIZERS if kind.startswith("cisco_")}
    assert len(kinds) == 11
    assert kinds == {kind for kind in read_policy._VENDOR_INTERFACE_CANONICALIZERS if kind.startswith("cisco_")}
    for kind in kinds:
        assert proxy._VENDOR_INTERFACE_CANONICALIZERS[kind] is read_policy._VENDOR_INTERFACE_CANONICALIZERS[kind], kind


@pytest.mark.parametrize(("kind", "value", "expected"), [
    ("cisco_ios_interface", "Gi1/0/1", "GigabitEthernet1/0/1"),
    ("cisco_ios_switchport", "Vlan1", None),
    ("cisco_xe_physical_interface", "Twe1/1/2", "TwentyFiveGigE1/1/2"),
    ("cisco_nxos_port_channel", "Port-channel4096", "Port-channel4096"),
    ("cisco_nxos_ethernet", "Loopback0", None),
])
def test_the_tables_keep_the_cisco_results(kind, value, expected):
    for role in (read_policy, proxy):
        assert role._VENDOR_INTERFACE_CANONICALIZERS[kind](value) == expected


@pytest.mark.parametrize(("kind", "accepted", "refused"), [
    ("eos_lacp_interface", "Ethernet1/1", "Port-Channel10"),
    ("eos_stp_interface", "Port-Channel10", "Vlan10"),
    ("junos_logical_interface", "ae0.0", "ae0"),
    ("junos_lacp_interface", "et-0/0/0", "irb"),
    ("junos_vlan_name", "Users_10", "det"),
])
def test_both_paths_keep_the_eos_and_junos_decisions(kind, accepted, refused):
    assert read_policy._validate_slot(accepted, kind) == accepted
    assert proxy._valid_typed_slot(accepted, kind)
    with pytest.raises(ValueError):
        read_policy._validate_slot(refused, kind)
    assert not proxy._valid_typed_slot(refused, kind)


def test_the_log_reader_takes_both_names_from_the_slots_of_the_family():
    tree = ast.parse(Path(log_cisco.__file__).read_text(encoding="utf-8"))
    taken = {alias.name for node in ast.walk(tree)
             if isinstance(node, ast.ImportFrom) and node.module == "family_cisco_slots" for alias in node.names}
    assert taken == {"_canonical_cisco_ios_interface", "_canonical_cisco_xe_interface"}
    assert not any(hasattr(read_policy, name) for name in taken)
