"""Auditor's fixed platform registry and interfaces for vendor rules."""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

from netops_core.domain_schema import (
    HIDDEN, INCOMPLETE, NOT_SUPPORTED, REASONS, UNPROVEN, VISIBLE, SectionVisibility, SSHStep,
)
from netops_core.domain import Operation, Role
from netops_core.platforms import AUDITOR_CATALOGS, AUDITOR_IDS, AUDITOR_RULES
from netops_core.rules import AuditContext, SnapshotMetadata, TAXONOMY

from .plugin_host import cisco_audit, family_layer, lx_layer, plugin_call, registry, ru_layer, xt_layer

eos_audit = family_layer("arista-eos", "audit.uaudit")
junos_audit = family_layer("juniper-junos", "audit.uaudit")

# The Switch Engine (EXOS) and Fabric Engine (VOSS) parsers of the Extreme plugin, through the registry.
l1_exos = xt_layer("audit.l1_exos")
l1_fabric_engine = xt_layer("audit.l1_fabric_engine")
# The Linux snapshot parser of the Linux plugin, the same way.
l1_linux = lx_layer("audit.l1_linux")
# The Ruckus snapshot parser of the Ruckus plugin, the same way.
l1_ruckus = ru_layer("audit.l1_ruckus")


class FortiosParser:
    """The FortiOS configuration syntax of the Fortinet plugin, also read for FortiADC, through the registry."""

    @staticmethod
    def parse(text):
        return plugin_call("fortios.parse", "fortios", text, static=True)


class SwitchParser:
    @staticmethod
    def parse(text):
        return plugin_call("parse", "fortiswitch", dict(text=text))

    @staticmethod
    def offline(text, serial):
        return plugin_call("offline", "fortiswitch", dict(text=text, serial=serial))


@dataclass(frozen=True)
class Platform:
    parser: object
    channels: tuple
    aliases: tuple


def _aliases(key):
    """The public Auditor ID (when it differs from the catalogue key) and the inventory aliases."""
    return tuple(dict.fromkeys(name for name in (AUDITOR_IDS[key], *AUDITOR_CATALOGS[key]) if name != key))


# Keyed by the catalogue key (also the rule ID prefix); outputs carry the public Auditor ID (public_id).
PLATFORMS = MappingProxyType({
    name: Platform(parser, channels, _aliases(name))
    for name, parser, channels in (
        ("arista-eos", eos_audit.PARSER, ("file", "ssh")),
        ("cisco-ios", cisco_audit().PARSER, ("file", "ssh")),
        ("cisco-nxos", cisco_audit().PARSER, ("file", "ssh")),
        ("exos", l1_exos, ("file", "ssh")),
        ("fabric-engine", l1_fabric_engine, ("file", "ssh")),
        ("fortiadc", FortiosParser, ("ssh",)),
        ("fortios", FortiosParser, ("file", "ssh", "fortios-rest")),
        # Through the FortiLink controller. The offline input is the controller configuration.
        ("fortiswitch", SwitchParser, ("ssh",)),
        ("juniper-junos", junos_audit.PARSER, ("file", "ssh")),
        ("linux", l1_linux, ("file", "ssh")),
        ("ruckus", l1_ruckus, ("file", "ssh")),
    )
})

INVENTORY_ALIASES = MappingProxyType({
    alias: key for key, spec in PLATFORMS.items() for alias in (key, *spec.aliases)
})


def catalog_key(inventory_platform):
    return INVENTORY_ALIASES.get(inventory_platform)


def public_id(key):
    """The public Auditor ID of a catalogue key, for outputs (other values unchanged)."""
    return AUDITOR_IDS.get(key, key) if isinstance(key, str) else key


def rules_key(platform):
    """The catalogue key of a public Auditor ID, a catalogue key or an inventory alias (input); None if unknown."""
    if not isinstance(platform, str):
        return None
    return AUDITOR_RULES.get(platform) or INVENTORY_ALIASES.get(platform)


def has_collector(platform):
    return Operation(Role.AUDITOR, platform, "collect_ssh") in registry().operations


def is_snapshot_marker(rule_id):
    if not isinstance(rule_id, str):
        return False
    platform, _, suffix = rule_id.partition(".")
    return platform in PLATFORMS and suffix == "snapshot.incomplete"
