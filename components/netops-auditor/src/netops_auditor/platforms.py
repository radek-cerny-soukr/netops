"""Auditor's fixed platform registry and interfaces for vendor rules."""
from __future__ import annotations

from dataclasses import dataclass, field
from importlib import import_module
from types import MappingProxyType

from . import l1_cli, l1_exos, l1_fabric_engine, l1_fortios, l1_fortiswitch, l1_junos, l1_linux, l1_ruckus
# Re-exported: the section types live in section_types so that registered parsers can use them.
from .section_types import (  # noqa: F401
    HIDDEN, INCOMPLETE, NOT_SUPPORTED, REASONS, UNPROVEN, VISIBLE, SectionVisibility, SSHStep,
)

TAXONOMY = frozenset({"mgmt", "aaa", "snmp", "time", "logging", "services", "l2", "l3", "ports", "fabric",
                      "scope", "stp", "lldp", "nac", "dhcp", "poe"})


@dataclass(frozen=True)
class SnapshotMetadata:
    inventory_platform: str
    sections: dict = field(default_factory=dict)
    auxiliary: dict = field(default_factory=dict, repr=False)
    complete: bool = False
    integrity_reason: str = ""
    tree: object | None = field(default=None, repr=False)
    # A platform's verified live audit context (FortiADC: identity, visibility, digest of the audited text).
    audit_context: object | None = field(default=None, repr=False, compare=False)

    def visibility(self, section):
        return self.sections.get(section, SectionVisibility(UNPROVEN, "visibility-unproven"))


@dataclass(frozen=True)
class AuditContext:
    intent: dict = field(default_factory=dict)
    snapshot: SnapshotMetadata | None = None
    live: bool = False
    management_policy: dict | None = None
    # False for a caller that reads no audit intent (the Admin audit gate): checks the intent would
    # request stay evaluated there instead of not-evaluated with policy-not-configured.
    intent_read: bool = True

    def visibility(self, section):
        if self.snapshot is not None:
            return self.snapshot.visibility(section)
        return SectionVisibility(UNPROVEN, "visibility-unproven")


@dataclass(frozen=True)
class Platform:
    parser: object
    checks_module: str
    channels: tuple
    aliases: tuple
    collector_module: str | None = None


PLATFORMS = MappingProxyType({
    "arista-eos": Platform(l1_cli, "checks_arista_eos", ("file", "ssh"), ("arista_eos",)),
    "cisco-ios": Platform(l1_cli, "checks_cisco_ios", ("file", "ssh"), ("cisco_ios", "cisco_xe")),
    "cisco-nxos": Platform(l1_cli, "checks_cisco_nxos", ("file", "ssh"), ("cisco_nxos",)),
    "exos": Platform(l1_exos, "checks_exos", ("file", "ssh"), ()),
    "fabric-engine": Platform(l1_fabric_engine, "checks_fabric_engine", ("file", "ssh"),
                              ("fabric_engine", "voss")),
    "fortiadc": Platform(l1_fortios, "checks_fortiadc", ("ssh",), (), "fortiadc_audit"),
    "fortios": Platform(l1_fortios, "checks_fortios", ("file", "ssh", "fortios-rest"), (), "fortios_audit"),
    # Read through the FortiLink controller (FortiGate) over SSH; `run` takes the controller configuration.
    "fortiswitch": Platform(l1_fortiswitch, "checks_fortiswitch", ("ssh",), (), "fortiswitch_collect"),
    "juniper-junos": Platform(l1_junos, "checks_juniper_junos", ("file", "ssh"),
                             ("juniper_junos", "juniper_junos_els")),
    "linux": Platform(l1_linux, "checks_linux", ("file", "ssh"), ()),
    "ruckus": Platform(l1_ruckus, "checks_ruckus", ("file", "ssh"), ("ruckus_unleashed", "ruckus_zoneflex")),
})

INVENTORY_ALIASES = MappingProxyType({
    alias: key for key, spec in PLATFORMS.items() for alias in (key, *spec.aliases)
})


def catalog_key(inventory_platform):
    return INVENTORY_ALIASES.get(inventory_platform)


def optional_collector(platform):
    name = PLATFORMS[platform].collector_module
    if name is None:
        return None
    qualified = f"{__package__}.{name}"
    try:
        return import_module(qualified)
    except ModuleNotFoundError as error:
        if error.name != qualified:
            raise
        return None


def is_snapshot_marker(rule_id):
    if not isinstance(rule_id, str):
        return False
    platform, _, suffix = rule_id.partition(".")
    return platform in PLATFORMS and suffix == "snapshot.incomplete"
