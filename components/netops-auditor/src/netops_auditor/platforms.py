"""Auditor's fixed platform registry and interfaces for vendor rules."""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

from netops_core.domain_schema import (
    HIDDEN, INCOMPLETE, NOT_SUPPORTED, REASONS, UNPROVEN, VISIBLE, SectionVisibility, SSHStep,
)
from netops_core.domain import Operation, Role
from netops_core.platforms import AUDITOR_CATALOGS
from netops_core.rules import AuditContext, SnapshotMetadata, TAXONOMY

from .plugin_host import plugin_call, registry
from . import l1_cli, l1_exos, l1_fabric_engine, l1_fortios, l1_junos, l1_linux, l1_ruckus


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


PLATFORMS = MappingProxyType({
    name: Platform(parser, channels, AUDITOR_CATALOGS[name])
    for name, parser, channels in (
        ("arista-eos", l1_cli, ("file", "ssh")),
        ("cisco-ios", l1_cli, ("file", "ssh")),
        ("cisco-nxos", l1_cli, ("file", "ssh")),
        ("exos", l1_exos, ("file", "ssh")),
        ("fabric-engine", l1_fabric_engine, ("file", "ssh")),
        ("fortiadc", l1_fortios, ("ssh",)),
        ("fortios", l1_fortios, ("file", "ssh", "fortios-rest")),
        # Through the FortiLink controller. The offline input is the controller configuration.
        ("fortiswitch", SwitchParser, ("ssh",)),
        ("juniper-junos", l1_junos, ("file", "ssh")),
        ("linux", l1_linux, ("file", "ssh")),
        ("ruckus", l1_ruckus, ("file", "ssh")),
    )
})

INVENTORY_ALIASES = MappingProxyType({
    alias: key for key, spec in PLATFORMS.items() for alias in (key, *spec.aliases)
})


def catalog_key(inventory_platform):
    return INVENTORY_ALIASES.get(inventory_platform)


def has_collector(platform):
    return Operation(Role.AUDITOR, platform, "collect_ssh") in registry().operations


def is_snapshot_marker(rule_id):
    if not isinstance(rule_id, str):
        return False
    platform, _, suffix = rule_id.partition(".")
    return platform in PLATFORMS and suffix == "snapshot.incomplete"
