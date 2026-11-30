"""Concrete reads shared by live topology and periodic snapshot capture."""

from __future__ import annotations

from .. import sources
from ..cdp import PROFILES as CDP_PROFILES
from ..history.kinds import step_id as history_step_id
from ..overview import adapter
from ..overview.model import ReadSpec

LINK_KINDS = ("lldp", "interface", "lag", "port_vlan", "vlan")
FORTINET = "fortinet"


def table_step(kind, table, serial=None):
    arguments = {"table": table}
    if serial is not None:
        arguments["managed_switch"] = serial
    return {"id": history_step_id(kind, serial), "tool": "switch_read", "arguments": arguments}


def ssh_step(kind, profile, query):
    return {"id": kind, "tool": "ssh_read", "arguments": {"platform": profile, "query": query, "parameters": {}}}


def redundancy_specs(scope):
    """Reuse the overview's read declarations for redundancy, including its data dependencies."""
    module = adapter(scope.platform)
    if module is None:
        return {}
    result = {"system_status": ReadSpec("system_status", "system_status", ("redundancy",))} \
        if scope.platform == FORTINET else {}
    for spec in module.plan(scope):
        if "redundancy" in spec.fields and spec.transport == "ssh" and not spec.parameters:
            result[spec.id] = spec
    # Some overview adapters need the identity data when interpreting platform capabilities.
    if result and (identity := sources.identity_query(scope.platform)) is not None:
        result.setdefault(identity, ReadSpec(identity, identity, ("identity",)))
    return result


def snapshot_kind(spec):
    """One independently authorized store unit per concrete source, with a FortiLink serial when present."""
    step_id = spec["id"]
    if step_id.startswith("redundancy:"):
        # The unit name is limited to 32 characters. Overview read IDs are unique within a profile.
        return "red_" + step_id.split(":", 1)[1], None
    return step_id.split("@", 1)[0], spec["arguments"].get("managed_switch")


def plan(scope, arguments):
    """Order the authorized prefix so neighbor and port identity evidence run first."""
    profile = scope.platform
    serials = scope.read_inventory.get("managed_switches", ()) if profile == FORTINET else ()
    specs = []

    def add(kind, table, serial=None):
        spec = table_step(kind, table, serial)
        try:
            supported = bool(sources.switch_sources(scope, spec["arguments"]))
        except ValueError:
            supported = False
        if supported:
            specs.append(spec)

    # Keep each enrolled FortiLink child's LLDP and port proof adjacent. A controller may
    # have more children than the live command budget; the proxy reports the omitted reads.
    for serial in sorted(serials):
        add("lldp", "lldp_neighbor", serial)
        add("interface", "interface", serial)
    add("lldp", "lldp_neighbor")
    add("interface", "interface")
    if profile in CDP_PROFILES:
        add("cdp", "cdp_neighbor")
    if profile == "extreme_exos":
        query = "edp_ports" if "edp_ports" in scope.enabled_queries else "edp_neighbors"
        specs.append(ssh_step("edp", profile, query))

    add("port_vlan", "port_vlan")
    if profile == FORTINET:
        # FortiOS offers an aggregate lookup for an explicitly selected interface.
        # The generic interface allowlist also contains physical ports, so it cannot
        # serve as a list of known aggregates. FortiLink lag uses the registered FortiLink reader.
        for serial in sorted(serials):
            add("lag", "lag", serial)
            add("port_vlan", "port_vlan", serial)
            add("vlan", "vlan", serial)
    else:
        add("lag", "lag")
    add("vlan", "vlan")

    for name, spec in redundancy_specs(scope).items():
        specs.append(ssh_step(f"redundancy:{name}", profile, spec.query))
    return specs


def unavailable(scope, specs):
    """Required coverage that has no qualified read for this profile or FortiLink child."""
    available = {snapshot_kind(spec) for spec in specs}
    coverage = [("lldp", None)]
    if ("lldp", None) in available or scope.platform == FORTINET:
        coverage.extend((kind, None) for kind in LINK_KINDS[1:])
    if scope.platform == FORTINET:
        coverage.extend((kind, serial) for serial in scope.read_inventory.get("managed_switches", ())
                        for kind in LINK_KINDS)
    if not any(kind.startswith("red_") for kind, _ in available):
        coverage.append(("redundancy", None))
    return sorted(set(coverage) - available, key=lambda unit: (unit[1] or "", unit[0]))
