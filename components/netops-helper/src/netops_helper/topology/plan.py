"""Concrete reads shared by live topology and periodic snapshot capture.

The step builders are the Core's; the reads of a FortiGate (local and per FortiLink child) and the coverage of its
links are the Fortinet plugin's (``plugin_host``), selected by the profile of the target."""

from __future__ import annotations

from netops_core.history_kinds import ssh_step, table_step  # noqa: F401  (the public names of this module)

from .. import plugin_host, sources
from ..overview import adapter
from ..overview.model import ReadSpec

LINK_KINDS = ("lldp", "interface", "lag", "port_vlan", "vlan")
FORTINET = "fortinet"
CDP_PROFILES = plugin_host.cs_layer("read.cdp").PROFILES


def _fortinet():
    return plugin_host.family_layer(FORTINET, "read.topology_fortinet")


def _extreme():
    return plugin_host.family_layer("exos", "read.topology_exos")


def redundancy_specs(scope):
    """Reuse the overview's read declarations for redundancy, including its data dependencies."""
    module = adapter(scope.platform)
    if module is None:
        return {}
    result = {"system_status": ReadSpec(*plugin_host.capability("history.REDUNDANCY_READ", FORTINET))} \
        if scope.platform in _fortinet().PLATFORMS else {}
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
    fortinet = _fortinet()
    if profile in fortinet.PLATFORMS:
        return fortinet.topology_plan(scope, switch_sources=sources.switch_sources, ssh_step=ssh_step,
                                      redundancy=redundancy_specs(scope), call=plugin_host.plugin_call)
    specs = []

    def add(kind, table, serial=None):
        spec = table_step(kind, table, serial)
        try:
            supported = bool(sources.switch_sources(scope, spec["arguments"]))
        except ValueError:
            supported = False
        if supported:
            specs.append(spec)

    add("lldp", "lldp_neighbor")
    add("interface", "interface")
    if profile in CDP_PROFILES:
        add("cdp", "cdp_neighbor")
    specs.extend(_extreme().edp_steps(scope, ssh_step=ssh_step))

    add("port_vlan", "port_vlan")
    add("lag", "lag")
    add("vlan", "vlan")

    for name, spec in redundancy_specs(scope).items():
        specs.append(ssh_step(f"redundancy:{name}", profile, spec.query))
    return specs


def unavailable(scope, specs):
    """Required coverage that has no qualified read for this profile or FortiLink child."""
    fortinet = _fortinet()
    if scope.platform in fortinet.PLATFORMS:
        return fortinet.topology_unavailable(scope, specs, call=plugin_host.plugin_call)
    available = {snapshot_kind(spec) for spec in specs}
    coverage = [("lldp", None)]
    if ("lldp", None) in available:
        coverage.extend((kind, None) for kind in LINK_KINDS[1:])
    # An overview adapter without a redundancy read declares whether the platform has no such fact at all. Without
    # that declaration redundancy is unmeasured.
    absent = "redundancy" in getattr(adapter(scope.platform), "NOT_APPLICABLE", ())
    if not absent and not any(kind.startswith("red_") for kind, _ in available):
        coverage.append(("redundancy", None))
    return sorted(set(coverage) - available, key=lambda unit: (unit[1] or "", unit[0]))
