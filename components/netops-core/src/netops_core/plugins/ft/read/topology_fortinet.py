"""The Fortinet part of topology, snapshot history and the client report: which operation of the plugin answers.

The role keeps the shared order and asks these at fixed points. `call` is its call of a plugin operation, which binds
the services of the role and turns the errors of the plugin into those of the role."""

from . import fortios_vdom
from .triage_plan import needs_fortios_scope

FORTINET = "fortinet"
# The profile of a FortiGate: the platform with managed switches, a software-switch MAC table and a VDOM output scope.
PLATFORMS = frozenset({FORTINET})


def command_cap(tool: str, platform: str) -> int | None:
    """Base FortiGate plan. FortiLink and VDOM reads share the same limit."""
    return 17 if tool == "topology" and platform == FORTINET else None


def history_availability(kind, scope, managed_switch, *, call):
    return call("availability", FORTINET, dict(kind=kind, scope=scope, managed_switch=managed_switch))


def history_step(kind, managed_switch, *, call):
    return call("step", FORTINET, dict(kind=kind, managed_switch=managed_switch))


def history_units(scope, arguments, every, *, call):
    return call("units", FORTINET, dict(scope=scope, arguments=arguments, every=every))


def history_plan(scope, arguments, *, store, call):
    return call("plan", FORTINET, dict(scope=scope, arguments=arguments, parse_utc=store.parse_utc,
                                       utc_text=store.utc_text))


def managed_switches(scope):
    return scope.read_inventory.get("managed_switches", ()) if scope.platform in PLATFORMS else ()


def redundancy_specs(platform, *, capability, read_spec):
    """Seed the plan from the history declaration before the overview adds its reads."""
    if platform not in PLATFORMS:
        return {}
    spec = read_spec(*capability("history.REDUNDANCY_READ", FORTINET))
    return {spec.id: spec}


def topology_plan(scope, *, switch_sources, ssh_step, redundancy, call):
    return call("history.topology_plan", FORTINET, dict(
        scope=scope, switch_sources=switch_sources, ssh_step=ssh_step,
        redundancy_queries=[(name, spec.query) for name, spec in redundancy.items()]))


def topology_unavailable(scope, specs, *, call):
    return call("history.unavailable", FORTINET, dict(scope=scope, specs=specs))


def outside_scope(scope, rows):
    """Whether a row belongs to another VDOM than the proved output scope of its source."""
    return bool(scope and scope[0] == "multiple" and any(row.get("vdom") != scope[1] for row in rows))


def scope_gap(platform, label, *, call):
    """What a planned source does not measure, for the client report."""
    return call("clients.scope_gap", FORTINET, dict(label=label)) if platform in PLATFORMS else None


def membership_source(supplied, item, auth, current_scope, *, source, call):
    """Check the output scope of a stored source; the VDOM membership read where that source depends on it, or None."""
    if needs_fortios_scope(supplied) and call(
            "history.check_output_scope", FORTINET, dict(
                supplied=supplied, item=item, standard_verified=auth.fortios_output_standard_verified,
                current_scope=current_scope, read_inventory=auth.read_inventory)):
        return source(FORTINET, fortios_vdom.MEMBERSHIP_QUERY)
    return None
