from __future__ import annotations

from functools import cache

from netops_admin import family_ruckus, plugin_host
from netops_admin.errors import Rejected
from netops_core import plan_state
from netops_core.config.policy import policy_digest as _digest
from netops_core.plan_state import MAX_SNAPSHOT_BYTES, PLAN_FORMAT, SECURITY_MODES, is_isolated_plan
# The parts reach each other through this module at call time, so every name stays available here.
from netops_admin.engine_values import (
    UNMEASURED_FIELDS, UNMEASURED_KEYS, REFERENCE_TEXT_ATTRIBUTES, EXOS_SAVE_MODE,
    EXOS_SAVE_MODES, PLAN_FIELDS, PLAN_TEXTS, PLAN_OPTIONAL_TEXTS, PLAN_COUNTS,
    PLAN_TEXT_LISTS, SECRET_PLAN_FIELDS, _HEX64, EXOS_AAA_REST,
)
from netops_admin.engine_state import (
    decode_snapshot, _find_entry, _check_value_requirements, _check_create_values, find_profile, firmware_support,
    _normalizer, _preserve_configured_default, normalize, full_state, check_view, observed_state,
    observed_side, _difference, without_secret_attrs, _entry_state,
    default_restorations, canonical_changes, _referenced, _linked, _protected_references, _checks, _secret_references,
)
from netops_admin.engine_digest import plan_digest
from netops_admin.engine_build import (
    _fortios_plan_input, unmeasured_fields, unmeasured_key, build_plan, build_plan_with_operation,
    _validate_fortios_undo,
)
from netops_admin.engine_operations import (
    fabric_engine_plan, build_batch, _batch_firmware, _snapshot_after, _batch_commands, _batch_step_restored,
    build_save_plan, build_fortios_runtime_plan, build_clear_plan, _clear_tables,
)
from netops_admin.engine_read import (
    _texts, _typed, _read_snapshot_input, _optional_plan_fields, _read_plan,
    _read_secret_fields, secret_plan_check,
)
from netops_admin.engine_verify import verify, _verify, _exos_exact_undo


def __getattr__(name):
    """Keep the former module exports available on first access."""
    if name == "BATCH_UNSUPPORTED":
        from netops_admin.engine_values import BATCH_UNSUPPORTED

        return BATCH_UNSUPPORTED
    if name == "cisco_management_auth":
        return plugin_host.cisco_layer("plan.cisco_management_auth")
    if name == "cisco_port_auth":
        return plugin_host.cisco_layer("plan.cisco_port_auth")
    if name == "cisco_port_settings":
        return plugin_host.cisco_layer("plan.cisco_port_settings")
    if name == "cisco_snmp_profile":
        return plugin_host.cisco_layer("plan.cisco_snmp_profile")
    if name == "cisco_snmp_vacm":
        return plugin_host.cisco_layer("plan.cisco_snmp_vacm")
    if name == "junos":
        return plugin_host.family_layer("junos", "plan.junos")
    if name == "junos_g140":
        return plugin_host.family_layer("junos", "plan.junos_g140")
    raise AttributeError(name)


class _Planner:
    """Resolve the planning adapter after the Admin host (which itself imports engine) is available."""

    def __init__(self, platform):
        self.platform = platform

    def __getattr__(self, name):
        return getattr(plugin_host.capability("planning", self.platform), name)


fortios = _Planner("fortios")


@cache
def _adapters():
    first, last = plugin_host.cisco_layer("plan.aread").engine___adapters()
    eos = plugin_host.family_layer("eos", "plan.eos")
    junos = plugin_host.family_layer("junos", "plan.junos")

    return plugin_host.Adapters(
        {"fortios": fortios, "eos": eos, **first,
         "fortiadc": _Planner("fortiadc"), **last, "junos": junos, "ruckus": family_ruckus.planning()},
        exos=lambda: plugin_host.xt_layer("plan.exos"),
    )


@plugin_host.converting()
def adapter_for(platform: str):
    return plan_state.adapter_for(platform, adapters=_adapters())


@cache
def _port_tables():
    return plugin_host.family_layer("exos", "plan.build_input_extreme").port_tables(_adapters().__getitem__)


@cache
def _impact_platforms():
    """Platforms whose port changes accept endpoint_impact."""
    first, last = plugin_host.cisco_layer("plan.aread").engine___impact_platforms()

    return first + (plugin_host.family_layer("eos", "plan.aread").engine__impact_platforms(),
                    plugin_host.family_layer("junos", "plan.aread").engine__impact_platforms(), last)


@cache
def _batch_platforms():
    first, last = plugin_host.cisco_layer("plan.aread").engine___batch_platforms()

    return (first, plugin_host.family_layer("eos", "plan.aread").engine__batch_platforms(),
            plugin_host.family_layer("junos", "plan.aread").engine__batch_platforms(),
            *plugin_host.family_layer("fortios", "plan.operations_fortinet").BATCH_PLATFORMS, *last)


@cache
def _batch_rollback():
    first, last = plugin_host.cisco_layer("plan.aread").engine___batch_rollback()

    return {
        **first,
        **plugin_host.family_layer("eos", "plan.aread").engine__batch_rollback(),
        **plugin_host.family_layer("junos", "plan.aread").engine__batch_rollback(),
        **last,
    }


@cache
def _plan_ops():
    with plugin_host.converting():
        actions = plugin_host.cisco_layer("plan.aread").engine___plan_ops()

    return ("create", "update", "delete", "move", "clear", "save", "failover", "reboot", "execute", *actions)
