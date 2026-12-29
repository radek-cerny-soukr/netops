"""Selection of the adapter, snapshot and prompt; the operation kinds.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

import datetime
from contextlib import ExitStack
from functools import cache


import netops_admin
from netops_admin import engine, family_ruckus
from netops_admin import plugin_host
from netops_admin.slots import SECRET_REMOVE
from netops_admin.errors import ACTION_UNSUPPORTED, Rejected, shown
from netops_admin.execute_values import (
    CLEAR_KIND, EXOS_RUNNING_ONLY, EXOS_SAVED, EXOS_SAVE_MODE, EXPIRY_GRACE_SECONDS, EXPIRY_WAIT_SLACK_SECONDS,
    FIRE_AT_FORMAT, JUNOS_FAILOVER_KIND,
)


@cache
def _adapters():
    fortinet = plugin_host.family_layer("fortios", "adapter.dispatch_fortinet")
    ruckus = plugin_host.ru_layer("adapter.dispatch_ruckus")
    family_eos_dispatch = plugin_host.family_layer("arista_eos", "adapter.family_eos_dispatch")
    family_junos_dispatch = plugin_host.family_layer("juniper_junos", "adapter.family_junos_dispatch")
    cisco = plugin_host.cisco_layer("adapter.aapply")

    def execution(dispatch, name):
        return {platform: plugin_host.family_layer(platform, name) for platform in dispatch.adapters()}

    return plugin_host.Adapters(
        {**execution(family_eos_dispatch, "adapter.exec_eos"), **cisco.execute_adapters___adapters(),
         **execution(family_junos_dispatch, "adapter.exec_junos"),
         ruckus.PLATFORM: family_ruckus.execution(), **fortinet.platform_adapters(_ft_adapters())},
        exos=lambda: plugin_host.xt_layer("adapter.exec_exos"),
    )


def _adapter_key(platform, table):
    """The name of the adapter of an operation; a platform with one adapter is its own key."""
    extreme = plugin_host.xt_layer("adapter.dispatch_extreme")

    return extreme.adapter_key(platform, table)


def _adapter(platform: str, schema=False, table=None):
    extreme = plugin_host.xt_layer("adapter.dispatch_extreme")
    fortinet = plugin_host.family_layer("fortios", "adapter.dispatch_fortinet")
    ADAPTERS = _adapters()

    if extreme.is_policy_file(platform, table):
        return plugin_host.xt_layer("adapter.exec_exos_acl")
    vlan_adapter = plugin_host.cisco_layer("adapter.aapply").execute_adapters___adapter(platform, table)
    if vlan_adapter is not None:
        return vlan_adapter
    if platform not in ADAPTERS:
        raise Rejected(["platform %s has no plan and apply adapter" % shown(platform)],
                       reason_codes=[ACTION_UNSUPPORTED])
    adapter = fortinet.adapter(platform, schema, _ft_adapters())
    return ADAPTERS[platform] if adapter is None else adapter


def _snapshot(access, adapter, table):
    from netops_admin.fortinet_execution import exec_fortiadc
    extreme = plugin_host.xt_layer("adapter.dispatch_extreme")
    fortinet = plugin_host.family_layer("fortios", "adapter.dispatch_fortinet")
    ruckus = plugin_host.ru_layer("adapter.dispatch_ruckus")

    with plugin_host.converting() if extreme.is_file_access(access) else ExitStack():
        text = access.snapshot()
    method = (ruckus.snapshot_method(adapter, family_ruckus.execution())
              or fortinet.snapshot_method(adapter, exec_fortiadc, table))
    return text if method is None else getattr(adapter, method)(access, text, table)


def _exos_prompt_spec(**fields):
    from netops_admin.fortinet_execution import PromptSpec
    platform = "exos"
    extreme = plugin_host.family_layer(platform, "adapter.dispatch_extreme")

    return extreme._exos_prompt_spec(PromptSpec=PromptSpec, planning=engine._adapters()[platform], **fields)


@plugin_host.converting()
def _spec(record, *, compensation=False):
    fortinet = plugin_host.family_layer("fortios", "adapter.dispatch_fortinet")
    ruckus = plugin_host.ru_layer("adapter.dispatch_ruckus")

    adapter = netops_admin.execute._adapter(record["plan"]["platform"], fortinet.is_schema_plan(record["plan"]), record["plan"]["table"])
    fields = ruckus.prompt_fields(adapter, family_ruckus.execution(), record["plan"], compensation)
    if fields is not None:
        return adapter.prompt_spec(record["hostname"], **fields)
    others = getattr(adapter, "plan_hostnames", None)
    if others is not None:
        # a Junos host-name change shows the new name in the prompt right after its commit
        return adapter.prompt_spec(record["hostname"], others(record["plan"], record["hostname"]))
    return adapter.prompt_spec(record["hostname"])


def _compensating_spec(record, access, *, compensation=False):
    meta = plugin_host.exports("meta")

    base = netops_admin.execute._spec(record, compensation=compensation)
    return meta.compensating_spec(base, record, access)


def _fire_at(record) -> datetime.datetime:
    return datetime.datetime.strptime(record["safeguard"]["fire_at"], FIRE_AT_FORMAT)


def _exos_save_mode(plan) -> str:
    extreme = plugin_host.family_layer("exos", "adapter.dispatch_extreme")

    return extreme._exos_save_mode(plan, _adapters, EXOS_SAVE_MODE=EXOS_SAVE_MODE, EXOS_SAVED=EXOS_SAVED,
                                   EXOS_RUNNING_ONLY=EXOS_RUNNING_ONLY)


def _compensating(adapter) -> bool:
    return getattr(adapter, "COMPENSATING", False) is True


def _audited_rules(adapter) -> bool:
    return getattr(adapter, "AUDIT_RULES", True) is not False


@cache
def _expiry_wait_limit_seconds():
    from netops_admin.config import SAFEGUARD_MAX_SECONDS

    return SAFEGUARD_MAX_SECONDS + EXPIRY_GRACE_SECONDS + EXPIRY_WAIT_SLACK_SECONDS


@cache
def _ft_adapters():
    from netops_admin.fortinet_execution import exec_fortiadc, exec_fortios, exec_schema_fortios
    meta = plugin_host.exports("meta")

    return {"fortios": exec_fortios, "fortiadc": exec_fortiadc, meta.SCHEMA_ADAPTER: exec_schema_fortios}


@cache
def _other_clear_kinds():
    extreme = plugin_host.family_layer("exos", "adapter.dispatch_extreme")
    family_junos_dispatch = plugin_host.family_layer("juniper_junos", "adapter.family_junos_dispatch")
    family_eos_dispatch = plugin_host.family_layer("arista_eos", "adapter.family_eos_dispatch")
    cisco = plugin_host.cisco_layer("adapter.aapply")

    return {**dict.fromkeys(extreme.CLEAR_PLATFORMS, CLEAR_KIND), **family_junos_dispatch.clear_kinds(),
            **cisco.execute_adapters___other_clear_kinds("nxos"), **family_eos_dispatch.clear_kinds(),
            **cisco.execute_adapters___other_clear_kinds("ios")}


@cache
def _clear_kinds():
    meta = plugin_host.exports("meta")
    OTHER_CLEAR_KINDS = _other_clear_kinds()

    return {**OTHER_CLEAR_KINDS, **meta.CLEAR_KINDS}


@cache
def _save_kinds():
    extreme = plugin_host.family_layer("exos", "adapter.dispatch_extreme")
    family_eos_dispatch = plugin_host.family_layer("arista_eos", "adapter.family_eos_dispatch")
    cisco = plugin_host.cisco_layer("adapter.aapply")

    return {**family_eos_dispatch.save_kinds(), **extreme.save_kinds(), **cisco.execute_adapters___save_kinds()}


@cache
def _irreversible_kinds():
    meta = plugin_host.exports("meta")
    OTHER_CLEAR_KINDS = _other_clear_kinds()
    SAVE_KINDS = _save_kinds()
    family_junos_dispatch = plugin_host.family_layer("juniper_junos", "adapter.family_junos_dispatch")
    cisco = plugin_host.cisco_layer("adapter.aapply")

    # secret-remove is here only for undo_not_applicable; its execution and recover are secret_object's
    return (*OTHER_CLEAR_KINDS.values(), *meta.IRREVERSIBLE_KINDS, *SAVE_KINDS.values(),
            SECRET_REMOVE, JUNOS_FAILOVER_KIND, *cisco.execute_adapters___irreversible_kinds(),
            *family_junos_dispatch.irreversible_kinds())
