"""Fabric Engine restart and restore: the binding to the Extreme plugin.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

from netops_admin import plugin_host


def _recover_fabric_engine_restart(runtime, device, record):
    operations = plugin_host.xt_layer("adapter.transaction_ops_fabric_engine")
    return operations._recover_fabric_engine_restart(runtime, device, record)


def fabric_engine_restore(runtime, device, source, request, **options):
    operations = plugin_host.xt_layer("adapter.transaction_ops_fabric_engine")
    return operations.fabric_engine_restore(runtime, device, source, request, **options)
