"""The Fabric Engine transaction: the binding to the Extreme plugin (adapter.transaction_fabric_engine).

A function that receives the device asks the plugin of its platform.

Reach the functions of the other parts and every name the tests replace as netops_admin.execute.<name>."""

from __future__ import annotations

from contextlib import contextmanager

import netops_admin
from netops_admin import plugin_host


@contextmanager
def _fabric_engine_session(runtime, device):
    """The block belongs to the caller: only opening and closing the sessions run in the plugin."""
    transaction = plugin_host.xt_layer("adapter.transaction_fabric_engine")
    session = transaction._fabric_engine_session(runtime, device)
    with plugin_host.converting():
        shells = session.__enter__()
    try:
        yield shells
    except BaseException as error:
        failure = plugin_host.to_api(error)
        with plugin_host.converting():
            session.__exit__(type(failure), failure, error.__traceback__)
        raise
    with plugin_host.converting():
        session.__exit__(None, None, None)


def _fabric_engine_status(shell):
    transaction = plugin_host.xt_layer("adapter.transaction_fabric_engine")
    return transaction._fabric_engine_status(shell)


def _fabric_engine_audit_after(device, identity, before, text):
    transaction = plugin_host.xt_layer("adapter.transaction_fabric_engine")
    return transaction._fabric_engine_audit_after(device, identity, before, text)


def _fabric_engine_audit(device, identity, baseline, predicted):
    from netops_admin import audit_gate

    transaction = plugin_host.xt_layer("adapter.transaction_fabric_engine")
    return transaction._fabric_engine_audit(
        device, identity, baseline, predicted, audit_baseline=plugin_host._service(audit_gate.baseline))


def _fabric_engine_prepared(runtime, device, request, writer, checker, **options):
    transaction = plugin_host.family_layer(device.platform, "adapter.transaction_fabric_engine")
    return transaction._fabric_engine_prepared(
        runtime, device, request, writer, checker,
        fabric_engine_plan=plugin_host._service(netops_admin.engine.fabric_engine_plan), **options)


def _fabric_engine_pair_start(runtime, devices, request, fingerprint, plan, paired, *, undo_of):
    transaction = plugin_host.xt_layer("adapter.transaction_fabric_engine")
    return transaction._fabric_engine_pair_start(runtime, devices, request, fingerprint, plan, paired, undo_of=undo_of)


def _require_fabric_engine_approval(expected_plan):
    transaction = plugin_host.xt_layer("adapter.transaction_fabric_engine")
    return transaction._require_fabric_engine_approval(expected_plan)


def _fabric_engine_apply(runtime, device, request, expected_plan, *, original=None):
    transaction = plugin_host.family_layer(device.platform, "adapter.transaction_fabric_engine")
    return transaction._fabric_engine_apply(
        runtime, device, request, expected_plan, original=original,
        fabric_engine_plan=plugin_host._service(netops_admin.engine.fabric_engine_plan))


def _fabric_engine_write_preflight(runtime, device):
    transaction = plugin_host.family_layer(device.platform, "adapter.transaction_fabric_engine")
    return transaction._fabric_engine_write_preflight(runtime, device)


def _fabric_engine_undo_request(runtime, original, reason, endpoint_impact):
    transaction = plugin_host.xt_layer("adapter.transaction_fabric_engine")
    return transaction._fabric_engine_undo_request(runtime, original, reason, endpoint_impact)


def _fabric_engine_undo_attempt(runtime, original, request):
    transaction = plugin_host.xt_layer("adapter.transaction_fabric_engine")
    return transaction._fabric_engine_undo_attempt(runtime, original, request)


def _fabric_engine_recovery_pending(runtime, record, code):
    transaction = plugin_host.xt_layer("adapter.transaction_fabric_engine")
    return transaction._fabric_engine_recovery_pending(runtime, record, code)


def _recover_fabric_engine(runtime, device, record):
    transaction = plugin_host.family_layer(device.platform, "adapter.transaction_fabric_engine")
    return transaction._recover_fabric_engine(runtime, device, record)
