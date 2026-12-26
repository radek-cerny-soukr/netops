"""The FortiOS and FortiADC steps of the Admin's shared clear.

The role keeps the lock, the journal and the order of the steps; a function here returns the decision and the role
records it. The scoped session clear and the FortiADC counter actions run as a whole (clear, exec_fortiadc)."""

from __future__ import annotations

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host, role_callback

from ..plan import fortiadc, fortiadc_counter_actions as adc_counters, fortios, fortios_ap
from . import clear, exec_fortiadc, exec_fortios

PLATFORMS = frozenset(("fortios", "fortiadc"))
RECOVERY_UNREADABLE = "IPsec recovery readback unavailable"


def clear_traits(plan, target):
    """What the shared clear of the role asks of this family (see execute_clear._execute_clear)."""
    if plan["platform"] == "fortiadc":
        return frozenset(("own-run",) if isinstance(target, adc_counters.CounterAction)
                         else ("own-send", "refused-unsent", "exact-readback"))
    return frozenset({fortios.SESSION_TABLE: ("own-run",), fortios.IPSEC_TUNNEL: ("recovery",),
                      fortios_ap.CLIENT: ("recheck", "named-failure")}.get(plan["table"], ()))


def run_clear(runtime, access, record, target, request):
    host = current_host(Role.ADMIN)
    if isinstance(target, adc_counters.CounterAction):
        # the registered adapter of the role binds the host of the FortiADC operations
        return role_callback(host.execute.adapters()["fortiadc"].run_counter_action)(runtime, access, record, target)
    return clear.execute_fortios_clear(runtime, host.execute.as_api(access), record, target, host=host)


def recheck_clear(runtime, access, record, target):
    """The refusal (reason, code) of a wireless clear whose association changed after the approval, or None."""
    access = current_host(Role.ADMIN).execute.as_api(access)
    device = runtime.config.devices[record["device"]]
    try:
        if exec_fortios.wireless_station(access, target, device.protected) != record["plan"]["predicted"]["before"]:
            return "wireless association changed", "plan_changed"
    except Rejected as exc:
        return exc.reasons[0], exc.reason_codes[0]
    return None


def recover_clear(runtime, access, record, target, spec):
    """Recover the IPsec tunnel and return the configuration read after it."""
    host = current_host(Role.ADMIN)
    access = host.execute.as_api(access)
    plan = record["plan"]
    record["readback"] = exec_fortios.recover_ipsec(access, spec, target, plan, runtime.sleep)
    return fortios.load(access.snapshot(), plan["firmware"], requests=host.request)


def recovery_mismatch(record, after):
    return clear.ipsec_recovery_mismatch(record["readback"], after, record["plan"])


def send_clear(runtime, access, record, target, spec):
    access = current_host(Role.ADMIN).execute.as_api(access)
    plan = record["plan"]
    fortiadc.require_ha_write(access, plan.get("fortiadc_ha_role", "standalone"))
    exec_fortiadc.write_clear(access, spec, target, plan)
    return 1, None


def read_back_clear(runtime, access, record, target, *, spec, sent, before):
    host = current_host(Role.ADMIN)
    access = host.execute.as_api(access)
    plan = record["plan"]
    if plan["platform"] == "fortiadc":
        observed = exec_fortiadc.readback_clear(access, spec, target, plan["predicted"]["after"], runtime.sleep)
        record["readback"] = observed
        return observed == plan["predicted"]["after"], fortiadc.clear_snapshot_digest(access.snapshot())
    if plan["table"] == fortios_ap.CLIENT:
        return clear.readback_wireless(runtime, access, record, target, host=host)
    return clear.readback_lease(access, record, target, host=host)


def readback_failure(codes):
    """The reason and code of a wireless readback that failed; codes are those of a refusal, else None."""
    return "wireless readback unavailable", "clear_readback_unreadable" if codes is None else codes[0]
