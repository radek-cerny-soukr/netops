"""Fortinet branches of the Admin apply/preview dispatch: request checks, clear targets and the PoE status read.

Faithful transfer of the FortiOS and FortiADC branches of the Admin execute module. The role keeps the locks,
the operation records and the dispatcher between the families; every function here takes the already selected
branch (platform name, request, plain values) and raises ``netops_core.api`` errors, which the role translates."""
from __future__ import annotations

import re

from netops_core.api import (
    ACTION_UNSUPPORTED, AccessError, Rejected, SNAPSHOT_INCOMPLETE, SnapshotRejected, StateUnreadable,
    VALUE_INVALID,
)

from . import exec_fortios
from ..identity.fortios import CONFIG_HEADER as HEADER
from ..plan import fortiadc, fortiadc_counter_actions as adc_counters, fortiadc_ha_action as adc_ha
from ..plan import fortios, fortios_ap, fortios_lease, fortios_scoped_actions

FORTIOS = "fortios"
FORTIADC = "fortiadc"


def cycle_request_types(os: str, name: str) -> tuple[type, ...]:
    """Declare the runtime-bearing type without receiving an unchecked request."""
    return (exec_fortios.CycleCall,) if os == FORTIOS and name in exec_fortios.TABLES else ()


def operation_service(name: str, platform: str) -> str | None:
    """Select a service group without opening a host or loading an optional dependency."""
    if name == "actions.read_fortios_poe":
        return "access"
    if platform == FORTIADC and name in (
            "execution", "exec_fortiadc.plan_prechecks", "fortiadc_snmp.require_discovery",
            "fortiadc_snmp.prove_credentials", "compensation.adc_inverse_check",
            "compensation.adc_snmp_inverse_check", "compensation.adc_snmp_restored_check",
            "undo.compensating_snmp_delete_refusal", "undo.compensating_snmp_create_refusal"):
        return "snmp"
    if name == "certificate-import":
        return "crypto"
    if name in ("backup", "backup-unseal", "fortios-restore"):
        return "backup"
    return None


def measurement_target(text, operation) -> dict:
    """The lab measurement target (model and build) named by the first line of a FortiOS snapshot."""
    match = HEADER.match(text.lstrip("﻿").split("\n", 1)[0].strip())
    if match is None or len(match["model"]) > 64:
        raise SnapshotRejected(["the FortiOS snapshot does not identify the measurement target"], SNAPSHOT_INCOMPLETE)
    model = match["model"]
    if model.startswith("FWF"):
        model = "FortiWiFi-" + model[3:]
    elif model.startswith("FGR"):
        model = "FortiGate-Rugged-" + model[3:]
    elif model.startswith("FGT"):
        model = "FortiGate-" + model[3:]
    elif re.match(r"FG(?:VM|[0-9])", model):
        model = "FortiGate-" + model[2:]
    return {"platform": model,
            "version": "%s build%s" % (match["version"], match["build"]), "operation": operation}


# --- apply -------------------------------------------------------------------------------------------------------

def fortiadc_dos_clear(platform, request) -> None:
    """apply: a FortiADC DoS counter clear is refused by its target before anything else is looked at."""
    if getattr(request, "op", None) == "clear" and request.table == adc_counters.DOS and platform == FORTIADC:
        adc_counters.target(request)


def require_preview(request, expected_plan) -> None:
    """apply: certificate replacement, a firewall policy and a NAT object change need the approved preview's plan."""
    if getattr(request, "table", None) == fortiadc.CERT_MEMBER and expected_plan is None:
        raise Rejected(["certificate replacement requires the approved preview's plan_sha256"],
                       reason_codes=["fortiadc_certificate_preview_required"])
    if getattr(request, "table", None) == fortios.POLICY_TABLE and expected_plan is None:
        raise Rejected(["a firewall policy change requires the approved preview's plan_sha256"],
                       reason_codes=["fortios_policy_preview_required"])
    if getattr(request, "table", None) in fortios.NAT_TABLES and expected_plan is None:
        raise Rejected(["a NAT object change requires the approved preview's plan_sha256"],
                       reason_codes=["fortios_nat_preview_required"])


# --- opt-in ------------------------------------------------------------------------------------------------------

def transaction_opt_in(request, opt_in_tables) -> None:
    """opt-in of a schema transaction: a path inside a table that needs its own profile is refused."""
    for operation in request.operations:
        path = " ".join(operation["path"].replace("/", " ").split())
        for table in opt_in_tables:
            if path == table or path.startswith(table + " "):
                raise Rejected(["schema transaction path %r is not supported: %s changes need the %s profile"
                                % (operation["path"], table, table)], reason_codes=[ACTION_UNSUPPORTED])


def fortiadc_certificate_pin(device, request) -> None:
    """opt-in: a FortiADC certificate replacement needs the HTTPS pin of the device."""
    if (device.platform == FORTIADC and request.table == fortiadc.CERT_MEMBER
            and not getattr(device, "fortiadc_https_sha256", None)):
        raise Rejected(["configure the FortiADC HTTPS pin to enable certificate replacement"],
                       reason_codes=["fortiadc_certificate_input_invalid"])


# --- action ------------------------------------------------------------------------------------------------------

def _runtime_tables(platform):
    return fortios_scoped_actions.TABLES if platform == FORTIOS else ()


def transaction_action(platform, request, action) -> None:
    """action of a schema transaction: no profile action, and no FortiOS runtime table path."""
    if action is not None:
        raise Rejected(["operation %s takes no schema transaction" % action], reason_codes=[ACTION_UNSUPPORTED])
    for operation in request.operations:
        raw_path = operation.get("path")
        if not isinstance(raw_path, str) or not raw_path:
            raise Rejected(["schema transaction path is invalid"], reason_codes=[VALUE_INVALID])
        path = " ".join(raw_path.replace("/", " ").split())
        if any(path == table or path.startswith(table + " ") for table in _runtime_tables(platform)):
            raise Rejected(["FortiOS runtime actions require individual approval"], reason_codes=["action_unsupported"])


def batch_change_action(platform, change) -> None:
    """action of one change of a profile batch: FortiOS runtime actions are never batched."""
    if change.table in _runtime_tables(platform):
        raise Rejected(["FortiOS runtime actions require individual approval"], reason_codes=["action_unsupported"])


def wireless_client_action(request) -> None:
    """action of the FortiOS wireless-client table (platform fortios): only a clear naming the client MAC."""
    if request.op != "clear":
        raise Rejected(["wireless-client accepts only clear on FortiOS"], reason_codes=["action_unsupported"])
    fortios_ap.station_target(request.key, request.changes)
    if request.endpoint_impact != request.key:
        raise Rejected(["endpoint_impact must explicitly name the client MAC"],
                       reason_codes=["endpoint_impact_required"])


def scoped_runtime_action(platform, request, action) -> bool:
    """action of a FortiOS runtime table: True when the request was one and its target is valid."""
    if request.table in _runtime_tables(platform) and action is None:
        fortios_scoped_actions.target(request)
        return True
    return False


def fortiadc_execute_ha(request, device) -> None:
    """action execute of a FortiADC HA table (the maintenance tables of FortiADC stay with the role)."""
    adc_ha.target(request, device)


def fortiadc_counters_clear(platform, request) -> bool:
    """action clear: True for a FortiADC counter table with a valid target."""
    if platform == FORTIADC and request.table in adc_counters.TABLES:
        adc_counters.target(request)
        return True
    return False


def fortios_clear(platform, request) -> bool:
    """action clear of a FortiOS DHCP lease or session: True when the request is one and names its client."""
    if platform == FORTIOS and request.table == fortios_lease.TABLE:
        # a lease release moves a client off its address: the request names the address
        if request.endpoint_impact is None:
            raise Rejected(["releasing a DHCP lease affects its client; endpoint_impact naming the request key is"
                            " required"], reason_codes=["endpoint_impact_required"])
        return True
    if platform == FORTIOS and request.table == fortios.SESSION_TABLE:
        if request.endpoint_impact is None or request.endpoint_impact != request.key:
            raise Rejected(["session clear requires endpoint_impact naming the request key"],
                           reason_codes=["endpoint_impact_required"])
        return True
    return False


def fortios_switch_action(platform, request, action, owner) -> None:
    """action of a FortiSwitch port action: the one update the action allows."""
    if platform == FORTIOS and action == owner and action in exec_fortios.ACTION_CHANGES:
        if request.op != "update" or request.changes != exec_fortios.ACTION_CHANGES[action]:
            required, = exec_fortios.ACTION_CHANGES[action].items()
            raise Rejected(["a FortiSwitch %s requires update with %s=%s" % (action, *required)],
                           reason_codes=["action_unsupported"])


# --- clear target ------------------------------------------------------------------------------------------------

def fortiadc_counters_target(platform, request):
    """clear target of a FortiADC counter table, or None when the request is not one."""
    if platform == FORTIADC and request.table in adc_counters.TABLES:
        return adc_counters.target(request)
    return None


def fortios_clear_target(request):
    """clear target of a FortiOS request (session, DHCP lease, wireless client or IPsec recovery)."""
    if request.table == fortios.SESSION_TABLE:
        return fortios.clear_target(request.key, request.changes)
    if request.table == fortios_lease.TABLE:
        return fortios_lease.target(request.table, request.key, request.changes)
    if request.table == fortios_ap.CLIENT:
        return fortios_ap.station_target(request.key, request.changes)
    return fortios.ipsec_target(request)


def fortiadc_clear_target(request):
    """clear target of any other FortiADC clear."""
    return fortiadc.clear_target(request.table, request.key, request.changes)


# --- PoE status --------------------------------------------------------------------------------------------------

def read_fortios_poe(host, runtime, device_name, key):
    """The PoE status of one FortiSwitch port, read under the device lock with the enrolled accounts."""
    device = runtime.config.devices.get(device_name)
    if device is None or device.platform != FORTIOS:
        raise Rejected(["PoE status requires a configured FortiOS device"], reason_codes=["action_unsupported"])
    profile = host.profiles.find_profile(FORTIOS, fortios.SWITCH_POE_CYCLE, device.firmware)
    if not profile.key_pattern.fullmatch(key):
        raise Rejected(["PoE status requires the FortiSwitch serial and port key"], reason_codes=["clear_invalid_target"])
    with runtime.store.lock(device.name), host.execute.device_lock(device):
        runtime.audit.check_writable()
        try:
            scoped = runtime.store.enrollment(device.name, oneshot=True)
            if not (runtime.store.enrollment(device.name) or scoped):
                raise Rejected(["PoE status requires an enrolled device"], reason_codes=["enrollment_required"])
            with host.access.operation(runtime.access_factory(device)) as access:
                text, _ = exec_fortios.snapshot_for_audit(access)
                firmware = fortios.load(text, device.firmware, requests=host.request).firmware
                accounts = host.execute.check_accounts(runtime, exec_fortios, access, device, text, preview=True)
                host.enrollment.require(runtime, device, accounts, firmware, oneshot_proof=(
                    lambda: host.enrollment.verify_oneshot(runtime, device, access, text, accounts, firmware)[0]
                ) if scoped else None)
                sample = exec_fortios.switch_poe_status(access, key)
        except (AccessError, OSError):
            runtime.audit.event("poe-status", device=device.name, key=key, result="rejected",
                                reason_code="state_unreadable")
            raise StateUnreadable(["the pinned FortiOS device could not be read"]) from None
        except Rejected as exc:
            runtime.audit.event("poe-status", device=device.name, key=key, result="rejected",
                                reason_code=exc.reason_codes[0])
            raise
        runtime.audit.event("poe-status", device=device.name, key=key, result="ok")
    return {"result": "ok", "device": device.name, "key": key, **sample.readback()}
