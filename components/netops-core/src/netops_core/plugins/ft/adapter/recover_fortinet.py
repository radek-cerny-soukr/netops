"""The Fortinet decisions and steps of the Admin recover; the role keeps the locks, the journal and their order."""

from netops_core.host import AdminHost

from ..plan import fortiadc_certificate_import as certificates, fortios_ntp, fortios_scoped_actions, schema_runtime
from . import batch, fortios_maintenance, fortios_restore, recover
from .return_fortinet import ntp_plan, schema_plan  # noqa: F401 (asked by the role)


def maintenance(record):
    return record.get("kind") == fortios_maintenance.KIND


def recover_maintenance(runtime, record, resources):
    return fortios_maintenance.recover(resources("fortios-maintenance", "fortios", record["device"]), runtime, record)


def restore(record):
    return record.get("kind") == fortios_restore.KIND


def recover_restore(runtime, record, resources):
    return fortios_restore.recover(resources("fortios-restore", "fortios", record["device"]), runtime, record)


def certificate_import(record):
    return record.get("kind") == certificates.KIND


def recover_certificate(plugin_call, runtime, device, record, **blocked):
    return plugin_call("certificate-import.recover", "fortiadc",
                       dict(runtime=runtime, device=device, record=record, **blocked), target=device.name, device=device)


def quarantine(record):
    """The FortiOS quarantine has no return, as the irreversible kinds."""
    return record.get("kind") == fortios_scoped_actions.QUARANTINE_KIND


def schema_access(access, device, *, host: AdminHost):
    return schema_runtime.Access(access, device, host=host)


def ntp_not_started(exec_fortios, access, record, steps):
    return "change_start" not in steps and exec_fortios.safeguard_absent(access, record)


def settle_ntp(runtime, access, record, plan, device, *, host: AdminHost, exec_fortios):
    return fortios_ntp.settle(runtime, access, record, plan, device, reason="NTP operation interrupted",
                              host=host, exec_fortios=exec_fortios)


def direct_plan(plan):
    """A FortiOS plan without a schema transaction."""
    return plan["platform"] == "fortios" and not schema_runtime.is_plan(plan)


def api_not_started(plan, steps):
    return direct_plan(plan) and recover.api_interrupted_before_write(plan, steps)


def stop_api_before_write(runtime, access, record, plan, *, host: AdminHost):
    return batch.stop_api_before_write(runtime, access, record, plan, "interrupted before any mutation",
                                       ["interrupted_before_mutation"], host=host)


def unproven_identity(is_after, warnings, record):
    # Check the legacy journal independently of the registered object UUID comparison.
    return bool(is_after and warnings and "confirm_identity" not in record)


def matches_object_uuid(record, after):
    return recover.matches_object_uuid(record, after)


def another_identity(record, warnings, unproven):
    """The object found is not proven to be the one that the run changed."""
    # another identity than the one the run checked before its confirmation: not this change
    if "confirm_identity" in record and warnings != record["confirm_identity"]:
        return True
    # a record of an earlier version holds no identity checked before its confirmation: a newly
    # read identity (FortiOS uuid_changed) may be another object with the same settings
    return unproven


def adc_primary(plan):
    return plan["platform"] == "fortiadc" and recover.adc_primary(plan)


def adc_return_failure(adc_step, access, runtime, record, plan):
    """None when both members show the state before, else the record settled as unknown."""
    return adc_step("compensation.adc_ha_compensation_failure", access, runtime=runtime, record=record, plan=plan)


def recovers_blocked(device):
    return device.platform == "fortiadc"


def blocked_import(record, device):
    return record and certificate_import(record) and record["device"] == device.name


def compensation_pending(record, restored):
    """restored: the changes that this recover already found in their state before."""
    return recover.adc_compensation_pending(record) and record["change_id"] not in restored


def _recover_adc_compensation(runtime, device, record, *, host: AdminHost, exec_fortiadc):
    execute = host.execute
    plan = execute.stored_plan(runtime, record)
    execute.step(runtime, record, "recovery_start")
    try:
        access = runtime.access_factory(device)
    except Exception as exc:
        execute.step(runtime, record, "recovery_access_failed", type(exc).__name__)
        return record
    with host.access.operation(access):
        return execute.compensate(runtime, exec_fortiadc, access, record, plan, record["reason"], recovering=True)


def unverified_safeguard(record):
    return recover.unverified_safeguard(record)
