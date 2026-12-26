"""What the Fortinet platforms add to the Admin's doctor, enrollment, audit gate, one-shot actions and accounts.

The shared steps are in the role (netops_admin readiness, enrollment, audit_gate, oneshot and admin_accounts), which
asks here at the same places. `platform` is the Admin platform: fortios or fortiadc. A refusal is a
:class:`netops_core.api.Rejected`, which the role converts; what a step needs from the role comes from the host or as
an argument. The decisions on supplied observations are in plan.readiness."""
from __future__ import annotations

import secrets

from netops_core.api import AccessError, DEVICE_STATE_CHANGED, Rejected, VALUE_INVALID
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.rules import NOT_EVALUATED

from ..audit import checks_fortiadc
from ..plan import fortiadc, fortios, readiness, schema_runtime
from ..plan.readiness import ONESHOT_PROTOCOL, ONESHOT_SCOPE, PROBE_PREFIX  # noqa: F401 (taken by the role)
from . import oneshot as actions

FORTIOS = "fortios"
FORTIADC = "fortiadc"

# The account fingerprints are tagged and versioned.
tagged_accounts = frozenset({FORTIOS})
# The audit snapshot of a one-shot action is an export of its own, and the check account reads the state before.
audit_export = frozenset({FORTIOS})
# The driver of a one-shot action checks the port again itself.
own_recheck = frozenset({FORTIOS})
# The one-shot actions are in the execution adapter of the role.
execution_actions = {FORTIOS: "exec_fortios"}
# The Auditor supports no policy of the platform.
without_policy = frozenset({FORTIADC})
# The rule catalogue reports the coverage of each rule itself.
rule_coverage = frozenset({FORTIADC})
# The device prechecks and the audit read have the session of the write account.
session_audit = frozenset({FORTIADC})


# Administrator accounts --------------------------------------------------------------------------------------------

def account_fingerprints(adapter, access, device, text, tag_key):
    return adapter.accounts_check(access, device, text, tag_key=tag_key)


def check_recovery_audit(device, record, plan, audited, policy, *, new_blocking, tolerance):
    """The audit after an interrupted trusthost change; `new_blocking` and `tolerance` are those of the role."""
    if new_blocking(device.platform, record["audit_before"], audited, device.name, policy,
                    fortios.SAFEGUARD_PREFIX + record["change_id"][:12] + "-",
                    tolerance(plan)):
        raise Rejected(["trusthost recovery audit found a blocking change"], reason_codes=[DEVICE_STATE_CHANGED])


# Audit gate --------------------------------------------------------------------------------------------------------

def inherent_gap(rule, reason, item):
    # the provenance of a factory certificate is learned from no export; its reason carries the bindings of the
    # SSL profiles, which change outside Admin, so no equality with the side before is asked
    return item["status"] == NOT_EVALUATED and checks_fortiadc.inherent_gap(rule, reason)


def recorded_reason(rule, reason):
    # the journal and the preview keep the inherent reason without the bindings it names
    return checks_fortiadc.REASON_FACTORY if checks_fortiadc.inherent_gap(rule, reason) else reason


def with_context(platform, text, policy, context):
    """The policy the FortiADC rules read: its snapshot context, which must belong to exactly this text."""
    if platform != FORTIADC:
        return policy
    audit_gate = current_host(Role.ADMIN).audit_gate
    if not isinstance(context, checks_fortiadc.SnapshotContext) or not isinstance(text, str) \
            or context.sha256 != audit_gate.sha256(text):
        raise Rejected(["the FortiADC export has no snapshot context of its own; the auditor rules were not evaluated"],
                       reason_codes=[audit_gate.AUDIT_UNREADABLE],
                       reason_details=[{"code": audit_gate.AUDIT_UNREADABLE, "class": "context-missing"}])
    return checks_fortiadc.attach(policy, context)


def configuration_rules(platform, rules):
    if platform == FORTIADC:
        # The Admin gate compares configuration snapshots and has no HTTPS certificate inventory.
        return tuple(rule for rule in rules if rule.id != checks_fortiadc.CERTIFICATE_RULE)
    return rules


# Enrollment --------------------------------------------------------------------------------------------------------

def matched(device, accounts, certificate, fingerprints, *, baseline, match, legacy_binding):
    """Whether an unversioned certificate needs a fingerprint update, or None for a mismatch. The role supplies its
    class `fingerprints`, the read of the stored baseline, the match of the accounts and the binding of the legacy
    accounts."""
    if isinstance(accounts, fingerprints) and "fp_version" not in certificate:
        stored = baseline()
        if (stored and match(stored, accounts)
                and device.management_sources is None and device.rescue_admin is None):
            return readiness._matched(device, certificate, legacy_binding(accounts.legacy))
    return None


def verify_oneshot(runtime, device, access, text, accounts, firmware, *, oneshot_write):
    """Verify the scoped enrollment evidence live; returns the OneshotProof and the management paths.
    `oneshot_write` is the role's check of the rights of the write account."""
    host = current_host(Role.ADMIN)

    def identity(status):
        return readiness.identity(status, firmware, access=host.access)

    snapshot = fortios.load(text, None, requests=host.request)
    addresses = dict.fromkeys((device.address, device.check_address or device.address))
    try:
        live_addresses = fortios.read_management_addresses(snapshot, access.query, *addresses)
    except (AccessError, Rejected):
        raise readiness.management_read_refusal() from None
    paths = readiness.management_paths(snapshot, addresses, live_addresses)
    login, check = access.credential.login, access.check_credential.login
    writer = identity(access.query(fortios.QUERY_CLOCK))
    checker = identity(access.check_query(fortios.QUERY_CLOCK)) if login != check else None
    readiness.verify_oneshot(login, check, writer, checker)
    oneshot_write(access)
    digest = host.enrollment.binding(device, accounts, firmware, runtime.config)
    return readiness.oneshot_proof(digest, accounts.trust, login, check, writer, paths), paths


def oneshot_requested(oneshot, probe):
    """Whether the scoped one-shot enrollment was chosen; it takes no probe."""
    if oneshot:
        if probe is not None:
            raise Rejected(["choose --oneshot or --probe"], reason_codes=[VALUE_INVALID])
    return oneshot


def schema_request(device, probe):
    """The enrollment request of a device with a schema binding, None for any other device."""
    if device.schema is None:
        return None
    _lib, calibration = schema_runtime.policy(device)
    return readiness.schema_probe(device, calibration, probe, secrets.token_hex(6), secrets.token_hex(12))


def enrollment_probe(platform, probe):
    """Table, operation, key and changes of the enrollment self-test."""
    key = PROBE_PREFIX + secrets.token_hex(6) if platform == FORTIOS else None
    return readiness.run(platform, probe, key=key)


fortiadc_probe = readiness.fortiadc_probe
is_schema_plan = schema_runtime.is_plan


def certificate_fields(accounts, fingerprints):
    """The version of the fingerprints that a new certificate binds."""
    return {"fp_version": 2} if isinstance(accounts, fingerprints) else {}


# Doctor ------------------------------------------------------------------------------------------------------------

def table_operations(platform, firmware, profiles, *, lab_measurement=False):
    return readiness._operations(platform, firmware, profiles, lab_measurement=lab_measurement)


def clear_versions(platform):
    return readiness._clear_versions(platform)


def schema_doctor(runtime, device, report, engine):
    """The doctor of a device with a schema binding, None for any other device; `engine` supplies the rule engine."""
    if device.schema is None:
        return None
    host = current_host(Role.ADMIN)
    firmware, operations = schema_runtime.doctor(runtime, device, report, host=host, engine=engine())
    result = host.readiness.result(report, device, firmware)
    result["operations"] = operations
    result["firmware_support"] = {}  # schema workflow: the library is bound to its exact build
    return result


def skipped_checks(write_check, remaining):
    return tuple(readiness.skipped_checks(write_check, remaining))


def _fortiadc_baseline(access, device, *, adc_step, baseline):
    """the eight rules on the export read with the write account in the session of the doctor;
    an unreadable export or a lost session refuses with fortiadc_audit_unreadable."""
    audited = adc_step("compensation.fortiadc_audit_read", access)
    return baseline(device.platform, audited.text, device.name, None, context=audited.context)


def prechecks(access):
    role = fortiadc.require_ha_write(access)
    return readiness._prechecks(role)


def report_result(device, firmware, operations, versions, model):
    return readiness._result(device, firmware, operations, versions)


# One-shot actions --------------------------------------------------------------------------------------------------

def is_reset(action):
    """Whether the action is one PoE reset command, not the off and on phases."""
    return action["primitive"] == "reset"


def wait_options(plan, cycle, side):
    """A port bounce keeps the samples of its wait in the journal."""
    if (plan["platform"], plan["oneshot"]["action"]) == (FORTIOS, "port-bounce"):
        return {"samples": cycle.setdefault("samples", {}).setdefault(side, [])}
    return None


def observation_failure(state, options):
    return actions.observation_failure(state, options["samples"]) if options else None


def audit_snapshot(execution, access):
    """The snapshot of the postcheck and its raw export."""
    return execution.snapshot_for_audit(access)


def audit_source(execution, access, snapshot, raw):
    return execution.audit_source(access, snapshot, raw)


def approved_port_state(driver, access, plan, before):
    """The state before a port bounce, which must be the approved one also after the preflight of the switch port."""
    approved = plan["cycle_state"]
    actions.check_port_state(approved, before, complete=False)
    before = driver.switch_port_preflight(access, plan, state=before)
    actions.check_port_state(approved, before, complete=True)
    return before


def reset_failure_detail(first, off, after, criteria):
    return actions.reset_failure_detail(first, off, after, criteria)
