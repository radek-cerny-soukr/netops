"""Admin dispatch with per-operation planning, audit and execution services."""

from dataclasses import dataclass
from functools import partial
from types import MappingProxyType, SimpleNamespace
from typing import Protocol

from netops_core.api import Capability
from netops_core.domain import Role
from netops_core.host import AdminHost

from .. import Kind, _call, _host, _operation_name, _value
from ..plan import (
    batch as batch_plan, changeset, digest, fortiadc, fortiadc_certificate_import as certificates,
    fortiadc_counter_actions, fortiadc_ha_action, fortiadc_healthcheck, fortiadc_management_profiles,
    fortiadc_plan, fortiadc_service_rollout, fortios, fortios_ap, fortios_lease, fortios_ntp,
    fortios_scoped_actions, fortios_secrets, fortios_tables, fortios_write_scope, normalize, prediction,
    privileges, readiness, schema_plan, schema_policy, schema_request, schema_runtime, secrets, state, verify,
)
from . import (
    access, actions, apply, backup, batch, clear, compensation, exec_fortiadc, exec_fortios, exec_schema_fortios,
    fortiadc_admin_session_scope, fortiadc_maintenance, fortiadc_snmp, fortios_maintenance, fortios_restore,
    gate, meta, oneshot, recover, secret_object, undo,
)


@dataclass(frozen=True, slots=True)
class StepTarget:
    """Static requirements only. The role binds the inventory, request and journal before dispatch."""

    os: str
    named_target: str | None = None
    inventory_object: bool = False
    record_kind: str | None = None
    tables: frozenset[str] = frozenset()
    op: str | None = None
    native_target: type | None = None


TARGETED_STEPS = MappingProxyType({
    "actions.read_fortios_poe": StepTarget(actions.FORTIOS, named_target="device_name"),
    "clear.execute_fortios_clear": StepTarget(
        actions.FORTIOS, tables=frozenset((fortios.SESSION_TABLE,)), op="clear", native_target=fortios.SessionTarget),
    "exec_fortiadc.run_counter_action": StepTarget(actions.FORTIADC, tables=fortiadc_counter_actions.TABLES, op="clear"),
    "exec_fortiadc.run_device_action": StepTarget(
        actions.FORTIADC, tables=fortiadc_maintenance.TABLES | fortiadc_ha_action.TABLES, op="execute"),
    "certificate-import": StepTarget(actions.FORTIADC, inventory_object=True),
    "certificate-import.recover": StepTarget(
        actions.FORTIADC, inventory_object=True, record_kind=certificates.KIND,
        tables=frozenset((certificates.CERT_TABLE,)), op="create"),
})


def profile_document(os, name):
    return os in (actions.FORTIOS, actions.FORTIADC) and name.startswith("profile:")


def cycle_binding(os, name):
    """The request type and the only table and verb of this standalone port action."""
    types = actions.cycle_request_types(os, name)
    if not types:
        return None
    return types, exec_fortios.TABLES[name], "update"


class CertificateHost(AdminHost, Protocol):
    """Only the import operation needs the role's cryptography bindings."""

    crypto: certificates.CertificateCrypto


def _certificate_services(host: CertificateHost):
    return dict(host=host, crypto=host.crypto, adapter=exec_fortiadc)


def _profiles(host):
    return dict(profiles=host.profiles)


def _requests(host):
    return dict(requests=host.request)


def _step(name, function, services=None):
    return _call(Role.ADMIN, Kind.STEP_ADAPTER, name, function, services)


def _adapter(module, **bindings):
    """Keep the adapter's constants and pure methods, binding only its role callbacks."""
    public = {key: value for key, value in vars(module).items() if not key.startswith("_")}
    for argument, (service, names) in bindings.items():
        for name in names:
            public[name] = partial(public[name], **{argument: service})
    return SimpleNamespace(**public)


def schema_execution(host):
    return _adapter(exec_schema_fortios, host=(host, ("accounts_check", "legacy_accounts_match", "prechecks",
                                                       "revert_now")))


def _execution(resources, plan):
    host = resources.services.host
    if schema_runtime.is_plan(plan):
        return schema_execution(host)
    return _adapter(exec_fortios, host=(host, (
        "hostname", "accounts_check", "account_table", "prechecks", "clear_identity", "run_scoped",
        "plan_prechecks", "batch_prechecks", "safeguard_preflight", "install_safeguard", "observe",
        "observe_rename", "verify_management_readback", "prepare_ipsec", "wireless_impact", "oneshot_plan",
        "lldp_detail", "management_path", "switch_port_preflight", "request", "preview", "apply",
        "oneshot_before_reset", "oneshot_send", "run_switch_cycle", "audit_source", "revert_now",
    )))


def _planning(resources, request):
    host = resources.services.host
    return _adapter(fortios, requests=(host.request, (
        "load", "render_create", "render_update", "phase2_update_lines", "safeguard_log_exposure_text",
        "canonical_value", "render_policy_create", "switch_port_state", "shown_switch_port", "shown_registered",
        "shown_object",
    )), profiles=(host.profiles, ("service_support", "rename_support", "address_support", "policy_support")))


def _adc_execution(resources, request):
    return _adc_adapter(resources.services.host)


def _adc_adapter(host):
    return _adapter(exec_fortiadc, host=(host, (
        "plan_prechecks", "action_snapshot", "run_counter_action", "run_device_action",
    )))


def _inverse_services(host):
    scope = _adapter(fortiadc_admin_session_scope, host=(host, ("compensation_conflict", "target_matches")))
    return dict(host=host, adapter=_adc_adapter(host), scope=scope)


def _os(engine):
    from ..disclosure import fortios_redact

    yield _value(Role.ADMIN, Kind.STEP_ADAPTER, "plan.verify", verify)
    yield _value(Role.ADMIN, Kind.STEP_ADAPTER, "plan.redaction", fortios_redact)
    yield _step("planning.shown_attributes", fortios._shown_attributes, _requests)
    yield from exec_fortios.CAPABILITIES
    yield fortios_restore.CAPABILITY
    yield fortios_maintenance.CAPABILITY
    yield from backup.CAPABILITIES
    yield Capability(Role.ADMIN, Kind.STEP_ADAPTER, "execution", handler=_execution)
    yield Capability(Role.ADMIN, Kind.STEP_ADAPTER, "planning", handler=_planning)
    yield _value(Role.ADMIN, Kind.STEP_ADAPTER, "cycle_call", exec_fortios.CycleCall)
    yield _step("tables.registry", fortios_tables.registry)
    yield _step("tables.check_secret_profiles", fortios_tables.check_secret_profiles)
    yield _step("tables.check_profile", fortios_tables.check_profile)
    yield _step("schema_request.parse", schema_request.parse)
    yield _step("schema_policy.load", schema_policy.load)
    for fn in (schema_plan.build, schema_plan.verify, schema_runtime.build, schema_runtime.verify,
               schema_runtime.snapshot_after, schema_runtime.undo_request, prediction.snapshot_after,
               actions.read_fortios_poe, batch.require_batch_identity, clear.execute_fortios_clear,
               undo.raw_batch_prediction, undo.batch_undo_request):
        yield _step(_operation_name(fn), fn, _host)
    for fn in (schema_runtime.audit_snapshot, schema_runtime.after_audit):
        yield _step("schema_runtime." + fn.__name__, fn, lambda _: dict(engine=engine))
    yield _step("schema_runtime.doctor", schema_runtime.doctor, lambda host: dict(host=host, engine=engine))
    yield _step("secret_object.read_target", secret_object.read_target, _requests)
    for fn in (fortios_ap.station_target, fortios_lease.target, fortios_ntp.clock, fortios_scoped_actions.target,
               fortios_write_scope.require_plan, batch_plan.undo_arguments, oneshot.check_approval,
               oneshot.check_port_state, readiness.binding):
        yield _step(_operation_name(fn), fn)


def _adc():
    from ..audit import collect_adc, fortiadc_audit

    yield _value(Role.ADMIN, Kind.STEP_ADAPTER, "fortiadc_audit", fortiadc_audit)
    yield _step("fortiadc_failure", collect_adc.fortiadc_failure)
    yield _value(Role.ADMIN, Kind.STEP_ADAPTER, "plan.maintenance", fortiadc_maintenance)
    yield _value(Role.ADMIN, Kind.STEP_ADAPTER, "plan.ha", fortiadc_ha_action)
    yield _value(Role.ADMIN, Kind.STEP_ADAPTER, "plan.counters", fortiadc_counter_actions)
    yield Capability(Role.ADMIN, Kind.STEP_ADAPTER, "execution", handler=_adc_execution)
    yield _value(Role.ADMIN, Kind.STEP_ADAPTER, "planning", fortiadc_plan)
    yield _step("certificate-import", certificates.import_certificate, _certificate_services)
    yield _step("certificate-import.recover", certificates.recover, _host)
    yield _step("snmp.bind_bundle", fortiadc_snmp.bind_bundle, _profiles)
    yield _step("snmp.require_polling_path", fortiadc_snmp.require_polling_path,
                lambda _: dict(cli_error=fortiadc.cli_error))
    for fn in (compensation.adc_inverse_check, compensation.adc_snmp_inverse_check):
        yield _step(_operation_name(fn), fn, _inverse_services)
    for fn in (compensation.adc_ha_compensation_failure, compensation.adc_snmp_restored_check):
        yield _step(_operation_name(fn), fn, lambda host: dict(host=host, adapter=_adc_adapter(host)))
    for fn in (compensation.fortiadc_audit_read, exec_fortiadc.plan_prechecks, exec_fortiadc.action_snapshot, exec_fortiadc.run_counter_action,
               exec_fortiadc.run_device_action, fortiadc_admin_session_scope.target_matches,
               fortiadc_admin_session_scope.compensation_conflict, fortiadc_snmp.require_discovery,
               fortiadc_snmp.prove_credentials, undo.compensating_snmp_delete_refusal,
               undo.compensating_snmp_create_refusal, undo.fortiadc_post_audit, access.fortiadc_audit_read):
        yield _step(_operation_name(fn), fn, _host)
    for fn in (fortiadc_ha_action.target, fortiadc_ha_action.observe, fortiadc_ha_action.prediction,
               fortiadc_counter_actions.target, fortiadc_counter_actions.observe, fortiadc_counter_actions.prediction,
               fortiadc_maintenance.target, fortiadc_maintenance.prediction, fortiadc_healthcheck.prechecks,
               fortiadc_management_profiles.prechecks, fortiadc_service_rollout.prechecks):
        yield _step(_operation_name(fn), fn)


def _exports(os, engine):
    """Transitional module exports for Admin callers that still use the old adapter surface."""
    from ..disclosure import fortios_redact
    from ..identity import fortinet_cli
    from ..audit import checks_fortiadc, checks_fortios, collect_adc, fortiadc_audit
    from ..plan import (fortios_path_profiles, fortios_tab_admin, fortios_tab_ipv6, fortios_tab_ntp,
                        fortios_tab_policy, fortios_tab_services, fortios_tab_snmp, fortios_tab_users,
                        fortios_tab_vpn, fortios_tab_webfilter, fortios_tab_wifi)
    from . import schema_access

    modules = (access, actions, apply, batch, changeset, clear, compensation, fortinet_cli, gate, meta,
               privileges, readiness, recover, state, undo)
    yield _value(Role.ADMIN, Kind.STEP_ADAPTER, "audit.engine", engine)
    if os == "fortios":
        modules += (backup, checks_fortios, exec_fortios, exec_schema_fortios, fortios, fortios_ap,
                    fortios_lease, fortios_maintenance, fortios_ntp, fortios_path_profiles, fortios_redact,
                    fortios_restore, fortios_scoped_actions, fortios_secrets, fortios_tab_admin, fortios_tab_ipv6,
                    fortios_tab_ntp, fortios_tab_policy, fortios_tab_services, fortios_tab_snmp, fortios_tab_users,
                    fortios_tab_vpn, fortios_tab_webfilter, fortios_tab_wifi, fortios_tables, fortios_write_scope,
                    oneshot, prediction, schema_access, schema_plan, schema_policy, schema_request, schema_runtime,
                    secret_object)
        yield _value(Role.ADMIN, Kind.STEP_ADAPTER, "schema.engine", engine)
    else:
        modules += (certificates, checks_fortiadc, collect_adc, exec_fortiadc, fortiadc, fortiadc_admin_session_scope,
                    fortiadc_audit, fortiadc_counter_actions, fortiadc_ha_action, fortiadc_healthcheck,
                    fortiadc_maintenance, fortiadc_management_profiles, fortiadc_service_rollout, fortiadc_snmp)
    for module in modules:
        yield _value(Role.ADMIN, Kind.STEP_ADAPTER, "admin." + module.__name__.split(".")[-1], module)


def admin(os, engine):
    yield from _exports(os, engine)
    for name, module in (("plan.normalize", normalize), ("plan.batch", batch_plan),
                         ("plan.secrets", secrets), ("plan.digest", digest)):
        yield _value(Role.ADMIN, Kind.STEP_ADAPTER, name, module)
    yield from (_os(engine) if os == "fortios" else _adc())
    yield _step("secret_bundle.load", fortios_secrets.SecretBundle.load, _profiles)
    yield _step("secret_bundle.create", fortios_secrets.SecretBundle, _profiles)
    for fn in (access.query_read, actions.measurement_target, apply.verify_fortinet_hostname, gate.refused_reply,
               meta.adapter_key, recover.require_unblock_plan, changeset.eligibility, digest.plan_digest,
               normalize.normalize, privileges.is_plan, secrets.secret_plan_check, state.preview_fields):
        yield _step(_operation_name(fn), fn)
