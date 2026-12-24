"""The Admin's one link to the Ruckus family (Unleashed and ZoneFlex): the shared Admin modules name no Ruckus module
themselves. The family's steps that work with the Admin's journal, plans and reports are here too.

The functions import on their first call, as the family's modules import the shared ones. Only the modules of the
profile tables, which import none of those, are loaded at once."""

from __future__ import annotations

from contextlib import ExitStack

from netops_admin import plugin_host

ruckus_management_profiles = plugin_host.ru_layer("plan.ruckus_management_profiles")
ruckus_radio_profiles = plugin_host.ru_layer("plan.ruckus_radio_profiles")
ruckus_users = plugin_host.ru_layer("plan.ruckus_users")

# Ruckus ZoneFlex standalone: compensating return by Admin (the KIND of zoneflex_planning, zoneflex_execution)
ZONEFLEX = "ruckus_zoneflex"
ZONEFLEX_KIND = "zoneflex-compensated"

# E23 Ruckus Unleashed tables and the attributes their modules read and write
E23_ATTRIBUTES = {
    ruckus_radio_profiles.TABLE: frozenset(ruckus_radio_profiles.FIELDS),
    ruckus_management_profiles.SNMP_TABLE: frozenset(("status", "contact", "location", "ro-community-ref")),
    ruckus_management_profiles.AAA_TABLE: frozenset(("type", "ip-addr", "port")),
}
RUCKUS_PROFILE_CONTRACTS = {
    ruckus_radio_profiles.ROAMING_TABLE: (("update",), (), frozenset(ruckus_radio_profiles.ROAMING_FIELDS)),
    ruckus_users.TABLE: (("create", "update"), ("delete",), frozenset(("full-name", "role", "password-ref"))),
    ruckus_management_profiles.TRAP_TABLE: (("create",), ("delete",), frozenset(("ip-addr", "community-ref"))),
}


def planning():
    """The Unleashed plan adapter, with its management, radio and ruckus_users tables."""
    return plugin_host.ru_layer("plan.ruckus")


def execution():
    """The Unleashed execution adapter; always the same object, as execute compares adapters by identity."""
    return plugin_host.ru_layer("adapter.exec_ruckus")


def maintenance():
    """The module with run, the operator command ruckus-maintenance."""
    return plugin_host.ru_layer("adapter.ruckus_maintenance")


def zoneflex_planning():
    """The ZoneFlex plan module, with FAMILIES, its tables."""
    return plugin_host.ru_layer("plan.zoneflex_admin")


def zoneflex_execution():
    """The module with the ZoneFlex apply, preview, undo, preview_undo, recover and enroll."""
    from netops_admin import profiles

    module = plugin_host.ru_layer("adapter.zoneflex_execution")
    module.provide_profiles(profiles._role_directory())  # the JSON profiles stay in the Admin
    return module


# The sessions of access.DeviceAccess ----------------------------------------------------

def zoneflex_shell(shell, host_key_fingerprint):
    """The Admin commands on an open pinned ZoneFlex session."""
    return plugin_host.ru_layer("adapter.access").ZoneFlexAdminShell(shell, host_key_fingerprint)


def check_ruckus_user_password(connection, name, password):
    """DeviceAccess.check_ruckus_user_password: verify the new account in a separate pinned session."""
    from netops_admin import access

    return plugin_host.ru_layer("adapter.access").check_ruckus_user_password(
        connection, name, password, login_seconds=access.LOGIN_TIMEOUT_SECONDS)


def _ruckus_query(connection, credential, address, command, with_status=False):
    """DeviceAccess._ruckus_query: one read in a fresh interactive session."""
    from netops_admin import access

    return plugin_host.ru_layer("adapter.access")._ruckus_query(
        connection, credential, address, command, with_status,
        login_seconds=access.LOGIN_TIMEOUT_SECONDS, query_seconds=access.QUERY_TIMEOUT_SECONDS)


# Plans of engine ------------------------------------------------------------------------

def _ruckus_wlan_without_security(plan) -> bool:
    ruckus = planning()

    return plan["table"] == ruckus.TABLE and all(
        ruckus.SECURITY_FIELDS.keys().isdisjoint(side or {}) for side in plan["predicted"].values()
    )


def matches_legacy_ruckus_approval(plan, snapshot_text, expected) -> bool:
    """Recognize a v1 preview hash so it can be refused with the re-preview reason."""
    from netops_admin import engine

    if plan.get("platform") != "ruckus" or expected is None or expected == plan["plan_sha256"]:
        return False
    snapshot = planning().load(snapshot_text, plan["firmware"])
    # a v1 preview (before redacted-v2) never bound the admin_gate decision (security_modes, since 1.0.19)
    legacy = {key: value for key, value in plan.items() if key not in ("snapshot_input", engine.SECURITY_MODES)}
    legacy["rest_sha256"] = snapshot.rest_digest(plan["table"], plan["key"], legacy=True)
    return expected == engine.plan_digest(legacy)


# The DHCP relay return of execute -------------------------------------------------------

def _ruckus_relay_update(adapter, plan):
    return adapter is execution() and plan["table"] == planning().RELAY_TABLE and plan["op"] == "update"


def _ruckus_relay_missing(plan, text):
    relays = planning().load(text, plan["firmware"]).relays
    return relays is not None and all(name.casefold() != plan["key"].casefold() for name in relays)


def _defer_ruckus_relay_compensation(runtime, record):
    from netops_admin import execute

    reason = "The DHCP relay profile may be missing. Run recover when its state can be read and restored."
    execute._step(runtime, record, "relay_recovery_pending", reason)
    return execute._finish(runtime, record, "unknown", reason)


def _recover_ruckus_relay_compensation(runtime, device, record):
    from netops_admin import engine, execute
    from netops_admin.access import operation

    exec_ruckus = execution()
    plan = execute._stored_plan(runtime, record)
    execute._step(runtime, record, "recovery_start")
    with ExitStack() as stack:
        try:
            access = stack.enter_context(operation(runtime.access_factory(device)))
            text = execute._snapshot(access, exec_ruckus, plan["table"])
            before = engine.verify(plan, text.encode("utf-8"), expect="before")
            after = engine.verify(plan, text.encode("utf-8"), expect="after")
        except Exception as exc:
            execute._step(runtime, record, "recovery_access_failed", type(exc).__name__)
            return record
        if before["object_matches"] or after["object_matches"] or _ruckus_relay_missing(plan, text):
            return execute._compensate(runtime, exec_ruckus, access, record, plan, "interrupted")
    return execute._finish(runtime, record, "revert-failed", "DHCP relay profile differs from both planned states")


# The doctor report of readiness ---------------------------------------------------------

def _zoneflex_identity(zoneflex, runtime, device):
    """The identity read in both sessions; the sessions open in the plugin call of the caller."""
    try:
        with zoneflex._session(runtime, device) as shell:
            identity, _support = zoneflex._identity(shell)
        with zoneflex._session(runtime, device, check=True) as checker:
            zoneflex._identity(checker)
    except zoneflex.ERRORS:
        raise zoneflex._unavailable() from None
    return identity


def _zoneflex_doctor(runtime, device, report):
    """Identity and the super account of the write session, an independent check session and the enrollment."""
    from netops_admin import readiness

    zoneflex = zoneflex_execution()

    def inspect():
        with plugin_host.converting():
            return _zoneflex_identity(zoneflex, runtime, device)

    reached, identity = report.attempt("ZoneFlex identity, super account and check session", inspect)
    if reached:
        report.attempt("enrollment", lambda: zoneflex._require_enrollment(runtime, device, identity))
    else:
        report.skip("enrollment")
    return readiness._result(report, device, identity.version if reached else None)
