from __future__ import annotations


from netops_admin import audit_gate, engine, enrollment, execute, gate, nxos, oneshot, prediction, privileges
from netops_admin.access import AccessError, AuditSessionLost, fortiadc_audit_rejected, observed_model, operation
from netops_admin.config import lab_device_enabled, summary as configuration_summary
from netops_admin.errors import OBJECT_MISSING, PRECONDITION_FAILED, Rejected, StateUnreadable, shown
from netops_admin.profiles import firmware_support, load_profiles
from netops_core import api, readiness as core

from netops_admin import family_linux, family_ruckus, plugin_host
from netops_core.disclosure_strict.reporting import disclosure_report

fortios = plugin_host.exports("fortios")

_ft = plugin_host.exports("readiness")
_fortinet = plugin_host.family_layer("fortios", "adapter.readiness_fortinet")
_extreme = plugin_host.xt_layer("adapter.readiness_extreme")
# The role's links to the families whose doctor has steps in the role.
_LINKS = {"linux": family_linux, "ruckus_zoneflex": family_ruckus}

OK = "ok"
MISSING = "missing"
REFUSED = "refused"
SKIPPED = "skipped"
WARNING = privileges.WARNING
UNVERIFIED = privileges.UNVERIFIED
ADVISORY = (OK, WARNING, UNVERIFIED)
RIGHTS = ("write account rights", "check account rights")
IDENTITY_PROBES = {"fortios": ("firewall address", "all"), "exos": ("vlan", "Default"), "eos": ("interface", "Ethernet1"),
                   "nxos": ("interface", "Ethernet1/1"),
                   "ios": ("interface", "description table"), "iosxe": ("interface", "description table"),
                   "junos": ("interface", "ge-0/0/0"),
                   "fortiadc": ("system status", "hostname"),
                   # Unleashed has no built-in WLAN: "*" asks only that the check account reads the WLAN listing
                   "ruckus": ("wlan", "*")}
RIGHTS_CHECKS = {"fortios": (lambda access, firmware: privileges.fortios_write(access, firmware), privileges.fortios_check),
                 "fortiadc": (lambda access, firmware: privileges.fortiadc_write(access), privileges.fortiadc_check)}


def _report_action(action):
    # Budget exhaustion and busy devices pass through normal dispatch unchanged.
    # A report must instead preserve their refusal codes in the check result.
    def run():
        try:
            return action()
        except Rejected as exc:
            raise api.Rejected(exc.reasons, reason_codes=exc.reason_codes, reason_details=exc.reason_details) from exc
        except AccessError as exc:
            raise plugin_host.to_api(exc) from exc
    return run


class _Report(core._Report):
    def attempt(self, name, action, detail=None):
        return super().attempt(name, _report_action(action), detail)

    def rights(self, name, decide):
        return super().rights(name, _report_action(decide))


def _described(exc):
    return core._described(plugin_host.to_api(exc))


def _local(report, runtime, device):
    config = runtime.config
    report.attempt("journal and audit log writable", lambda: (runtime.store.check_writable(),
                                                              runtime.audit.check_writable()))
    state, why = execute.export_state(config)
    core._local(report, state, why, require_export=runtime.require_export, notify=config.notify)
    records = None
    try:
        blocked = runtime.store.blocked(device.name)
        records = runtime.store.records()
        undelivered = execute._undelivered(runtime, device.name, records=records)
        running = [record for record in records
                   if record.get("device") == device.name and record.get("status") == "running"]
    except Rejected as exc:
        report.add("device state", REFUSED, "; ".join(exc.reasons))
        report.checks[-1]["reason_codes"] = list(exc.reason_codes)
    else:
        _device_state(report, blocked, undelivered, running)
    report.attempt("budgets", lambda: execute._budgets(runtime, device, records=records))


_device_state = core._device_state


def _profiles(platform):
    return core._profiles(platform, load_profiles())


def _operations(platform, firmware, *, lab_measurement=False) -> dict:
    table_operations = audit_gate.own(platform, "table_operations")
    if table_operations is not None:
        return table_operations(platform, firmware, _profiles(platform), lab_measurement=lab_measurement)
    tables = {}
    for table, profile in _profiles(platform):
        operations = profile.action or " ".join(profile.ops)
        one_shot = oneshot.kind(profile, platform)
        nxos_bounce = platform == "nxos" and table == nxos.BOUNCE_TABLE
        if one_shot or nxos_bounce:
            safeguard = "with a safeguard" if nxos_bounce else "one-shot, without a safeguard"
            tables[table] = "%s (%s)" % (operations, safeguard)
        elif not profile.measured and lab_measurement and not profile.action:
            tables[table] = "lab-measurement: enabled (CLI only)"
        else:
            tables[table] = operations
    if platform == "junos":
        from . import junos_maintenance

        tables[junos_maintenance.TABLE] = "reboot (without a safeguard)"
    enabled_operations = audit_gate.own(platform, "enabled_operations")
    if enabled_operations is not None:
        return enabled_operations(platform, tables)
    return tables


def _firmware_support(platform, firmware, model=None) -> dict:
    return {table: firmware_support(profile, firmware, model=model) for table, profile in _profiles(platform)}


_listed_support = core._listed_support


def _clear_versions(platform) -> dict:
    """The scoped clears whose plans carry the tested versions of their own module (engine clear plans)."""
    from netops_admin import eos_clear, ios, nxos_clear

    clear_versions = audit_gate.own(platform, "clear_versions")
    if clear_versions is not None:
        return clear_versions(platform)

    if platform in ios.PLATFORMS:
        return {**{"clear " + table: versions for table, versions in ios.CLEAR_FIRMWARE.items()},
                "clear " + ios.WIRELESS_CLIENT: ios.WIRELESS_FIRMWARE}
    lists = {"eos": ("clear", eos_clear.FIRMWARE), "nxos": ("clear", nxos_clear.FIRMWARE)}
    return dict([lists[platform]]) if platform in lists else {}


def gate_operations(platform, firmware, model=None) -> dict:
    """{name: (gate kind, firmware_support)} of the operations with a firmware support of their own: a field without
    a live measurement (PoE and the like), a key family without one (Junos IPv6 static routes), a one-shot action (port bounce, PoE cycle), the Switch Engine port admin
    state and a scoped clear. The doctor reports the gate of each next to the gate of each table. model is the System
    Type of an ExtremeXOS device (show switch): it selects the builds of universal hardware with live Admin evidence."""
    operations = {}
    for table, profile in _profiles(platform):
        for field in sorted(engine.unmeasured_fields(platform, table)):
            operations["%s %s" % (table, field)] = (gate.CHANGE, firmware_support(profile, firmware,
                                                                                    unmeasured_operation=True))
        family = engine.UNMEASURED_KEYS.get((platform, table))
        if family is not None:
            operations["%s %s" % (table, family[0])] = (gate.CHANGE, firmware_support(profile, firmware,
                                                                                       unmeasured_operation=True))
        if oneshot.kind(profile, platform):
            name = table if table == profile.action else "%s %s" % (table, profile.action)
            operations[name] = (gate.ONESHOT, firmware_support(profile, firmware, model=model))
        elif platform in _extreme.port_actions and table in engine._port_tables():
            operations["%s admin-state" % table] = (gate.CHANGE, _extreme.port_action_support(firmware, table, model))
    for name, versions in _clear_versions(platform).items():
        operations[name] = (gate.CLEAR, _listed_support(platform, firmware, versions))
    return operations


def doctor(runtime, device_name: str, *, local=False, oneshot=False, allow_lab=False) -> dict:
    if oneshot:
        device = runtime.config.devices.get(device_name)
        if device is None:
            raise Rejected(["device %s is not configured" % shown(device_name)], reason_codes=[OBJECT_MISSING])
        result, _ = oneshot_report(runtime, device)
    else:
        result = _doctor(runtime, device_name, local=local, allow_lab=allow_lab)
    device = runtime.config.devices[device_name]
    # admin_gate: the mode of the device and, for each table and each operation with a firmware support of its own,
    # whether it would pass the gate (doctor only reports it; it never refuses itself)
    supports = result.get("firmware_support") or {}
    firmware = result.get("firmware")
    result.update(gate.doctor(device.platform, device.name, firmware,
                              {table: support for table, support in supports.items() if isinstance(support, dict)},
                              None if firmware is None else gate_operations(
                                  device.platform, firmware,
                                  _system_type(device)),
                              listed=result.get("operations")
                              if audit_gate.has(device.platform, "listed_operations") else None))
    modes_input = gate.current()
    result.update(disclosure_report(modes_input.config(), device.name, device.platform, firmware,
                                    header=modes_input.header))
    result["configuration"] = configuration_summary(runtime.config)
    return result


def oneshot_report(runtime, device, *, enrolling=False):
    from netops_admin import admin_accounts

    _ft.require_oneshot(device)
    report = _Report()
    _local(report, runtime, device)
    firmware, proof = None, None
    reached, access = report.attempt("credentials", lambda: runtime.access_factory(device))
    if reached:
        with operation(access):
            reached, text = report.attempt("write account and host key", access.snapshot)
            if reached:
                reached, snapshot = report.attempt(
                    "firmware", lambda: fortios.load(text, device.firmware, requests=plugin_host.host().request),
                    lambda value: value.firmware)
            if reached:
                firmware = snapshot.firmware
                adapter = execute._adapter("fortios")

                def verified():
                    accounts = admin_accounts.observe(runtime, adapter, access, device, text)
                    admin_accounts.check_baseline(runtime, device, accounts, preview=True)
                    _identity(adapter, access, *IDENTITY_PROBES["fortios"])
                    fingerprint, paths = enrollment.verify_oneshot(runtime, device, access, text, accounts, firmware)
                    return accounts, fingerprint, paths

                checked, observed = report.attempt("one-shot identities, permissions and management path", verified,
                                                   lambda value: ", ".join("%s via %s" % item for item in value[2].items()))
                report.attempt("leftover safeguards", lambda: _no_leftovers(adapter, access))
                report.attempt("audit policy", lambda: audit_gate.baseline(
                    "fortios", text, device.name, device.audit_policy), audit_gate.summary)
                if checked:
                    accounts, proof, _ = observed
                    if not enrolling:
                        report.attempt("enrollment", lambda: enrollment.require(
                            runtime, device, accounts, firmware, oneshot_proof=lambda: proof))
                elif not enrolling:
                    report.skip("enrollment")
    result = _result(report, device, firmware)
    return _ft.oneshot_report(result), proof


def _doctor(runtime, device_name: str, *, local=False, allow_lab=False) -> dict:
    device = runtime.config.devices.get(device_name)
    if device is None:
        raise Rejected(["device %s is not configured" % shown(device_name)], reason_codes=[OBJECT_MISSING])
    report = _Report(allow_lab and lab_device_enabled(runtime.config.lab_measurement, device))
    if report.lab_measurement:
        report.add("lab-measurement", OK, "enabled")
    elif allow_lab and device.protected_device:
        report.add("lab-measurement", OK, "excluded by protected: true")
    _local(report, runtime, device)
    if local:
        result = _result(report, device, None)
        result.update(scope="local", local_ready=result["ready"], remote_readiness="unverified", ready=False)
        return result
    if audit_gate.has(device.platform, "own_doctor"):
        return audit_gate.own(device.platform, "doctor")(runtime, device, report, _LINKS.get(device.platform))
    adapter = execute._adapter(device.platform)
    result = _fortinet.schema_doctor(runtime, device, report, lambda: plugin_host.native("schema.engine"))
    if result is not None:
        return result
    preflight = getattr(adapter, "safeguard_preflight", None)
    rights = RIGHTS if device.platform in RIGHTS_CHECKS else ()
    remote = ("write account and host key", "firmware", "administrator accounts", "check account") + rights + (
              "leftover safeguards", "device prechecks") + (("webhook safeguard",) if preflight else ()) + (
              "audit policy", "enrollment")
    reached, access = report.attempt("credentials", lambda: runtime.access_factory(device))
    if not reached:
        report.skip(*remote)
        return _result(report, device, None)
    with operation(access):
        return _remote_checks(runtime, device, report, adapter, access, remote, rights, preflight)


def _remote_checks(runtime, device, report, adapter, access, remote, rights, preflight):
    from netops_admin.fortinet_execution import adc_step

    def snapshot():
        try:
            return access.snapshot()
        except AuditSessionLost as exc:
            raise fortiadc_audit_rejected(exc.failure) from None

    session_audit = audit_gate.has(device.platform, "session_audit")
    reached, text = report.attempt(remote[0], snapshot)
    if not reached:
        if session_audit:
            report.checks.extend(_fortinet.skipped_checks(report.checks[-1], remote[1:]))
        else:
            report.skip(*remote[1:])
        return _result(report, device, None)
    reached, snapshot = report.attempt(
        "firmware", lambda: (fortios.load(text, device.firmware, vdom=device.vdom, requests=plugin_host.host().request)
                             if getattr(device, "vdom", None)
                             else engine.adapter_for(device.platform).load(text, device.firmware)),
        # The ExtremeXOS snapshot does not name the image: the value is the configured one, which device prechecks
        # compare with show version.
        lambda value: ("%s (from the configuration, not read from the switch)" % value.firmware
                       if audit_gate.has(device.platform, "configured_firmware") else value.firmware))
    firmware = snapshot.firmware if reached else None

    def accounts():
        from netops_admin import admin_accounts

        value = admin_accounts.observe(runtime, adapter, access, device, text)
        admin_accounts.check_baseline(runtime, device, value, preview=True)
        return value

    counted, fingerprint = report.attempt("administrator accounts", accounts)
    table, key = IDENTITY_PROBES[device.platform]
    report.attempt("check account", lambda: _identity(adapter, access, table, key),
                   lambda _value: "reads %s %s" % (table, key))
    if rights:
        write_rights, check_rights = RIGHTS_CHECKS[device.platform]
        report.rights(RIGHTS[0], lambda: write_rights(access, firmware))
        report.rights(RIGHTS[1], lambda: check_rights(access))
    report.attempt("leftover safeguards", lambda: _no_leftovers(adapter, access))
    report.attempt("device prechecks", lambda: _prechecks(adapter, access, device, text),
                   str if session_audit else None)
    if preflight is not None:
        if firmware:
            report.attempt("webhook safeguard", lambda: preflight(access, device, text, firmware), str)
        else:
            report.skip("webhook safeguard")
    if getattr(adapter, "AUDIT_RULES", True) is False:
        report.add("audit policy", UNVERIFIED, adapter.AUDIT_NOT_RUN[2])
    elif session_audit:
        report.attempt("audit policy", lambda: _fortinet._fortiadc_baseline(
            access, device, adc_step=adc_step, baseline=audit_gate.baseline), audit_gate.summary)
    else:
        report.attempt("audit policy", lambda: audit_gate.baseline(device.platform, _audited(adapter, access, device, text),
                                                                   device.name, device.audit_policy),
                       audit_gate.summary)
    if not (counted and firmware):
        report.skip("enrollment")
    else:
        try:
            enrollment.require(runtime, device, fingerprint, firmware)
        except StateUnreadable as exc:
            report.add("enrollment", REFUSED, "; ".join(exc.reasons))
            report.checks[-1]["reason_codes"] = list(exc.reason_codes)
        except Rejected as exc:
            report.add("enrollment", MISSING, "; ".join(exc.reasons))
            report.checks[-1]["reason_codes"] = list(exc.reason_codes)
        else:
            report.add("enrollment", OK)
    junos_model, software = "", None
    if device.platform == "junos" and firmware:
        from . import junos_platform_profiles

        try:
            version = access.check_query(junos_platform_profiles.VERSION)
            junos_model = junos_platform_profiles.running_model(version)
            software = junos_platform_profiles.firmware_preflight(access.check_query, version=version)
        except (AccessError, TimeoutError, Rejected, ValueError):
            software = {"space_check": "unverified"}
    result = _result(report, device, firmware, junos_model=junos_model)
    if software is not None:
        result["firmware_preflight"] = software
    return result


def _audited(adapter, access, device, text):
    ports = adapter.ports(access, "vlan-membership")
    if ports is None:
        return text
    return prediction.audited(text, {"table": "vlan-membership", "ports": ports, "firmware": device.firmware})


def _identity(adapter, access, table, key):
    with plugin_host.converting():
        core._identity(adapter.observe(access, {"table": table, "key": key}), table, key)


def _no_leftovers(adapter, access):
    with plugin_host.converting():
        core._no_leftovers(adapter.leftovers(access))


def _prechecks(adapter, access, device, text):
    if audit_gate.has(device.platform, "session_audit"):
        return _fortinet.prechecks(plugin_host.as_api(access))
    reasons = adapter.prechecks(access, device, text, adapter.prompt_spec(adapter.hostname(access, text)))
    if reasons:
        raise Rejected(reasons, reason_codes=[PRECONDITION_FAILED])


def _system_type(device):
    """The System Type that the reads of this call observed, where the live evidence depends on it."""
    return observed_model(device.name) if device.platform in _extreme.observed_system_type else None


def _result(report, device, firmware, *, junos_model="") -> dict:
    operations = {} if firmware is None else _operations(
        device.platform, firmware, lab_measurement=report.lab_measurement)
    versions = {} if firmware is None else _firmware_support(
        device.platform, firmware, _system_type(device))
    if firmware is not None and device.platform == "junos" and junos_model.lower().startswith(("srx", "vsrx")):
        from .junos_srx import FAILOVER

        operations[FAILOVER] = "failover (one-shot, without a safeguard)"
    report_result = audit_gate.own(device.platform, "report_result")
    if report_result is not None:
        operations, versions = report_result(device, firmware, operations, versions, _system_type(device))
    return {
        "device": device.name,
        "platform": device.platform,
        "firmware": firmware,
        "ready": all(item["status"] in ADVISORY for item in report.checks),
        "checks": report.checks,
        "operations": operations,
        "firmware_support": versions,
        "opt_in": list(device.opt_in),
        "protected": {table: len(names) for table, names in sorted(device.protected.items())},
    }
