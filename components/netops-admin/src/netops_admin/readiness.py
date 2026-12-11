from __future__ import annotations


from netops_admin import audit_gate, engine, enrollment, execute, fortiadc, fortios, fortios_tables, gate, oneshot, prediction, privileges
from netops_admin.access import AccessError, AuditSessionLost, fortiadc_audit_rejected, observed_model, operation
from netops_admin.config import lab_device_enabled, summary as configuration_summary
from netops_admin.errors import Rejected, StateUnreadable, shown
from netops_admin.profiles import firmware_support, load_profiles
from netops_core import tested
from netops_core.disclosure_strict.reporting import disclosure_report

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


class _Report:
    def __init__(self, lab_measurement=False):
        self.checks = []
        self.lab_measurement = lab_measurement

    def add(self, name, status, detail=None):
        self.checks.append({"check": name, "status": status, "detail": detail})
        return status == OK

    def attempt(self, name, action, detail=None):
        try:
            value = action()
        except Rejected as exc:
            self.add(name, REFUSED, "; ".join(exc.reasons))
            self.checks[-1]["reason_codes"] = list(exc.reason_codes)
            if exc.reason_details:
                self.checks[-1]["reason_details"] = list(exc.reason_details)
            return False, None
        except Exception as exc:
            self.add(name, REFUSED, _described(exc))
            return False, None
        self.add(name, OK, detail(value) if detail else None)
        return True, value

    def rights(self, name, decide):
        try:
            status, detail = decide()
        except Rejected as exc:
            self.add(name, UNVERIFIED, "; ".join(exc.reasons))
            self.checks[-1]["reason_codes"] = list(exc.reason_codes)
        except Exception as exc:
            self.add(name, UNVERIFIED, "the rights cannot be read: %s" % _described(exc))
        else:
            self.add(name, status, detail)

    def skip(self, *names):
        for name in names:
            self.add(name, SKIPPED, "an earlier check failed")


def _described(exc) -> str:
    from netops_admin.access import AccessError

    return str(exc) if isinstance(exc, AccessError) else type(exc).__name__


def _local(report, runtime, device):
    config = runtime.config
    report.attempt("journal and audit log writable", lambda: (runtime.store.check_writable(),
                                                              runtime.audit.check_writable()))
    state, why = execute.export_state(config)
    if state == "not-configured" and not runtime.require_export:
        report.add("operation audit configuration", OK,
                   "local Admin operation log; MCP audit is enforced by the gateway; no independent export delivery claimed")
    elif state == "not-configured":
        report.add("audit export", MISSING, "no export status file is configured")
    elif state == "blocked":
        report.add("audit export", REFUSED, why)
    else:
        report.add("audit export", OK, state if why is None else "%s; %s" % (state, why))
    if config.notify is None:
        report.add("notification", OK, "not configured; enroll and changes send nothing (notification not-required)")
    else:
        report.add("notification", OK, "configured; doctor sends nothing")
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


def _device_state(report, blocked, undelivered, running):
    if blocked is not None:
        report.add("device state", REFUSED, "blocked (%s); a person must investigate and unblock it" % blocked.get("reason"))
        report.checks[-1]["reason_codes"] = ["device_blocked"]
    elif undelivered:
        report.add("device state", REFUSED, "the notification of operation %s was not delivered" % undelivered[0])
        report.checks[-1]["reason_codes"] = ["notification_pending"]
    elif running:
        report.add("device state", REFUSED, "an unfinished operation exists; run recover first")
        report.checks[-1]["reason_codes"] = ["operation_unfinished"]
    else:
        report.add("device state", OK)


def _profiles(platform):
    return [(table, profile) for (profile_platform, table), profile in sorted(load_profiles().items())
            if profile_platform == platform]


def _operations(platform, firmware, *, lab_measurement=False) -> dict:
    # The firmware and the live verification of a profile do not change the operations listed here; the limits of
    # the verification are documented (docs/verified-support.md). Shown as refused: a FortiOS profile without a REST
    # inverse for the webhook safeguard.
    tables = {}
    for table, profile in _profiles(platform):
        operations = profile.action or " ".join(profile.ops)
        registered = fortios_tables.hooks(table) if platform == "fortios" else None
        refused_ops = []
        if registered is not None and fortios.webhook_firmware(firmware):
            # on 8.0.1+ a registered table offers only the operations verified with their opposite
            allowed = fortios_tables.allowed_operations(registered, profile.ops)
            refused_ops = [op for op in profile.ops if op not in allowed]
            operations = " ".join(allowed) or operations
        one_shot = oneshot.kind(profile, platform)
        nxos_bounce = platform == "nxos" and table == engine.nxos.BOUNCE_TABLE
        if one_shot or nxos_bounce:
            safeguard = "with a safeguard" if nxos_bounce else "one-shot, without a safeguard"
            tables[table] = "%s (%s)" % (operations, safeguard)
        elif not profile.measured and lab_measurement and not profile.action:
            tables[table] = "lab-measurement: enabled (CLI only)"
        elif platform == "fortios" and fortios.webhook_refusal(profile, firmware) is not None:
            tables[table] = "refused on %s: the webhook safeguard has no REST inverse for this table (%s)" % (
                firmware, fortios.NO_REST_INVERSE)
        elif refused_ops and len(refused_ops) == len(profile.ops):
            # an incomplete pair in rest_verified leaves no operation; the table is refused as a whole
            tables[table] = ("refused on %s: the REST inverse of no operation and its opposite is verified for this"
                             " table (%s)" % (firmware, fortios.NO_REST_INVERSE))
        else:
            tables[table] = operations
        if refused_ops and table in tables and not tables[table].startswith("refused"):
            tables[table] += "; %s refused on %s: the REST inverse of the operation and its opposite is not verified (%s)" % (
                " ".join(refused_ops), firmware, fortios.NO_REST_INVERSE)
    if platform == "junos":
        from . import junos_maintenance

        tables[junos_maintenance.TABLE] = "reboot (without a safeguard)"
    if platform == "fabric_engine":
        from .fabric_engine_fabric import PAIR_PROFILES
        from .profiles import fabric_engine_domain

        for table in tables:
            if table == "startup-config":
                tables[table] = "save (separate approval)"
            else:
                domain = fabric_engine_domain(table)
                enabled = getattr(domain, "ADMIN_LIVE_OPERATIONS", {}).get(table, ())
                tables[table] = " ".join(enabled) if enabled else "automated tests only"
                if enabled and table in PAIR_PROFILES:
                    tables[table] += " (paired approval)"
        tables["fabric-engine-restore"] = "guarded running restore or maintenance preview (operator CLI)"
    return tables


def _firmware_support(platform, firmware, model=None) -> dict:
    return {table: firmware_support(profile, firmware, model=model) for table, profile in _profiles(platform)}


def _listed_support(platform, firmware, versions):
    """tested.support of an operation with its own tested versions; without any it is untested (as the plan)."""
    if not versions:
        return {"status": tested.UNTESTED, "platform": platform, "device_version": firmware, "model": None,
                "tested_versions": [], "message": None}
    return tested.support(platform, firmware, versions, function="this operation")


def _clear_versions(platform) -> dict:
    """The scoped clears whose plans carry the tested versions of their own module (engine clear plans)."""
    from netops_admin import eos_clear, exos, fortios_lease, ios, junos_clear, nxos_clear

    if platform in ios.PLATFORMS:
        return {**{"clear " + table: versions for table, versions in ios.CLEAR_FIRMWARE.items()},
                "clear " + ios.WIRELESS_CLIENT: ios.WIRELESS_FIRMWARE}
    lists = {"eos": ("clear", eos_clear.FIRMWARE), "nxos": ("clear", nxos_clear.FIRMWARE),
             "exos": ("clear", exos.CLEAR_FIRMWARE), "junos": ("clear", junos_clear.FIRMWARE),
             "fortiadc": ("clear", fortiadc.CLEAR_FIRMWARE),
             "fortios": ("clear " + fortios_lease.TABLE, fortios_lease.FIRMWARE)}
    return dict([lists[platform]]) if platform in lists else {}


def gate_operations(platform, firmware, model=None) -> dict:
    """{name: (gate kind, firmware_support)} of the operations with a firmware support of their own: a field without
    a live measurement (PoE and the like), a key family without one (Junos IPv6 static routes), a one-shot action (port bounce, PoE cycle), the Switch Engine port admin
    state and a scoped clear. The doctor reports the gate of each next to the gate of each table. model is the System
    Type of an ExtremeXOS device (show switch): it selects the builds of universal hardware with live Admin evidence."""
    from netops_admin import exos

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
        elif platform == "exos" and table in engine.PORT_TABLES:
            operations["%s admin-state" % table] = (gate.CHANGE, exos.port_action_support(firmware, table, model))
    for name, versions in _clear_versions(platform).items():
        operations[name] = (gate.CLEAR, _listed_support(platform, firmware, versions))
    return operations


def doctor(runtime, device_name: str, *, local=False, oneshot=False, allow_lab=False) -> dict:
    if oneshot:
        device = runtime.config.devices.get(device_name)
        if device is None:
            raise Rejected(["device %s is not configured" % shown(device_name)])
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
                                  observed_model(device.name) if device.platform == "exos" else None)))
    modes_input = gate.current()
    result.update(disclosure_report(modes_input.config(), device.name, device.platform, firmware,
                                    header=modes_input.header))
    result["configuration"] = configuration_summary(runtime.config)
    return result


def oneshot_report(runtime, device, *, enrolling=False):
    from netops_admin import admin_accounts

    if device.platform != "fortios" or device.schema is not None:
        raise Rejected(["one-shot enrollment is available for the FortiOS profile workflow"])
    report = _Report()
    _local(report, runtime, device)
    firmware, proof = None, None
    reached, access = report.attempt("credentials", lambda: runtime.access_factory(device))
    if reached:
        with operation(access):
            reached, text = report.attempt("write account and host key", access.snapshot)
            if reached:
                reached, snapshot = report.attempt("firmware", lambda: fortios.load(text, device.firmware),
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
    result["scope"] = enrollment.ONESHOT_SCOPE
    for field in ("operations", "firmware_support"):
        result[field] = {table: value for table, value in result[field].items()
                         if table in (fortios.SWITCH_BOUNCE, fortios.SWITCH_POE_CYCLE)}
    return result, proof


def _doctor(runtime, device_name: str, *, local=False, allow_lab=False) -> dict:
    device = runtime.config.devices.get(device_name)
    if device is None:
        raise Rejected(["device %s is not configured" % shown(device_name)])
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
    if device.platform == "fabric_engine":
        return _fabric_engine_doctor(runtime, device, report)
    if device.platform == "linux":
        from netops_admin import linux_admin

        return linux_admin.doctor(runtime, device, report)
    if device.platform == "ruckus_zoneflex":
        return _zoneflex_doctor(runtime, device, report)
    adapter = execute._adapter(device.platform)
    if device.schema is not None:
        from netops_admin import schema_runtime
        firmware,operations=schema_runtime.doctor(runtime,device,report)
        result=_result(report,device,firmware)
        result["operations"]=operations
        result["firmware_support"]={}  # schema workflow: the library is bound to its exact build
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


def _fabric_engine_doctor(runtime, device, report):
    from . import enrollment, fabric_engine_save

    def inspect():
        with execute._fabric_engine_session(runtime, device) as (writer, checker):
            proof = enrollment.fabric_engine_evidence(runtime, device, writer, checker, enrolled=False)
            report.attempt("enrollment", lambda: enrollment.fabric_engine_evidence(runtime, device, writer, checker))
            configs = fabric_engine_save.snapshot(writer)
            if execute._fabric_engine_status(writer) is not None or execute._fabric_engine_status(checker) is not None:
                raise Rejected(["Fabric Engine already has a scheduled reset"],
                               reason_codes=["fabric_engine_foreign_timer"])
            if configs.running_sha256 != configs.startup_sha256:
                report.add("guarded baseline", REFUSED, "running and startup differ; review the separate save preview")
            else:
                report.add("guarded baseline", OK)
            if device.audit_policy is not None:
                report.attempt("audit policy", lambda: execute._fabric_engine_audit(
                    device, proof.identity, configs.running_text, configs.running_text))
            return proof

    reached, proof = report.attempt("Fabric Engine identity, roles and reset status", inspect)
    if not reached and device.audit_policy is not None:
        report.skip("audit policy")
    return _result(report, device, proof.identity.version if reached else None)


def _zoneflex_doctor(runtime, device, report):
    """Identity and the super account of the write session, an independent check session and the enrollment."""
    from . import zoneflex_execution

    def inspect():
        try:
            with zoneflex_execution._session(runtime, device) as shell:
                identity, _support = zoneflex_execution._identity(shell)
            with zoneflex_execution._session(runtime, device, check=True) as checker:
                zoneflex_execution._identity(checker)
        except zoneflex_execution.ERRORS:
            raise zoneflex_execution._unavailable() from None
        return identity

    reached, identity = report.attempt("ZoneFlex identity, super account and check session", inspect)
    if reached:
        report.attempt("enrollment", lambda: zoneflex_execution._require_enrollment(runtime, device, identity))
    else:
        report.skip("enrollment")
    return _result(report, device, identity.version if reached else None)


def _remote_checks(runtime, device, report, adapter, access, remote, rights, preflight):
    def snapshot():
        try:
            return access.snapshot()
        except AuditSessionLost as exc:
            raise fortiadc_audit_rejected(exc.failure) from None

    reached, text = report.attempt(remote[0], snapshot)
    if not reached:
        write_check = report.checks[-1]
        for name in remote[1:]:
            if name == "audit policy" and "fortiadc_audit_unreadable" in write_check.get("reason_codes", ()):
                report.checks.append({**write_check, "check": name})
            else:
                report.skip(name)
        return _result(report, device, None)
    reached, snapshot = report.attempt(
        "firmware", lambda: (fortios.load(text, device.firmware, vdom=device.vdom) if getattr(device, "vdom", None)
                             else engine.adapter_for(device.platform).load(text, device.firmware)),
        # The ExtremeXOS snapshot does not name the image: the value is the configured one, which device prechecks
        # compare with show version.
        lambda value: ("%s (from the configuration, not read from the switch)" % value.firmware
                       if device.platform == "exos" else value.firmware))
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
                   str if device.platform == "fortiadc" else None)
    if preflight is not None:
        if firmware:
            report.attempt("webhook safeguard", lambda: preflight(access, device, text, firmware), str)
        else:
            report.skip("webhook safeguard")
    if getattr(adapter, "AUDIT_RULES", True) is False:
        report.add("audit policy", UNVERIFIED, adapter.AUDIT_NOT_RUN[2])
    elif device.platform == "fortiadc":
        report.attempt("audit policy", lambda: _fortiadc_baseline(access, device), audit_gate.summary)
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


def _fortiadc_baseline(access, device):
    """the eight rules on the export read with the write account in the session of the doctor;
    an unreadable export or a lost session refuses with fortiadc_audit_unreadable."""
    audited = execute._fortiadc_audit_read(access)
    return audit_gate.baseline(device.platform, audited.text, device.name, None, context=audited.context)


def _audited(adapter, access, device, text):
    ports = adapter.ports(access, "vlan-membership")
    if ports is None:
        return text
    return prediction.audited(text, {"table": "vlan-membership", "ports": ports, "firmware": device.firmware})


def _identity(adapter, access, table, key):
    if adapter.observe(access, {"table": table, "key": key}) is None:
        raise Rejected(["the check account does not see the built-in %s %s" % (table, key)])


def _no_leftovers(adapter, access):
    found = adapter.leftovers(access)
    if found:
        raise Rejected(["a safeguard of an earlier operation is still installed: %s" % ", ".join(found)])


def _prechecks(adapter, access, device, text):
    if device.platform == "fortiadc":
        role = fortiadc.require_ha_write(access)
        return "standalone" if role == "standalone" else "primary with a synchronized secondary"
    reasons = adapter.prechecks(access, device, text, adapter.prompt_spec(adapter.hostname(access, text)))
    if reasons:
        codes = ["unsaved_configuration"] if any("has unsaved configuration changes" in reason for reason in reasons) else None
        raise Rejected(reasons, reason_codes=codes)


def _result(report, device, firmware, *, junos_model="") -> dict:
    operations = {} if firmware is None else _operations(
        device.platform, firmware, lab_measurement=report.lab_measurement)
    versions = {} if firmware is None else _firmware_support(
        device.platform, firmware, observed_model(device.name) if device.platform == "exos" else None)
    if firmware is not None and device.platform == "junos" and junos_model.lower().startswith(("srx", "vsrx")):
        from .junos_srx import FAILOVER

        operations[FAILOVER] = "failover (one-shot, without a safeguard)"
    if getattr(device, "vdom", None) is not None:
        from netops_admin import fortios_write_scope
        operations = {table: value for table, value in operations.items() if fortios_write_scope.allows(table)}
        if fortios.webhook_firmware(firmware):
            operations = dict.fromkeys(operations, "refused: " + fortios.NO_REST_INVERSE)
        versions = {table: fortios_write_scope.firmware_support(firmware) for table in operations}
    if device.platform == "exos" and (model := observed_model(device.name)) is not None:
        # the profiles name no model (show version names none): the System Type of show switch that this doctor read,
        # as in the preview, apply and undo replies (execute._support_model)
        versions = {table: dict(support, model=model) if isinstance(support, dict) and support.get("model") is None
                    else support for table, support in versions.items()}
    if device.platform == "fortiadc" and not getattr(device, "fortiadc_https_sha256", None):
        from netops_admin.fortiadc import CERT_MEMBER
        operations.pop(CERT_MEMBER, None)
        versions.pop(CERT_MEMBER, None)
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
