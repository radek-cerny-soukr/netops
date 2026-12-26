"""Fabric Engine accounts, restart and restore.

The transaction itself is in transaction_fabric_engine; the role supplies its steps, locks and audit through the host of
the call. netops_admin.execute_fabric_engine_ops is only the binding to this module."""

from __future__ import annotations

import re

from netops_core.api import AccessError, Rejected
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.session import SessionError

from ..plan import fabric_engine_accounts, fabric_engine_admin, fabric_engine_enrollment
from . import backup_fabric_engine as archive, exec_fabric_engine, exos_maintenance, fabric_engine_execution
from . import fabric_engine_restore as restore, fabric_engine_save
from . import transaction_fabric_engine as fe_transaction
from .undo_extreme import RESTART_KIND as FABRIC_ENGINE_RESTART_KIND


def _fabric_engine_account_baseline(shell, checker, transaction):
    configs = fabric_engine_save.snapshot(shell)
    if (configs.boot != tuple(transaction["boot"])
            or configs.running_sha256 != transaction["baseline"]
            or configs.startup_sha256 != transaction["baseline"]
            or fe_transaction._fabric_engine_status(checker) is not None):
        raise fabric_engine_save.reject("plan_changed", "Fabric Engine account baseline changed")


def _fabric_engine_account_absent(runtime, device, record, reader, account, credentials):
    execute = current_host(Role.ADMIN).execute
    if isinstance(account, fabric_engine_accounts.SnmpUserPlan):
        current, others = fabric_engine_accounts.snmp_user_state(reader.run(account.readback_command), account.key)
        present = current is not None
    else:
        present = fabric_engine_accounts.removal_required(reader, account)
    if present:
        raise fabric_engine_save.reject("fabric_engine_account_still_present",
                                        "Fabric Engine account is still present")
    if isinstance(account, fabric_engine_accounts.SnmpUserPlan):
        return others != account.other_sha256
    password = (credentials or {}).get("password") or fabric_engine_admin.account_removal_password()
    if not password:
        execute.step(runtime, record, "fabric_engine_account_login_probe_skipped")
    elif not runtime.access_factory(device).fabric_engine_account_login_refused(account.key, password):
        raise fabric_engine_save.reject("fabric_engine_account_login_unverified",
                                        "Fabric Engine SSH authentication refusal was not verified")
    return False


def _recover_fabric_engine_account(runtime, device, record, credentials=None):
    host = current_host(Role.ADMIN)
    execute = host.execute
    transaction = record["fabric_engine_transaction"]
    if transaction["phase"] in ("confirmed", "recovered"):
        return fe_transaction._fabric_engine_outcome(runtime, record)
    account = fabric_engine_admin.stored_plan(record["plan"]["table"], record["fabric_engine_inverse"])
    transaction.update(phase="recovery_pending", reason="fabric_engine_account_recovery_unverified")
    runtime.store.save(record)
    try:
        with execute.fabric_engine_session(runtime, device) as (writer, checker):
            proof = host.enrollment.fabric_engine_evidence(runtime, device, writer, checker)
            if (proof.binding != transaction["binding"]
                    or fe_transaction._fabric_engine_status(checker) is not None):
                raise fabric_engine_save.reject("plan_changed", "Fabric Engine account recovery target changed")
            configs = fabric_engine_save.snapshot(writer)
            fabric_engine_admin._protection(device, configs.running, writer, checker).require(
                (record["plan"]["table"], account.key))
            reader = fabric_engine_admin.account_reader(writer, checker, account)
            if fabric_engine_accounts.removal_required(reader, account):
                try:
                    fabric_engine_execution.execute_plan(writer, account, undo=True)
                except (fabric_engine_execution.Refused, AccessError, SessionError):
                    # The inverse may have taken effect before its reply was lost.
                    pass
            usm_changed = _fabric_engine_account_absent(runtime, device, record, reader, account, credentials)
            _fabric_engine_account_baseline(writer, checker, transaction)
            running = fabric_engine_save.read(checker, fabric_engine_save.RUNNING)
            if fabric_engine_save._parsed(running, "running")[1] != transaction["baseline"]:
                raise fabric_engine_save.reject("plan_changed", "Fabric Engine independent account baseline changed")
    except Rejected as exc:
        transaction["reason"] = exc.reason_codes[0]
        return fe_transaction._fabric_engine_outcome(runtime, record)
    except fabric_engine_execution.Refused as exc:
        transaction["reason"] = exc.code
        return fe_transaction._fabric_engine_outcome(runtime, record)
    except (AccessError, SessionError, OSError):
        return fe_transaction._fabric_engine_outcome(runtime, record)
    if usm_changed:
        record.setdefault("warnings", []).append("Fabric Engine target USM entry is absent and other USM rows changed.")
    transaction.update(phase="confirmed" if record.get("undo_of") else "recovered",
                       reason="fabric_engine_account_usm_changed" if usm_changed else None)
    execute.step(runtime, record, "fabric_engine_account_inverse_verified")
    return fe_transaction._fabric_engine_outcome(runtime, record)


def _fabric_engine_account_run(runtime, device, writer, checker, proof, record, change, verify, credentials):
    execute = current_host(Role.ADMIN).execute
    account = change.domain_plan
    reader = fabric_engine_admin.account_reader(writer, checker, account)
    transaction = {"mode": "account", "phase": "applying", "binding": change.binding, "boot": change.boot,
                   "baseline": change.baseline, "predicted": change.predicted}
    try:
        _fabric_engine_account_baseline(writer, checker, transaction)
        if isinstance(account, fabric_engine_accounts.SnmpUserPlan):
            ready = fabric_engine_accounts.verify_snmp_user(reader, account, undo=not change.reverse)
        else:
            ready = fabric_engine_accounts.removal_required(reader, account) == change.reverse
        if not ready:
            raise fabric_engine_save.reject("plan_changed", "Fabric Engine account state changed before the write")
    except (Rejected, fabric_engine_execution.Refused, AccessError, SessionError, OSError):
        return execute.finish(runtime, record, "rejected", "Fabric Engine account prerequisites could not be verified",
                              reason_code="plan_changed")
    record["fabric_engine_transaction"] = transaction
    try:
        execute.step(runtime, record, "fabric_engine_account_write_started")
        fabric_engine_execution.execute_plan(writer, account, undo=change.reverse, credentials=credentials)
        if change.reverse and _fabric_engine_account_absent(runtime, device, record, reader, account, credentials):
            raise fabric_engine_save.reject("fabric_engine_account_usm_changed",
                                            "Fabric Engine target USM entry is absent and other USM rows changed")
        if fabric_engine_enrollment.identity(checker) != proof.identity:
            raise fabric_engine_save.reject("fabric_engine_check_unverified", "Independent Fabric Engine identity changed")
        running = fabric_engine_save.read(checker, fabric_engine_save.RUNNING)
        if not verify(checker, running):
            raise fabric_engine_save.reject("fabric_engine_check_unverified", "Fabric Engine account readback failed")
        _fabric_engine_account_baseline(writer, checker, transaction)
        running = fabric_engine_save.read(checker, fabric_engine_save.RUNNING)
        if fabric_engine_save._parsed(running, "running")[1] != change.baseline:
            raise fabric_engine_save.reject("plan_changed", "Fabric Engine independent account baseline changed")
        record["audit_coverage"] = execute.fabric_engine_audit_after(device, proof.identity,
                                                                     record["audit_before"], running)
        execute.step(runtime, record, "fabric_engine_audit_verified")
    except Exception:
        # A command may have taken effect before an exception reached the caller.
        transaction.update(phase="recovery_pending", reason="fabric_engine_account_recovery_unverified")
        return fe_transaction._fabric_engine_outcome(runtime, record)
    transaction["phase"] = "confirmed"
    runtime.store.save(record)
    return fe_transaction._fabric_engine_outcome(runtime, record)


def _fabric_engine_check(runtime, device, checker, proof, record, verified, verify, executor):
    execute = current_host(Role.ADMIN).execute
    running = fabric_engine_save.read(checker, fabric_engine_save.RUNNING)
    deadline = runtime.monotonic() + 40
    waited = False
    while True:
        if verify(checker, running):
            # The operational state can settle later than the configuration: after a wait, read it again.
            audited = fabric_engine_save.read(checker, fabric_engine_save.RUNNING) if waited else running
            record["audit_coverage"] = execute.fabric_engine_audit_after(device, proof.identity,
                                                                         record["audit_before"], audited)
            if fabric_engine_save._parsed(audited, "running")[1] != verified.predicted:
                break
            # Last, as the same software reply proves the identity and the countdown right before the cancel.
            _, _, remaining, software = executor.observe(checker)
            if fabric_engine_enrollment.identity(checker, software=software) != proof.identity:
                raise Rejected(["Independent Fabric Engine identity changed"],
                               reason_codes=["fabric_engine_check_unverified"])
            if remaining is None or remaining <= executor.confirm_margin:
                break
            return
        remaining = fe_transaction._fabric_engine_status(checker)
        if remaining is None or remaining <= executor.confirm_margin:
            break
        if (record["plan"]["table"] not in ("isis", "spbm") or runtime.monotonic() + 1 >= deadline
                or remaining <= executor.confirm_margin + 2):
            break
        runtime.sleep(1)
        waited = True
    raise Rejected(["Independent Fabric Engine readback could not verify the active change"],
                   reason_codes=["fabric_engine_check_unverified"])


def _fabric_engine_console(console_verified_at):
    try:
        return exos_maintenance.console_checked(console_verified_at)
    except Rejected:
        raise Rejected(["Fabric Engine restore requires a recent independent console check in UTC"],
                       reason_codes=["fabric_engine_console_unverified"]) from None


def _fabric_engine_restart(runtime, device, request, plan, writer, checker, proof, audit_state):
    execute = current_host(Role.ADMIN).execute
    fabric_engine_enrollment.require_write_firmware(proof.identity)
    candidate, original = plan["expected_boot"]
    configs = fabric_engine_save.snapshot(writer)
    running = archive.accept_configuration(configs.running_text.encode(), "running")
    if (configs.boot != (original, original) or configs.running_sha256 != configs.startup_sha256
            or restore._running_sha256(running) != plan["running_sha256"]):
        raise Rejected([execute.PLAN_CHANGED], reason_codes=["plan_changed"])
    access = runtime.access_factory(device)
    candidate_sha256 = archive.read_startup(device, access.credential, candidate).metadata()["sha256"]
    if candidate_sha256 != plan["candidate_sha256"]:
        raise Rejected([execute.PLAN_CHANGED], reason_codes=["plan_changed"])
    boot_before = exec_fabric_engine.boot_time(checker)
    if (fe_transaction._fabric_engine_status(writer) is not None
            or fe_transaction._fabric_engine_status(checker) is not None):
        raise Rejected(["Fabric Engine already has a scheduled reset"], reason_codes=["fabric_engine_foreign_timer"])
    record, created = fe_transaction._fabric_engine_start(runtime, device, request, plan,
                                                          kind=FABRIC_ENGINE_RESTART_KIND)
    if not created:
        return record
    record["audit_before"], record["audit_coverage"] = audit_state
    record["fabric_engine_boot_before"] = boot_before
    execute.step(runtime, record, "fabric_engine_selecting_startup")
    try:
        result = writer.select_primary_startup(candidate)
        boot = fabric_engine_save.boot_choice(fabric_engine_save.read(checker, fabric_engine_save.BOOT_CHOICE))
        if result.rc or not result.complete or boot != (candidate, original):
            return fe_transaction._fabric_engine_recovery_pending(runtime, record,
                                                                  "fabric_engine_boot_selection_unverified")
        if fe_transaction._fabric_engine_status(checker) is not None:
            return fe_transaction._fabric_engine_recovery_pending(runtime, record, "fabric_engine_foreign_timer")
        execute.step(runtime, record, "fabric_engine_restart_requested")
        result = writer.boot_selected_startup()
        if result.rc:
            return fe_transaction._fabric_engine_recovery_pending(runtime, record, "fabric_engine_restart_refused")
    except Rejected as exc:
        return fe_transaction._fabric_engine_recovery_pending(runtime, record, exc.reason_codes[0])
    except (AccessError, SessionError):
        pass  # The connection normally disappears during the reboot.
    return fe_transaction._fabric_engine_recovery_pending(runtime, record, "fabric_engine_restart_readback_pending")


def _recover_fabric_engine_restart(runtime, device, record):
    host = current_host(Role.ADMIN)
    execute = host.execute
    plan = record["plan"]
    with execute.fabric_engine_session(runtime, device) as (writer, checker):
        proof = host.enrollment.fabric_engine_evidence(runtime, device, writer, checker)
        if plan["binding"] != proof.binding:
            raise Rejected([execute.PLAN_CHANGED], reason_codes=["plan_changed"])
        boot = fabric_engine_save.boot_choice(fabric_engine_save.read(checker, fabric_engine_save.BOOT_CHOICE))
        candidate, original = plan["expected_boot"]
        if (boot not in ((candidate, original), (original, original))
                or fe_transaction._fabric_engine_status(checker) is not None):
            return fe_transaction._fabric_engine_recovery_pending(runtime, record,
                                                                  "fabric_engine_restart_boot_mismatch")
        requested = any(step["step"] == "fabric_engine_restart_requested" for step in record["steps"])
        if boot[0] == candidate and (not requested or
                exec_fabric_engine.boot_time(checker) <= record["fabric_engine_boot_before"] + 4):
            return fe_transaction._fabric_engine_recovery_pending(runtime, record,
                                                                  "fabric_engine_restart_readback_pending")
        text = fabric_engine_save.read(checker, fabric_engine_save.RUNNING)
        running = archive.accept_configuration(text.encode(), "running")
        access = runtime.access_factory(device)
        startup = archive.read_startup(device, access.credential, boot[0])
        if (not restore._matches(running, startup)
                or fabric_engine_save.boot_choice(fabric_engine_save.read(checker, fabric_engine_save.BOOT_CHOICE)) != boot):
            return fe_transaction._fabric_engine_recovery_pending(runtime, record,
                                                                  "fabric_engine_restart_configuration_mismatch")
        if boot[0] == original:
            if restore._running_sha256(running) != plan["running_sha256"]:
                return fe_transaction._fabric_engine_recovery_pending(runtime, record,
                                                                      "fabric_engine_restart_configuration_mismatch")
            record.pop("reason_codes", None)
            execute.step(runtime, record, "fabric_engine_original_startup_verified")
            if requested:
                return execute.finish(runtime, record, "reverted")
            return execute.finish(runtime, record, "rejected", "interrupted before any mutation",
                                  reason_code="interrupted_before_mutation")
        startup_sha256 = startup.metadata()["sha256"]
        if (startup_sha256 != plan["candidate_sha256"]
                or restore._running_sha256(running) != plan["candidate_running_sha256"]):
            return fe_transaction._fabric_engine_recovery_pending(runtime, record,
                                                                  "fabric_engine_restart_configuration_mismatch")
        record["audit_coverage"] = execute.fabric_engine_audit_after(device, proof.identity,
                                                                     record["audit_before"], text)
        execute.step(runtime, record, "fabric_engine_restart_verified")
        record.pop("reason_codes", None)
        return execute.finish(runtime, record, "confirmed")


def fabric_engine_restore(runtime, device, source, request, *, expected_plan=None, console_verified_at=None,
                          restart=False):
    host = current_host(Role.ADMIN)
    execute = host.execute

    def vlan_absent(shell, vlan):
        answer = shell.run("show vlan basic " + vlan)
        return (answer.refusal == "device_cli_error" and answer.prompt is not None
                and answer.prompt.mode == "privileged_exec"
                and re.search(rb"(?im)^[\x07 \t]*Error:[ \t]+invalid vlan id " + vlan.encode("ascii")
                              + rb"[ \t]*$", answer.stdout) is not None)

    # expected_plan=None is the read-only preview; anything else is a write and must be an approved plan hash.
    if expected_plan is not None:
        fe_transaction._require_fabric_engine_approval(expected_plan)
    with runtime.store.lock(device.name), execute.device_lock(device):
        if expected_plan is not None:
            execute.check_submission_owner(runtime, request.request_id)
            known = execute.known(runtime, device, request)
            if known is not None:
                execute.check_known_plan(known, expected_plan)
                return known
            fe_transaction._fabric_engine_write_preflight(runtime, device)
        access = runtime.access_factory(device)
        with execute.fabric_engine_session(runtime, device) as (writer, checker):
            proof = host.enrollment.fabric_engine_evidence(runtime, device, writer, checker)

            def audit_restore(vlan, current, staged):
                if current.identity != proof.identity:
                    raise Rejected([execute.PLAN_CHANGED], reason_codes=["plan_changed"])
                policy = device.audit_policy or {}
                if vlan in policy.get("management_vlans", ()):
                    raise Rejected(["The Fabric Engine restore would affect a protected management VLAN"],
                                   reason_codes=["protected_object"])
                return execute.fabric_engine_audit(device, proof.identity,
                                                   current.running.data.decode("utf-8"), staged.data.decode("utf-8"))

            def activate(details, approved_hash, vlan, current, staged):
                _fabric_engine_console(console_verified_at)
                protected = device.protected
                if (device.protected_device or vlan in protected.get("vlan", ())
                        or any(name.casefold() in {vlan, "vlan" + vlan, "vlan " + vlan}
                               for name in protected.get("interface", ()))):
                    raise Rejected(["The Fabric Engine restore would affect a protected object"],
                                   reason_codes=["protected_object"])
                if fe_transaction._fabric_engine_status(checker) is not None:
                    raise Rejected(["Fabric Engine already has a scheduled reset"],
                                   reason_codes=["fabric_engine_foreign_timer"])
                configs = fabric_engine_save.snapshot(writer)
                if (configs.boot != (current.startup_path, current.startup_path)
                        or configs.running.comparison_key() != current.running.parsed.comparison_key()):
                    raise Rejected([execute.PLAN_CHANGED], reason_codes=["plan_changed"])
                require_empty_fabric_engine_vlan(checker, vlan)
                change = exec_fabric_engine.plan_change(proof, configs, staged.data, ("vlan delete " + vlan,),
                                                       timer_minutes=device.safeguard_seconds // 60)
                preview = change.preview()
                support = proof.firmware_support()
                public = dict(details, **preview, table=request.table, key=request.key, op="restore",
                              firmware=proof.identity.version, firmware_support=support,
                              save_required=True, console_verified_at=console_verified_at)
                public["plan_sha256"] = approved_hash
                return fe_transaction._fabric_engine_run(runtime, device, writer, checker, proof, request, public,
                                                         change, audit_restore(vlan, current, staged),
                                                         verify=lambda shell, _running: vlan_absent(shell, vlan))

            guarded = restore.GuardedVlanRestore(proof.binding, device.safeguard_seconds // 60,
                                                 max(exec_fabric_engine._CANCEL_MARGIN, device.confirm_margin_seconds),
                                                 activate, audit_restore)
            maintenance = None
            if restart:
                def audit_restart(current, staged):
                    if current.identity != proof.identity:
                        raise Rejected([execute.PLAN_CHANGED], reason_codes=["plan_changed"])
                    policy = device.audit_policy or {}
                    if (device.protected_device or any(device.protected.values())
                            or ((policy.get("protected_ports") or policy.get("management_vlans"))
                                and not restore._matches(current.running, staged))):
                        raise Rejected(["A full Fabric Engine restore cannot establish the impact on protected objects"],
                                       reason_codes=["protected_object"])
                    return execute.fabric_engine_audit(device, proof.identity, current.running.data.decode("utf-8"),
                                                       staged.data.decode("utf-8"))

                def activate_restart(details, approved_hash, current, staged):
                    _fabric_engine_console(console_verified_at)
                    plan = dict(details, plan_sha256=approved_hash, table=request.table, key=request.key,
                                op="restore", firmware=proof.identity.version, console_verified_at=console_verified_at)
                    return _fabric_engine_restart(runtime, device, request, plan, writer, checker, proof,
                                                  audit_restart(current, staged))

                maintenance = restore.RestartRestore(
                    proof.binding, activate_restart, audit_restart)
            return restore.run(device, access.credential, source, request.key, expected_plan_sha256=expected_plan,
                               guarded=guarded, restart=maintenance)


def require_empty_fabric_engine_vlan(shell, vlan):
    result = shell.run("show vlan members " + vlan)
    if result.rc or not result.complete or result.prompt is None or result.prompt.mode != "privileged_exec":
        raise Rejected(["Fabric Engine VLAN membership could not be verified"],
                       reason_codes=["fabric_engine_vlan_members_unverified"])
    rows = fabric_engine_save.command_output_lines(result.stdout.decode("utf-8", errors="replace"))
    if rows and re.fullmatch(r"Command Execution Time: [A-Za-z0-9 :]+", rows[0]):
        rows.pop(0)
    rows = [line for line in rows if not re.fullmatch(r"={3,}|-{3,}", line)]
    shape = (r"Vlan Port", r"VLAN +PORT +ACTIVE +STATIC +NOT_ALLOW",
             r"ID +MEMBER +MEMBER +MEMBER +MEMBER", re.escape(vlan))
    if len(rows) != len(shape) or not all(re.fullmatch(pattern, line) for pattern, line in zip(shape, rows)):
        raise Rejected(["Fabric Engine restore requires a VLAN with verified empty membership"],
                       reason_codes=["fabric_engine_vlan_members_unverified"])
