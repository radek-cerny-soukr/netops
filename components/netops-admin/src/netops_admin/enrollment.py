from __future__ import annotations

import copy
import hashlib
import json
import secrets
from dataclasses import asdict
from importlib import resources
from netops_core import readiness as core
from netops_admin import plugin_host, profiles

from netops_admin import admin_accounts, audit, cisco_accounts, engine
from netops_admin.errors import Rejected
from netops_admin.request import parse_request

_ft = plugin_host.exports("readiness")
PROTOCOL = "netops-enrollment/1"
ONESHOT_PROTOCOL = _ft.ONESHOT_PROTOCOL
ONESHOT_SCOPE = _ft.ONESHOT_SCOPE
PROBE_PREFIX = _ft.PROBE_PREFIX
# the object the self-test changes and leaves unconfirmed: FortiOS creates an address with the probe network,
# ExtremeXOS a VLAN with the probe tag, EOS, IOS, IOS XE and NX-OS set the description of the probe interface (their
# objects are only updated)
PROBES = {
    "exos": lambda key, probe: ("vlan", "create", {"tag": probe}),
    "eos": lambda key, probe: ("interface", "update", {"description": key}),
    "ios": lambda key, probe: ("interface", "update", {"description": key}),
    "iosxe": lambda key, probe: ("interface", "update", {"description": key}),
    "nxos": lambda key, probe: ("interface", "update", {"description": key}),
    "junos": lambda key, probe: ("interface", "update", {"description": key}),
    # wireless wlans: Unleashed creates the selected WLAN named by the probe, disabled, and returns it in the same run
    "ruckus": lambda key, probe: ("wlan", "create", {"ssid": probe, "service": "disabled"}),
}
# platforms whose probe argument names the interface whose description the self-test changes
INTERFACE_PROBES = ("eos", "ios", "iosxe", "nxos", "junos", "ruckus")
# 1.0.16 marked an EOS baseline it migrated for an enrollment issued by 1.0.15, which 1.0.17 no longer accepts.
EOS_1_0_15_MARKER = "eos_legacy_profiles"


def eos_1_0_15_baseline(device, baseline) -> bool:
    """Whether an EOS account baseline still carries the 1.0.16 migration of an enrollment issued by 1.0.15."""
    return device.platform == "eos" and isinstance(baseline, dict) and EOS_1_0_15_MARKER in baseline


def _recovered_eos_baseline(runtime, device, accounts):
    """The baseline to keep after a verified self-test of an EOS device migrated by 1.0.16, or None.

    The live accounts must equal the stored baseline, as at the start of the enrollment. The document keeps every
    field except the marker; the account inventory names the accounts the new certificate binds."""
    from netops_admin import execute

    baseline = runtime.store.baseline_document(device.name)
    if not eos_1_0_15_baseline(device, baseline):
        return None
    enrolled = admin_accounts.account_hash(accounts)
    if baseline.get("accounts") != enrolled:
        execute._block_accounts(runtime, device)
        raise Rejected(["the administrator accounts changed since the last operation"])
    document = copy.deepcopy(baseline)
    del document[EOS_1_0_15_MARKER]
    inventory = document.get("cisco_inventory")
    if isinstance(inventory, dict):
        inventory["enrolled_accounts"] = enrolled
    return document


def profile_manifest():
    """The file name and SHA-256 of every Admin profile file of this release."""
    return core.profile_manifest((name, entry.read_bytes()) for name, _, _, entry in profiles.profile_sources())


def _bound_profiles(manifest):
    # Fabric Engine and ZoneFlex bind their profiles separately (fabric_engine_evidence, zoneflex_execution).
    return {name: digest for name, digest in manifest.items()
            if not name.startswith(("fabric-engine-", "ruckus-zoneflex-"))}


def binding(device, accounts, firmware, config, *, legacy_fortios=False):
    fields = asdict(device)
    # The existing fingerprint already binds this public key.
    fields.pop("host_key", None)
    for name in ("junos_managed_login_users", "isolated_diagnostic_ports"):
        if not fields[name]:
            fields.pop(name)
    for name in ("management_sources", "rescue_admin", "fortiadc_maintenance", "fortios_maintenance", "vdom"):
        if fields[name] is None:
            fields.pop(name)
    fields.pop("reauth_readback_seconds", None)
    if not fields.get("managed_accounts"):
        # a device without managed ExtremeXOS accounts keeps the binding of earlier versions
        fields.pop("managed_accounts", None)
    # The approved Junos reboot plan binds its readback window.
    fields.pop("junos_reboot_return_seconds", None)
    fields.pop("eos_boot_wait_seconds", None)
    fields.pop("fabric_engine_isolated", None)
    profile_hashes, extra = _ft.binding(_bound_profiles(profile_manifest()),
                                        legacy_fortios=legacy_fortios or device.platform != "fortios")
    value = {"protocol": PROTOCOL, "device": fields, "accounts": admin_accounts.account_hash(accounts), "firmware": firmware,
             "profiles": profile_hashes, "notify": None if config.notify is None else asdict(config.notify),
             "export_status_file": config.export_status_file}
    value.update(extra)
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _matched(runtime, device, accounts, firmware, certificate):
    """Return whether a matching certificate needs a fingerprint update, or None for a mismatch."""
    if certificate.get("binding") == binding(device, accounts, firmware, runtime.config):
        return False
    if device.platform in ("ios", "iosxe", "nxos", "eos"):
        baseline = runtime.store.baseline_document(device.name)
        if baseline and (baseline["accounts"] == accounts
                         or cisco_accounts.transition(runtime, device, baseline, accounts) is not None):
            original = (baseline.get("cisco_inventory") or {}).get("enrolled_accounts", baseline["accounts"])
            if certificate.get("binding") == binding(device, original, firmware, runtime.config):
                return False
    if isinstance(accounts, admin_accounts.Fingerprints) and "fp_version" not in certificate:
        baseline = runtime.store.baseline_document(device.name)
        if (baseline and admin_accounts.match(baseline, accounts)
                and device.management_sources is None and device.rescue_admin is None):
            legacy = binding(device, accounts.legacy, firmware, runtime.config, legacy_fortios=True)
            return _ft._matched(device, certificate, legacy)
    return None


def require(runtime, device, accounts, firmware, *, migrate=False, oneshot_proof=None):
    """Require a self-test bound to the current profiles, device, accounts, build and configuration."""
    certificate = runtime.store.enrollment(device.name)
    if certificate and certificate.get("protocol") == PROTOCOL:
        legacy = _matched(runtime, device, accounts, firmware, certificate)
        if legacy is not None:
            if migrate and legacy:
                runtime.audit.event("administrative", device=device.name, action="enrollment_migrated",
                                    reason_characters=0, change_id=certificate.get("change_id"), once=True)
                runtime.store.save_enrollment(device.name, {
                    **certificate, "binding": binding(device, accounts, firmware, runtime.config), "fp_version": 2})
            return
    if oneshot_proof is not None:
        scoped = runtime.store.enrollment(device.name, oneshot=True)
        if scoped and scoped.get("protocol") == ONESHOT_PROTOCOL:
            proof = oneshot_proof()
            if scoped.get("binding") == proof():
                return
    raise Rejected(["a successful enroll self-test is required for this device, build and configuration"],
                   reason_codes=["enrollment_required"])


class OneshotProof(core.OneshotProof):
    def __init__(self, runtime, device, accounts, firmware, evidence):
        super().__init__(ONESHOT_PROTOCOL, binding(device, accounts, firmware, runtime.config), evidence)


def verify_oneshot(runtime, device, access, text, accounts, firmware):
    """Verify the scoped enrollment evidence live; returns the OneshotProof and the management paths."""
    from netops_admin import privileges
    fortios = plugin_host.exports("fortios")
    from netops_admin.access import AccessError

    def identity(status):
        return _ft.identity(status, firmware, access=plugin_host.host().access)

    snapshot = fortios.load(text, None, requests=plugin_host.host().request)
    addresses = dict.fromkeys((device.address, device.check_address or device.address))
    try:
        live_addresses = fortios.read_management_addresses(snapshot, access.query, *addresses)
    except (AccessError, Rejected):
        raise plugin_host.to_role(_ft.management_read_refusal()) from None
    paths = _ft.management_paths(snapshot, addresses, live_addresses)
    login, check = access.credential.login, access.check_credential.login
    writer = identity(access.query(fortios.QUERY_CLOCK))
    checker = identity(access.check_query(fortios.QUERY_CLOCK)) if login != check else None
    _ft.verify_oneshot(login, check, writer, checker)
    privileges.fortios_oneshot_write(access)
    digest = binding(device, accounts, firmware, runtime.config)
    return _ft.oneshot_proof(digest, accounts.trust, login, check, writer, paths), paths


def _run_oneshot(runtime, device):
    from netops_admin import execute, readiness

    with runtime.store.lock(device.name), execute._target_lock(device):
        report, proof = readiness.oneshot_report(runtime, device, enrolling=True)
        if not report["ready"]:
            return _ft._run_oneshot(report)
        identifier = secrets.token_hex(16)
        notification = "not-required"
        if runtime.notifier is not None:
            # a configured notification channel must deliver the test notice; without one nothing is sent
            notice = _ft.oneshot_notice(device.name, identifier)
            try:
                notification = runtime.notifier(notice)
            except Exception:
                notification = None
        result = _ft._run_oneshot(report, identifier, notification_required=runtime.notifier is not None,
                                  notification=notification)
        if not result["ready"]:
            return result
        runtime.audit.event("administrative", device=device.name, action="oneshot_enrollment_verified",
                            reason_characters=0, change_id=identifier)
        certificate = _ft.oneshot_certificate(proof(), report["firmware"], identifier, audit.now_utc())
        runtime.store.save_enrollment(device.name, certificate, oneshot=True)
        return result


def fabric_engine_evidence(runtime, device, writer, checker, *, enrolled=True):
    fabric_engine_enrollment = plugin_host.xt_layer("plan.fabric_engine_enrollment")

    fabric_engine_save = plugin_host.xt_layer("adapter.fabric_engine_save")

    directory = resources.files(plugin_host.xt_layer("plan")) / "profiles"
    profiles = {entry.name: hashlib.sha256(entry.read_bytes()).hexdigest()
                for entry in directory.iterdir()
                if entry.name.startswith("fabric-engine-") and entry.name.endswith(".json")}
    fields = asdict(device)
    if not fields["fabric_engine_isolated"]:
        fields.pop("fabric_engine_isolated")
    target = fabric_engine_save.digest({"device": fields, "profiles": profiles})
    proof = fabric_engine_enrollment.enroll(writer, target=target, firmware=device.firmware, checker=checker)
    if enrolled and runtime.store.enrollment(device.name) != {
        "protocol": fabric_engine_enrollment.PROTOCOL, "binding": proof.binding,
    }:
        raise Rejected(["Fabric Engine requires enrollment for this device, build and configuration"],
                       reason_codes=["enrollment_required"])
    return proof


def _fabric_engine(runtime, device):
    from . import execute

    fabric_engine_enrollment = plugin_host.xt_layer("plan.fabric_engine_enrollment")

    with runtime.store.lock(device.name), execute._target_lock(device):
        execute._write_preflight(runtime, device)
        with execute._fabric_engine_session(runtime, device) as (writer, checker):
            proof = fabric_engine_evidence(runtime, device, writer, checker, enrolled=False)
        runtime.audit.event("administrative", device=device.name, action="enrollment",
                            reason_characters=0)
        runtime.store.save_enrollment(device.name, {"protocol": fabric_engine_enrollment.PROTOCOL,
                                                   "binding": proof.binding})
    with plugin_host.converting():
        support = proof.firmware_support()
    return {"result": "confirmed", "enrollment": "valid", "device": device.name,
            "firmware_support": support}


def run(runtime, device_name, probe, *, oneshot=False, fabric_engine=False):
    from netops_admin import execute
    device = runtime.config.devices.get(device_name)
    if device is None:
        raise Rejected(["device is not configured"])
    if device.platform == "linux":
        if probe is not None or oneshot or fabric_engine:
            raise Rejected(["Linux enrollment runs its own safeguard self-test without a probe"])
        from netops_admin import linux_admin

        return linux_admin.enroll(runtime, device)
    if device.platform == "ruckus_zoneflex":
        if probe is not None or oneshot or fabric_engine:
            raise Rejected(["ZoneFlex enrollment records the account and identity evidence only"])
        from netops_admin import zoneflex_execution
        return zoneflex_execution.enroll(runtime, device)
    if device.platform == "fabric_engine" or fabric_engine:
        if device.platform != "fabric_engine" or probe is not None or oneshot:
            raise Rejected(["Fabric Engine enrollment requires its own read-only scope"])
        return _fabric_engine(runtime, device)
    if oneshot:
        if probe is not None:
            raise Rejected(["choose --oneshot or --probe"])
        return _run_oneshot(runtime, device)
    if device.schema is not None:
        schema_runtime = plugin_host.exports("schema_runtime")
        _lib, calibration = schema_runtime.policy(device)
        request = _ft.schema_probe(device, calibration, probe, secrets.token_hex(6), secrets.token_hex(12))
        return execute._apply(runtime, device_name, request, execute.ANY_STATE, enrolling=True)
    if device.platform in ("fortios", "fortiadc"):
        key = PROBE_PREFIX + secrets.token_hex(6) if device.platform == "fortios" else None
        table, op, key, changes = _ft.run(device.platform, probe, key=key)
    else:
        key = PROBE_PREFIX + secrets.token_hex(6)
        table, op, changes = PROBES.get(device.platform, PROBES["exos"])(key, probe)
        if device.platform in INTERFACE_PROBES:
            key = probe
    request = parse_request(json.dumps({
        "device": device_name, "table": table, "op": op, "key": key, "changes": changes,
        "reason": "operator enrollment self-test", "user_request": "operator enrollment self-test",
        "request_id": "enroll-" + secrets.token_hex(12),
    }).encode())
    return execute._apply(runtime, device_name, request, execute.ANY_STATE, enrolling=True)


fortiadc_probe = _ft.fortiadc_probe


def complete(runtime, device, access, record):
    from netops_admin import execute
    if record.get("result") != "reverted" or record.get("reason") != "enrollment self-test":
        return record
    # a configured notification channel must have delivered the result; without one none is owed
    if record.get("notification") != ("sent" if runtime.notifier is not None else "not-required"):
        return record
    plan = record["plan"]
    schema_runtime = plugin_host.exports("schema_runtime")
    adapter = execute._adapter(device.platform, schema_runtime.is_plan(plan))
    try:
        text = execute._snapshot(access, adapter, plan["table"])
        if engine.verify(plan, text.encode(), expect="before")["result"] != "match":
            raise Rejected(["enrollment cleanup did not restore the initial configuration"])
        observed = engine.observed_state(plan, adapter.observe(access, plan))
        expected = engine.check_view(plan, plan["predicted"]["before"]) if schema_runtime.is_plan(plan) \
            or plan["op"] == "update" else None
        if observed != expected:
            raise Rejected(["the check account still sees the enrollment probe"])
        accounts = admin_accounts.observe(runtime, adapter, access, device, text)
        if not admin_accounts.match(record, accounts) or not adapter.safeguard_absent(access, record):
            raise Rejected(["enrollment identities or safeguard cleanup changed"])
    except Exception:
        runtime.store.block(device.name, record["change_id"], "enrollment verification")
        raise Rejected(["the enrollment result could not be verified; the device is blocked"]) from None
    certificate = {"protocol": PROTOCOL, "binding": binding(device, accounts, plan["firmware"], runtime.config),
                   "firmware": plan["firmware"], "change_id": record["change_id"], "completed_at": audit.now_utc()}
    if isinstance(accounts, admin_accounts.Fingerprints):
        certificate["fp_version"] = 2
    recovered = _recovered_eos_baseline(runtime, device, accounts) if device.platform == "eos" else None
    if recovered is not None:
        # _apply removed the previous certificate before the self-test. Until save_enrollment, the device has no
        # certificate and every write requires enrollment.
        runtime.store.replace_baseline(device.name, recovered)
    runtime.store.save_enrollment(device.name, certificate)
    record["enrollment"] = "valid"
    runtime.store.save(record)
    runtime.audit.event("administrative", device=device.name, action="enrolled", reason_characters=0,
                        change_id=record["change_id"])
    return record
