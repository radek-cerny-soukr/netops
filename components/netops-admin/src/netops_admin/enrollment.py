from __future__ import annotations

import copy
import hashlib
import json
import secrets
from dataclasses import asdict
from importlib import resources
from netops_core import readiness as core
from netops_admin import family_linux, family_ruckus, plugin_host, profiles

from netops_admin import admin_accounts, audit, audit_gate, engine
from netops_admin.errors import DEVICE_STATE_CHANGED, OBJECT_MISSING, Rejected
from netops_admin.request import parse_request

_ft = plugin_host.exports("readiness")
_fortinet = plugin_host.family_layer("fortios", "adapter.readiness_fortinet")
_extreme = plugin_host.xt_layer("adapter.readiness_extreme")
_eos_accounts = plugin_host.family_layer("eos", "adapter.aacct")
_junos_accounts = plugin_host.family_layer("junos", "adapter.aacct")
# The role's links to the families whose enrollment has steps in the role.
_LINKS = {"linux": family_linux, "ruckus_zoneflex": family_ruckus}
PROTOCOL = "netops-enrollment/1"
ONESHOT_PROTOCOL = _fortinet.ONESHOT_PROTOCOL
ONESHOT_SCOPE = _fortinet.ONESHOT_SCOPE
PROBE_PREFIX = _fortinet.PROBE_PREFIX


def _cs():
    return plugin_host.cisco_layer("adapter.aacct")


def _interface_probes(platforms):
    return ("eos", *platforms, "junos", "ruckus")


# the object the self-test changes and leaves unconfirmed: FortiOS creates an address with the probe network,
# ExtremeXOS a VLAN with the probe tag, EOS, IOS, IOS XE and NX-OS set the description of the probe interface (their
# objects are only updated)
PROBES = {
    "exos": lambda key, probe: ("vlan", "create", {"tag": probe}),
    **_eos_accounts.enrollment__PROBES,
    **_cs().enrollment__PROBES,
    **_junos_accounts.enrollment__PROBES,
    # wireless wlans: Unleashed creates the selected WLAN named by the probe, disabled, and returns it in the same run
    "ruckus": lambda key, probe: ("wlan", "create", {"ssid": probe, "service": "disabled"}),
}
# the reason of an operation whose safeguard had too little time left before the first line of the change
NO_TIME_TO_WRITE = "no time left to write"
# platforms whose probe argument names the interface whose description the self-test changes
INTERFACE_PROBES = _interface_probes(_cs().enrollment__INTERFACE_PROBES)
# 1.0.16 marked an EOS baseline it migrated for an enrollment issued by 1.0.15, which 1.0.17 no longer accepts.
EOS_1_0_15_MARKER = "eos_legacy_profiles"


def eos_1_0_15_baseline(device, baseline) -> bool:
    return _eos_accounts.enrollment__eos_1_0_15_baseline(device, baseline, EOS_1_0_15_MARKER)


def _recovered_eos_baseline(runtime, device, accounts):
    """The baseline to keep after a verified self-test of an EOS device migrated by 1.0.16, or None.

    The live accounts must equal the stored baseline, as at the start of the enrollment. The document keeps every
    field except the marker; the account inventory names the accounts the new certificate binds."""
    from netops_admin import execute

    baseline = runtime.store.baseline_document(device.name)
    if _eos_accounts.enrollment__recovered_eos_baseline(device, baseline, EOS_1_0_15_MARKER):
        return None
    enrolled = admin_accounts.account_hash(accounts)
    if baseline.get("accounts") != enrolled:
        execute._block_accounts(runtime, device)
        raise Rejected(["the administrator accounts changed since the last operation"],
                       reason_codes=[DEVICE_STATE_CHANGED])
    document = copy.deepcopy(baseline)
    del document[EOS_1_0_15_MARKER]
    _cs().enrollment___recovered_eos_baseline(runtime, device, accounts)(document, enrolled)
    return document


def profile_manifest():
    """The file name and SHA-256 of every Admin profile file of this release."""
    return core.profile_manifest((name, entry.read_bytes()) for name, _, _, entry in profiles.profile_sources())


def _bound_profiles(manifest):
    # Fabric Engine and ZoneFlex bind their profiles separately (fabric_engine_evidence, family_ruckus).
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
    if (_cs().enrollment___matched(runtime, device, accounts, firmware, certificate)
            or _eos_accounts.enrollment__matched(device)):
        baseline = runtime.store.baseline_document(device.name)
        if baseline and (baseline["accounts"] == accounts
                         or admin_accounts._switch_accounts().transition(runtime, device, baseline, accounts) is not None):
            original = _cs().enrolled_accounts(baseline)
            if certificate.get("binding") == binding(device, original, firmware, runtime.config):
                return False
    return _fortinet.matched(
        device, accounts, certificate, admin_accounts.Fingerprints,
        baseline=lambda: runtime.store.baseline_document(device.name), match=admin_accounts.match,
        legacy_binding=lambda legacy: binding(device, legacy, firmware, runtime.config, legacy_fortios=True))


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

    return _fortinet.verify_oneshot(runtime, device, plugin_host.as_api(access), text, accounts, firmware,
                                    oneshot_write=plugin_host._service(privileges.fortios_oneshot_write))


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
    return _extreme.fabric_engine_evidence(runtime, device, writer, checker, enrolled=enrolled, files=resources.files)


def run(runtime, device_name, probe, *, oneshot=False, fabric_engine=False):
    from netops_admin import execute
    device = runtime.config.devices.get(device_name)
    if device is None:
        raise Rejected(["device is not configured"], reason_codes=[OBJECT_MISSING])
    if fabric_engine or audit_gate.has(device.platform, "own_enrollment"):
        family = audit_gate.family(device.platform) if audit_gate.has(device.platform, "own_enrollment") else _extreme
        return family.enroll(runtime, device, probe, oneshot=oneshot, fabric_engine=fabric_engine,
                             family=_LINKS.get(device.platform))
    if _fortinet.oneshot_requested(oneshot, probe):
        return _run_oneshot(runtime, device)
    request = _fortinet.schema_request(device, probe)
    if request is not None:
        return execute._apply(runtime, device_name, request, execute.ANY_STATE, enrolling=True)
    enrollment_probe = audit_gate.own(device.platform, "enrollment_probe")
    if enrollment_probe is not None:
        table, op, key, changes = enrollment_probe(device.platform, probe)
    else:
        key = PROBE_PREFIX + secrets.token_hex(6)
        table, op, changes = PROBES.get(device.platform, PROBES["exos"])(key, probe)
        if device.platform in _interface_probes(_cs().enrollment__run(
                runtime, device_name, probe, oneshot=oneshot, fabric_engine=fabric_engine)):
            key = probe

    def self_test(**options):
        request = parse_request(json.dumps({
            "device": device_name, "table": table, "op": op, "key": key, "changes": changes,
            "reason": "operator enrollment self-test", "user_request": "operator enrollment self-test",
            "request_id": "enroll-" + secrets.token_hex(12),
        }).encode())
        # As in execute._apply_counted: the Cisco adapters need the host and their errors leave as Admin errors.
        with plugin_host.converting(plugin_host.host):
            return execute._apply(runtime, device_name, request, execute.ANY_STATE, enrolling=True, **options)

    record = self_test()
    return self_test(full_countdown=True) if _too_slow(record, device) else record


def _too_slow(record, device) -> bool:
    """The short countdown of the self-test ended before the probe could be written: nothing was sent and the safeguard
    is gone, so the self-test may run once more with the countdown of the device."""
    from netops_admin import execute
    if (record.get("result") != "reverted" or record.get("reason") != NO_TIME_TO_WRITE
            or record.get("full_countdown") or any(step["step"] == "change_start" for step in record["steps"])):
        return False
    # Only retry a timer shortened by the common path. IOS handles its own second timer during installation.
    adapter = execute._adapter(device.platform)
    seconds = execute._countdown(adapter, device, record)
    return (seconds < device.safeguard_seconds and (record.get("safeguard") or {}).get("seconds") == seconds
            and not getattr(adapter, "ENROLLMENT_PROBE_ONLY", False))


fortiadc_probe = _fortinet.fortiadc_probe


@plugin_host.converting()
def complete(runtime, device, access, record):
    from netops_admin import execute
    if record.get("result") != "reverted" or record.get("reason") != "enrollment self-test":
        return record
    # a configured notification channel must have delivered the result; without one none is owed
    if record.get("notification") != ("sent" if runtime.notifier is not None else "not-required"):
        return record
    plan = record["plan"]
    schema_plan = _fortinet.is_schema_plan(plan)
    adapter = execute._adapter(device.platform, schema_plan)
    try:
        text = execute._snapshot(access, adapter, plan["table"])
        if engine.verify(plan, text.encode(), expect="before")["result"] != "match":
            raise Rejected(["enrollment cleanup did not restore the initial configuration"],
                           reason_codes=[DEVICE_STATE_CHANGED])
        observed = engine.observed_state(plan, adapter.observe(access, plan))
        expected = engine.check_view(plan, plan["predicted"]["before"]) if schema_plan \
            or plan["op"] == "update" else None
        if observed != expected:
            raise Rejected(["the check account still sees the enrollment probe"], reason_codes=[DEVICE_STATE_CHANGED])
        accounts = admin_accounts.observe(runtime, adapter, access, device, text)
        if not admin_accounts.match(record, accounts) or not adapter.safeguard_absent(access, record):
            raise Rejected(["enrollment identities or safeguard cleanup changed"],
                           reason_codes=[DEVICE_STATE_CHANGED])
    except Exception:
        runtime.store.block(device.name, record["change_id"], "enrollment verification")
        raise Rejected(["the enrollment result could not be verified; the device is blocked"],
                       reason_codes=["device_blocked"]) from None
    certificate = {"protocol": PROTOCOL, "binding": binding(device, accounts, plan["firmware"], runtime.config),
                   "firmware": plan["firmware"], "change_id": record["change_id"], "completed_at": audit.now_utc()}
    certificate.update(_fortinet.certificate_fields(accounts, admin_accounts.Fingerprints))
    recovered = _recovered_eos_baseline(runtime, device, accounts) if _eos_accounts.enrollment__complete(device) else None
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
