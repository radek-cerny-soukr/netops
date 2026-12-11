from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import re
import secrets
from dataclasses import asdict
from importlib import resources

from netops_admin import admin_accounts, audit, cisco_accounts, engine, enrollment_1_0_20
from netops_admin.errors import Rejected
from netops_admin.request import parse_request

PROTOCOL = "netops-enrollment/1"
ONESHOT_PROTOCOL = "netops-fortios-oneshot-enrollment/1"
ONESHOT_SCOPE = "fortiswitch-oneshot"
PROBE_PREFIX = "netops-enroll-"
# the object the self-test changes and leaves unconfirmed: FortiOS creates an address with the probe network,
# ExtremeXOS a VLAN with the probe tag, EOS, IOS, IOS XE and NX-OS set the description of the probe interface (their
# objects are only updated)
PROBES = {
    "fortios": lambda key, probe: ("firewall address", "create", {"subnet": probe}),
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
    directory = resources.files("netops_admin") / "profiles"
    return {entry.name: hashlib.sha256(entry.read_bytes()).hexdigest()
            for entry in directory.iterdir() if entry.name.endswith(".json")}


def _bound_profiles(manifest):
    # Fabric Engine and ZoneFlex bind their profiles separately (fabric_engine_evidence, zoneflex_execution).
    return {name: digest for name, digest in manifest.items()
            if not name.startswith(("fabric-engine-", "ruckus-zoneflex-"))}


def transferable_profiles():
    """The 1.0.20 profile manifest when an enrollment it bound may be transferred, otherwise None.

    The profile files bound by an enrollment must equal the 1.0.20 manifest with exactly the changes this release
    declares (enrollment_1_0_20.PROFILE_CHANGES); any other difference keeps requiring a new enrollment."""
    frozen = _bound_profiles(enrollment_1_0_20.PROFILES)
    current = _bound_profiles(profile_manifest())
    if current == frozen or current != _bound_profiles({**enrollment_1_0_20.PROFILES,
                                                        **enrollment_1_0_20.PROFILE_CHANGES}):
        return None
    return dict(enrollment_1_0_20.PROFILES)


def binding(device, accounts, firmware, config, *, legacy_fortios=False, profiles=None):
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
    manifest = profile_manifest() if profiles is None else profiles
    profile_hashes = {name: digest for name, digest in _bound_profiles(manifest).items()
                      if (device.platform == "fortios" and not legacy_fortios)
                      or name != "fortios-admin-trusthost.json"}
    value = {"protocol": PROTOCOL, "device": fields, "accounts": admin_accounts.account_hash(accounts), "firmware": firmware,
             "profiles": profile_hashes, "notify": None if config.notify is None else asdict(config.notify),
             "export_status_file": config.export_status_file}
    if device.platform == "fortios" and not legacy_fortios:
        value["fp_version"] = 2
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _matched(runtime, device, accounts, firmware, certificate, profiles):
    """The accounts an enrollment certificate binds with this profile manifest and whether the binding is the legacy
    FortiOS one, or None when it binds another device, account set, build, configuration or profile manifest."""
    if certificate.get("binding") == binding(device, accounts, firmware, runtime.config, profiles=profiles):
        return accounts, False
    if device.platform in ("ios", "iosxe", "nxos", "eos"):
        baseline = runtime.store.baseline_document(device.name)
        if baseline and (baseline["accounts"] == accounts
                         or cisco_accounts.transition(runtime, device, baseline, accounts) is not None):
            original = (baseline.get("cisco_inventory") or {}).get("enrolled_accounts", baseline["accounts"])
            if certificate.get("binding") == binding(device, original, firmware, runtime.config, profiles=profiles):
                return original, False
    if isinstance(accounts, admin_accounts.Fingerprints) and "fp_version" not in certificate:
        baseline = runtime.store.baseline_document(device.name)
        if (baseline and admin_accounts.match(baseline, accounts)
                and device.management_sources is None and device.rescue_admin is None
                and certificate.get("binding") == binding(device, accounts.legacy, firmware, runtime.config,
                                                           legacy_fortios=True, profiles=profiles)):
            return accounts, True
    return None


def _transferred(runtime, device, certificate):
    runtime.audit.event("administrative", device=device.name, action="enrollment_transferred",
                        reason_characters=0, change_id=certificate.get("change_id"), once=True)


def require(runtime, device, accounts, firmware, *, migrate=False, oneshot_proof=None):
    """Refuse unless a valid enrollment covers this device, its accounts, build and configuration.

    An enrollment bound to the 1.0.20 profile manifest is valid when the profile files differ from it only by the
    declared changes (transferable_profiles) and every other part of the binding is unchanged. A write (migrate)
    under the device lock then rebinds it to the current profiles and keeps its change ID and completion time."""
    certificate = runtime.store.enrollment(device.name)
    frozen = []

    def transferable():
        if not frozen:
            frozen.append(transferable_profiles())
        return frozen[0]

    if certificate and certificate.get("protocol") == PROTOCOL:
        matched = _matched(runtime, device, accounts, firmware, certificate, None)
        transferred = matched is None and transferable() is not None
        if transferred:
            matched = _matched(runtime, device, accounts, firmware, certificate, transferable())
        if matched is not None:
            bound, legacy = matched
            if migrate and (legacy or transferred):
                if legacy:
                    runtime.audit.event("administrative", device=device.name, action="enrollment_migrated",
                                        reason_characters=0, change_id=certificate.get("change_id"), once=True)
                if transferred:
                    _transferred(runtime, device, certificate)
                rebound = binding(device, accounts if legacy else bound, firmware, runtime.config)
                runtime.store.save_enrollment(device.name, {**certificate, "binding": rebound,
                                                           **({"fp_version": 2} if legacy else {})})
            return
    if oneshot_proof is not None:
        scoped = runtime.store.enrollment(device.name, oneshot=True)
        if scoped and scoped.get("protocol") == ONESHOT_PROTOCOL:
            proof = oneshot_proof()
            if scoped.get("binding") == proof():
                return
            # the whole scoped digest must match: identity, both logins, management paths and the inner binding
            if transferable() is not None and scoped.get("binding") == proof(transferable()):
                if migrate:
                    _transferred(runtime, device, scoped)
                    runtime.store.save_enrollment(device.name, {**scoped, "binding": proof()}, oneshot=True)
                return
    raise Rejected(["a successful enroll self-test is required for this device, build and configuration"],
                   reason_codes=["enrollment_required"])


class OneshotProof:
    """The verified evidence of a scoped FortiSwitch enrollment; calling it returns the digest of that evidence with the
    enrollment binding of a profile manifest (the current profile files by default)."""

    def __init__(self, runtime, device, accounts, firmware, evidence):
        self._binding = lambda profiles: binding(device, accounts, firmware, runtime.config, profiles=profiles)
        self._evidence = evidence

    def __call__(self, profiles=None):
        payload = [ONESHOT_PROTOCOL, self._binding(profiles), *self._evidence]
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def verify_oneshot(runtime, device, access, text, accounts, firmware):
    """Verify the scoped enrollment evidence live; returns the OneshotProof and the management paths."""
    from netops_admin import fortios, privileges
    from netops_admin.access import AccessError, fortios_version_record

    def identity(status):
        version = fortios_version_record(status)
        serial = re.findall(r"(?m)^Serial-Number:[ \t]+([A-Z0-9]{12,17})[ \t]*\r?$", status)
        vdom = re.findall(r"(?m)^Current virtual domain:[ \t]+(\S+)[ \t]*\r?$", status)
        if not version or "%s build%s" % version[1:] != firmware or len(serial) != 1 or vdom != ["root"]:
            raise Rejected(["the FortiOS controller identity, firmware or root VDOM could not be verified"],
                           reason_codes=["enrollment_identity_unverified"])
        return version, serial[0]

    snapshot = fortios.Snapshot(text)
    addresses = dict.fromkeys((device.address, device.check_address or device.address))
    path_unverified = "enrollment_management_path_unverified"
    try:
        live_addresses = fortios.read_management_addresses(snapshot, access.query, *addresses)
    except (AccessError, Rejected):
        raise Rejected(["could not read the current FortiOS interface addresses (%s)" % fortios.QUERY_ADDRESSES],
                       reason_codes=[path_unverified]) from None
    paths = {}
    for address in addresses:
        try:
            ipaddress.IPv4Address(address)
        except ValueError:
            holder = None
        else:
            holder = fortios.management_interface(snapshot, address, live_addresses)
        if holder is None or "ssh" not in holder[1].values("allowaccess"):
            raise Rejected(["set the pinned management IPv4 addresses in Admin address and, if used,"
                            " check_address; each must belong to exactly one interface with SSH access"],
                           reason_codes=[path_unverified])
        paths[address] = holder[0]
    write_identity = identity(access.query(fortios.QUERY_CLOCK))
    if (access.credential.login == access.check_credential.login
            or write_identity != identity(access.check_query(fortios.QUERY_CLOCK))):
        raise Rejected(["distinct pinned write and check logins must see the same FortiOS controller"],
                       reason_codes=["enrollment_identity_unverified"])
    privileges.fortios_oneshot_write(access)
    evidence = [accounts.trust, access.credential.login, access.check_credential.login, write_identity, paths]
    return OneshotProof(runtime, device, accounts, firmware, evidence), paths


def _run_oneshot(runtime, device):
    from netops_admin import execute, readiness

    with runtime.store.lock(device.name), execute._target_lock(device):
        report, proof = readiness.oneshot_report(runtime, device, enrolling=True)
        if not report["ready"]:
            return {**report, "enrollment": "refused"}
        identifier = secrets.token_hex(16)
        notification = "not-required"
        if runtime.notifier is not None:
            # a configured notification channel must deliver the test notice; without one nothing is sent
            notice = {"result": "enrollment-preflight", "device": device.name, "change_id": identifier,
                      "reason": "FortiSwitch one-shot enrollment", "plan": {"op": "enroll", "table": ONESHOT_SCOPE,
                                                                           "key": device.name}}
            try:
                notification = runtime.notifier(notice)
            except Exception:
                notification = None
            if notification != "sent":
                return {**report, "enrollment": "refused", "ready": False,
                        "reason_codes": ["notification_unavailable"]}
        runtime.audit.event("administrative", device=device.name, action="oneshot_enrollment_verified",
                            reason_characters=0, change_id=identifier)
        runtime.store.save_enrollment(device.name, {
            "protocol": ONESHOT_PROTOCOL, "binding": proof(), "firmware": report["firmware"], "fp_version": 2,
            "change_id": identifier, "completed_at": audit.now_utc(),
        }, oneshot=True)
        return {**report, "enrollment": "valid", "notification": notification, "change_id": identifier}


def fabric_engine_evidence(runtime, device, writer, checker, *, enrolled=True):
    from . import fabric_engine_enrollment, fabric_engine_save

    directory = resources.files("netops_admin") / "profiles"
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
    from . import execute, fabric_engine_enrollment

    with runtime.store.lock(device.name), execute._target_lock(device):
        execute._write_preflight(runtime, device)
        with execute._fabric_engine_session(runtime, device) as (writer, checker):
            proof = fabric_engine_evidence(runtime, device, writer, checker, enrolled=False)
        runtime.audit.event("administrative", device=device.name, action="enrollment",
                            reason_characters=0)
        runtime.store.save_enrollment(device.name, {"protocol": fabric_engine_enrollment.PROTOCOL,
                                                   "binding": proof.binding})
    return {"result": "confirmed", "enrollment": "valid", "device": device.name,
            "firmware_support": proof.firmware_support()}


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
        from netops_admin import schema_runtime
        from netops_admin.schema_request import Transaction
        _lib, calibration = schema_runtime.policy(device)
        grant = calibration.objects.get("firewall address", {}).get("vdom", {})
        domains = grant.get("vdom_names", device.schema["vdoms"])
        allowed = grant.get("operations", {}).get("create", [])
        if "subnet" not in allowed or not domains:
            raise Rejected(["schema enrollment requires a calibrated address create probe"])
        changes = {"subnet": probe}
        if "comment" in allowed:
            changes["comment"] = "operator enrollment self-test"
        request = Transaction(device_name, [{"path":"firewall address","scope":domains[0],"owners":[PROBE_PREFIX+secrets.token_hex(6)],
                                           "op":"create","changes":changes}],
                              "operator enrollment self-test","operator enrollment self-test","enroll-"+secrets.token_hex(12))
        return execute._apply(runtime, device_name, request, execute.ANY_STATE, enrolling=True)
    if device.platform == "fortiadc":
        if isinstance(probe, str) and probe.startswith("certificate/"):
            from netops_admin.fortiadc import CERT_MEMBER
            key, _, replacement = probe.removeprefix("certificate/").rpartition(":")
            table, op, changes = CERT_MEMBER, "update", {"local-cert": replacement}
        else:
            table, key, changes = fortiadc_probe(probe)
            op = "create"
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


def fortiadc_probe(probe):
    """FortiADC enrollment probe POOL:MEMBER:REAL_SERVER:PORT: an unused member number of a pool, created disabled
    with a configured real server and a port that is not yet a member of that pool, and returned in the same run."""
    parts = probe.split(":") if isinstance(probe, str) else []
    if len(parts) != 4 or not all(parts):
        raise Rejected(["the FortiADC enrollment probe must be POOL:MEMBER:REAL_SERVER:PORT, for example"
                        " POOL_WEB:99:RS_WEB1:8081"])
    pool, member, real_server, port = parts
    changes = {"real-server": real_server, "pool-member-service-port": port, "status": "disable"}
    return "load-balance pool/pool_member", "%s:%s" % (pool, member), changes


def complete(runtime, device, access, record):
    from netops_admin import execute
    if record.get("result") != "reverted" or record.get("reason") != "enrollment self-test":
        return record
    # a configured notification channel must have delivered the result; without one none is owed
    if record.get("notification") != ("sent" if runtime.notifier is not None else "not-required"):
        return record
    plan = record["plan"]
    from netops_admin import schema_runtime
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
