"""Fortinet readiness and enrollment decisions on observations supplied by Admin."""
from __future__ import annotations

import ipaddress
import re

from netops_core.api import ACTION_UNSUPPORTED, ADMIN_CONFIGURATION_INVALID, Rejected, VALUE_INVALID
from netops_core.host import AdminAccess
from netops_core.readiness import OneshotProof

from ..adapter import exec_fortios
from . import fortiadc, fortios, fortios_lease, fortios_tables, fortios_write_scope
from .normalize import FORTIOS_ONESHOT_TABLES
from .schema_request import Transaction

ONESHOT_PROTOCOL = "netops-fortios-oneshot-enrollment/1"
ONESHOT_SCOPE = "fortiswitch-oneshot"
PROBE_PREFIX = "netops-enroll-"
IDENTITY_PROBES = {"fortios": ("firewall address", "all"), "fortiadc": ("system status", "hostname")}


def _operations(platform, firmware, profiles, *, lab_measurement=False) -> dict:
    """Describe the selected profiles, including operations without a verified inverse."""
    tables = {}
    for table, profile in profiles:
        operations = profile.action or " ".join(profile.ops)
        registered = fortios_tables.hooks(table) if platform == "fortios" else None
        refused_ops = []
        if registered is not None and fortios.webhook_firmware(firmware):
            # on 8.0.1+ a registered table offers only the operations verified with their opposite
            allowed = fortios_tables.allowed_operations(registered, profile.ops)
            refused_ops = [op for op in profile.ops if op not in allowed]
            operations = " ".join(allowed) or operations
        if (platform == profile.platform == "fortios" and profile.action in exec_fortios.TABLES
                and exec_fortios.TABLES[profile.action] == profile.table):
            tables[table] = "%s (one-shot, without a safeguard)" % operations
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
    return tables


def _clear_versions(platform) -> dict:
    if platform == "fortios":
        return {"clear " + fortios_lease.TABLE: fortios_lease.FIRMWARE}
    return {"clear": fortiadc.CLEAR_FIRMWARE} if platform == "fortiadc" else {}


def skipped_checks(write_check, remaining):
    """A lost audit session affects the audit check as well as the snapshot."""
    for name in remaining:
        if name == "audit policy" and "fortiadc_audit_unreadable" in write_check.get("reason_codes", ()):
            yield {**write_check, "check": name}
        else:
            yield {"check": name, "status": "skipped", "detail": "an earlier check failed"}


def _prechecks(role):
    """Describe the role returned by fortiadc.require_ha_write."""
    return "standalone" if role == "standalone" else "primary with a synchronized secondary"


def _result(device, firmware, operations, versions):
    operations, versions = dict(operations), dict(versions)
    if getattr(device, "vdom", None) is not None:
        operations = {table: value for table, value in operations.items() if fortios_write_scope.allows(table)}
        if fortios.webhook_firmware(firmware):
            operations = dict.fromkeys(operations, "refused: " + fortios.NO_REST_INVERSE)
        versions = {table: fortios_write_scope.firmware_support(firmware) for table in operations}
    if device.platform == "fortiadc" and not getattr(device, "fortiadc_https_sha256", None):
        operations.pop(fortiadc.CERT_MEMBER, None)
        versions.pop(fortiadc.CERT_MEMBER, None)
    return operations, versions


def require_oneshot(device):
    if device.platform != "fortios" or device.schema is not None:
        raise Rejected(["one-shot enrollment is available for the FortiOS profile workflow"],
                       reason_codes=[ACTION_UNSUPPORTED])


def oneshot_report(result):
    scoped = dict(result, scope=ONESHOT_SCOPE)
    for field in ("operations", "firmware_support"):
        scoped[field] = {table: value for table, value in result[field].items() if table in FORTIOS_ONESHOT_TABLES}
    return scoped


def binding(manifest, *, legacy_fortios=False):
    """Return the bound profile hashes and extra fields of a FortiOS fingerprint."""
    if legacy_fortios:
        return {k: v for k, v in manifest.items() if k != "fortios-admin-trusthost.json"}, {}
    return dict(manifest), {"fp_version": 2}


def _matched(device, certificate, legacy_binding):
    """Called only for unversioned fingerprints after a successful baseline match."""
    if (device.management_sources is None and device.rescue_admin is None
            and certificate.get("binding") == legacy_binding):
        return True
    return None


def management_read_refusal():
    return Rejected(["could not read the current FortiOS interface addresses (%s)" % fortios.QUERY_ADDRESSES],
                    reason_codes=["enrollment_management_path_unverified"])


def management_paths(snapshot, addresses, live_addresses):
    path_unverified = "enrollment_management_path_unverified"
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
    return paths


def identity(status, firmware, *, access: AdminAccess):
    version = access.fortios_version_record(status)
    serial = re.findall(r"(?m)^Serial-Number:[ \t]+([A-Z0-9]{12,17})[ \t]*\r?$", status)
    vdom = re.findall(r"(?m)^Current virtual domain:[ \t]+(\S+)[ \t]*\r?$", status)
    if not version or "%s build%s" % version[1:] != firmware or len(serial) != 1 or vdom != ["root"]:
        raise Rejected(["the FortiOS controller identity, firmware or root VDOM could not be verified"],
                       reason_codes=["enrollment_identity_unverified"])
    return version, serial[0]


def verify_oneshot(login, check_login, write_identity, check_identity):
    if login == check_login or write_identity != check_identity:
        raise Rejected(["distinct pinned write and check logins must see the same FortiOS controller"],
                       reason_codes=["enrollment_identity_unverified"])


def oneshot_proof(binding, trust, login, check_login, write_identity, paths):
    return OneshotProof(ONESHOT_PROTOCOL, binding, [trust, login, check_login, write_identity, paths])


def oneshot_notice(name, identifier):
    return {"result": "enrollment-preflight", "device": name, "change_id": identifier,
            "reason": "FortiSwitch one-shot enrollment",
            "plan": {"op": "enroll", "table": ONESHOT_SCOPE, "key": name}}


def oneshot_certificate(binding, firmware, identifier, completed_at):
    return {"protocol": ONESHOT_PROTOCOL, "binding": binding, "firmware": firmware, "fp_version": 2,
            "change_id": identifier, "completed_at": completed_at}


def _run_oneshot(report, identifier=None, *, notification_required=False, notification=None):
    """Build the response after the role handles notification and persistence."""
    if not report["ready"]:
        return {**report, "enrollment": "refused"}
    if not notification_required:
        notification = "not-required"
    elif notification != "sent":
        return {**report, "enrollment": "refused", "ready": False, "reason_codes": ["notification_unavailable"]}
    return {**report, "enrollment": "valid", "notification": notification, "change_id": identifier}


def schema_probe(device, calibration, probe, owner_suffix, request_suffix):
    grant = calibration.objects.get("firewall address", {}).get("vdom", {})
    domains = grant.get("vdom_names", device.schema["vdoms"])
    allowed = grant.get("operations", {}).get("create", [])
    if "subnet" not in allowed or not domains:
        raise Rejected(["schema enrollment requires a calibrated address create probe"],
                       reason_codes=[ADMIN_CONFIGURATION_INVALID])
    changes = {"subnet": probe}
    if "comment" in allowed:
        changes["comment"] = "operator enrollment self-test"
    reason = "operator enrollment self-test"
    operation = {"path": "firewall address", "scope": domains[0], "owners": [PROBE_PREFIX + owner_suffix],
                 "op": "create", "changes": changes}
    return Transaction(device.name, [operation], reason, reason, "enroll-" + request_suffix)


def run(platform, probe, *, key=None):
    """Table, operation, key and changes for a profile enrollment probe."""
    if platform == "fortios":
        return "firewall address", "create", key, {"subnet": probe}
    if platform == "fortiadc":
        if isinstance(probe, str) and probe.startswith("certificate/"):
            key, _, replacement = probe.removeprefix("certificate/").rpartition(":")
            return fortiadc.CERT_MEMBER, "update", key, {"local-cert": replacement}
        table, key, changes = fortiadc_probe(probe)
        return table, "create", key, changes
    raise ValueError(platform)


def fortiadc_probe(probe):
    """FortiADC enrollment probe POOL:MEMBER:REAL_SERVER:PORT: an unused member number of a pool, created disabled
    with a configured real server and a port that is not yet a member of that pool, and returned in the same run."""
    parts = probe.split(":") if isinstance(probe, str) else []
    if len(parts) != 4 or not all(parts):
        raise Rejected(["the FortiADC enrollment probe must be POOL:MEMBER:REAL_SERVER:PORT, for example"
                        " POOL_WEB:99:RS_WEB1:8081"], reason_codes=[VALUE_INVALID])
    pool, member, real_server, port = parts
    changes = {"real-server": real_server, "pool-member-service-port": port, "status": "disable"}
    return "load-balance pool/pool_member", "%s:%s" % (pool, member), changes
