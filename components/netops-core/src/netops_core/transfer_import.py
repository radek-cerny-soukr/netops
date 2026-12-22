"""Schema 1 import shared by the host and role adapters.

The host holds the initialization lock, checks the empty volume and runs
each stage under its role UID. Only the host handles keys and certificates.
"""
from contextlib import ExitStack, suppress
from dataclasses import dataclass
import json
import re

from . import __version__, transfer_export

# A device or delegated profile name that may appear in a refusal. Fall back to its position.
_RECORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")


@dataclass
class ImportReport:
    pending: list[tuple[str, str]]


class ImportRefused(ValueError):
    """A public preflight error suitable for the operator."""


class RoleRefused(ValueError):
    """A public staging diagnostic, unlike arbitrary errors from role writers."""


def _invalid(role, message):
    return ImportRefused(f"Import refused: {role}: {message}. Nothing was written.")


def _record_name(name, index):
    return name if isinstance(name, str) and _RECORD.fullmatch(name) else f"#{index + 1}"


def _record(name, index):
    return "device " + _record_name(name, index)


def platform_fields(payload):
    """(role, record, field, holder, key) of every platform ID value of a schema-checked payload.

    Helper and Auditor inventory targets (the Auditor delegated profiles too), the Auditor catalogue and the Admin
    devices (their platform also selects the enrollment command). Profile names, rule IDs and every other value are
    not platform IDs and are never mapped."""
    inventory = payload["helper"]["inventory"]
    if inventory is None:
        raise _invalid("helper", "settings: inventory is required")
    for index, device in enumerate(inventory["devices"]):
        yield "helper", _record(device.get("name"), index), "inventory.devices[].platform", device, "platform"
    auditor = payload["auditor"]
    yield "auditor", "settings", "catalog", auditor, "catalog"
    profiles = [("", auditor)]
    for index, (name, profile) in enumerate(auditor["delegated"].items()):
        profiles.append((f"delegated.{_record_name(name, index)}.", profile))
    for prefix, profile in profiles:
        for index, device in enumerate((profile["inventory"] or {}).get("devices", [])):
            yield ("auditor", _record(device.get("name"), index), prefix + "inventory.devices[].platform",
                   device, "platform")
    if "admin" in payload:
        for index, (name, device) in enumerate(payload["admin"]["config"]["devices"].items()):
            yield "admin", _record(name, index), "config.devices[].platform", device, "platform"


def map_platforms(payload, platform_ids):
    """Map every platform ID of a schema-checked payload to its canonical ID, in place.

    platform_ids maps "helper", "auditor", "auditor.catalog" and "admin" to the role function that returns the
    canonical ID of a value from the one platforms table, or None outside it. One value outside the table refuses
    the whole import before anything is written; the refusal names the role, the record and the field only."""
    mapped = []
    for role, record, field, holder, key in platform_fields(payload):
        canonical = platform_ids["auditor.catalog" if field == "catalog" else role](holder.get(key))
        if canonical is None:
            raise _invalid(role, f"{record}: {field} is not a platform ID or an alias of one")
        mapped.append((holder, key, canonical))
    for holder, key, canonical in mapped:
        holder[key] = canonical


def check_gateway(payload, *, validate_name, audit_limits, validate_limits, validate_syslog_host,
                  check_syslog_ca, check_ca, delegation):
    """Check a schema-validated export. The syslog CA validator raises ValueError on invalid input."""
    gateway = payload["gateway"]
    settings = gateway["settings"]
    audit = settings["audit"]
    name = settings["server_name"]
    try:
        validate_name(name)
        if (type(settings["external_port"]) is not int or type(settings["admin_enabled"]) is not bool
                or settings["admin_enabled"] != ("admin" in payload) or audit["mode"] not in ("local", "syslog")):
            raise ValueError
        budget, _, _ = audit_limits(audit)
        validate_limits(settings["external_port"], budget, audit.get("port", 6514))
        if audit["mode"] == "syslog":
            validate_syslog_host(audit["host"])
        if "ca_file" in audit and not gateway.get("syslog_ca_pem"):
            raise ValueError
        if gateway.get("syslog_ca_pem") is not None:
            check_syslog_ca(gateway["syslog_ca_pem"])
    except (ValueError, TypeError, KeyError, AttributeError):
        raise _invalid("gateway", "Invalid server name, port, Admin or audit settings") from None
    check_ca(gateway["ca"], name)
    for retired, pair in gateway.get("retired_cas", {}).items():
        if not re.fullmatch(r"retired-ca-[0-9]+", retired):
            raise _invalid("gateway", "Invalid retired CA name")
        check_ca(pair)

    profiles = payload["auditor"]["delegated"]
    grants = gateway["auditor_delegation"] or {}
    try:
        if any(not delegation.NAME.fullmatch(profile) for profile in profiles):
            raise ValueError
        for digest, entry in grants.items():
            if not delegation.DIGEST.fullmatch(digest) or delegation.Grant(**entry).profile not in profiles:
                raise ValueError
    except (ValueError, TypeError):
        raise _invalid("gateway", "Invalid Auditor delegation profiles or grants") from None
    seen = set(grants)
    for scope in ("owner", "read"):
        value = gateway["tokens"][scope]
        if scope == "read" and value is None:
            continue
        if not isinstance(value, str) or not delegation.TOKEN.fullmatch(value):
            raise _invalid("gateway", "Invalid " + scope + " token")
        digest = delegation.digest(value.encode("ascii"))
        if digest in seen:
            raise _invalid("gateway", "Access tokens must be distinct")
        seen.add(digest)


def pending(config):
    return [(name, device.platform) for name, device in sorted(config.devices.items())]


def restore_admin(data, *, save_empty, save_role):
    """The host binds the staging directory and target paths to both writers."""
    config = data["config"]
    # init creates an unconfigured Admin. configure requires at least one device.
    if (config == {"version": 1, "devices": {}} and data["vault"] == {"version": 2, "credentials": {}}
            and data["notification"] is None):
        save_empty(data["vault"])
        return []
    document = {"config": config, "vault": data["vault"]}
    notification = data["notification"]
    if notification is not None:
        if not isinstance(notification, str) or not notification.startswith("NTFY_TOPIC="):
            raise RoleRefused("Invalid Admin notification")
        document["notification_topic"] = notification.removeprefix("NTFY_TOPIC=").removesuffix("\n")
    elif isinstance(config, dict) and config.get("notify") is not None:
        raise RoleRefused("Missing Admin notification")
    return pending(save_role(document))


def restore_helper(data, *, save_role, write_pseudonym_root):
    if data.get("files"):
        raise RoleRefused("Unexpected Helper files")
    save_role({key: data[key] for key in ("inventory", "vault")})
    write_pseudonym_root()


def restore_auditor(directory, data, *, save_auditor, profile_dir, prepare_profiles, restore_profile):
    settings = {name: data[name] for name in ("tenant", "catalog")}
    if data.get("inventory") is not None or data.get("vault") is not None:
        settings.update(inventory=data["inventory"], vault=data["vault"])
    save_auditor(settings, directory)
    profiles = data["delegated"]
    delegated = directory / profile_dir
    if profiles:
        try:
            prepare_profiles(delegated, profiles)
        except OSError:
            raise
        except Exception:
            raise RoleRefused("Invalid Auditor delegation profile, inventory or vault") from None
    try:
        restore_profile(directory, data, settings["tenant"])
        for name, profile in profiles.items():
            restore_profile(delegated / name, profile, settings["tenant"])
    except ValueError as error:
        raise RoleRefused(str(error)) from None


def restore_baseline(store, baseline, *, check_text, check_moment, store_error):
    """Import accepted findings into an open Auditor store without source runs."""
    fields = {"tenant", "device", "fingerprint", "rule_id", "object_key", "accepted_at", "accepted_by", "note"}
    for index, row in enumerate(baseline):
        try:
            if not isinstance(row, dict) or set(row) - {"run_id"} != fields:
                raise ValueError
            for field in ("tenant", "device", "rule_id", "accepted_by", "note"):
                check_text(field, row[field])
            if not isinstance(row["object_key"], str) or not re.fullmatch("[0-9a-f]{64}", row["fingerprint"]):
                raise ValueError
            check_moment(row["accepted_at"], "accepted_at")
            store.import_baseline(row)
        except (TypeError, ValueError, store_error):
            raise ValueError(f"Invalid baseline[{index}]") from None


def restore_profile(directory, profile, tenant, *, restore, write_private, suppressions):
    restore(directory / "store.sqlite", profile.get("baseline", []))
    if profile["suppressions"]:
        path = directory / suppressions.IMPORTED_FILE
        document = {"version": suppressions.FILE_VERSION, "tenant": tenant, "suppressions": profile["suppressions"]}
        write_private(path, json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode())
        try:
            suppressions.load(path, tenant)
        except suppressions.SuppressionError:
            raise ValueError("Invalid Auditor suppressions") from None


def apply_payload(payload, *, check_payload, validate_gateway, target, platform_ids, check=False):
    """Run under the host lock on an empty target.

    Every platform ID is mapped to its canonical ID (map_platforms) before the first write.
    Host operations register cleanup on the supplied ExitStack before each
    write. stage returns (staging directory, role result). commit syncs the
    volume and writes gateway/config.json last, without replacing it.
    """
    try:
        check_payload(payload)
    except transfer_export.ExportFormatError as error:
        # Schema 1 requires platform keys. Recover the record for a missing key
        # without mapping unvalidated data. Other malformed shapes keep the schema error.
        with suppress(KeyError, TypeError, AttributeError):
            for role, record, field, holder, key in platform_fields(payload):
                if key == "platform" and key not in holder:
                    raise _invalid(role, f"{record}: {field} is required") from None
        raise ImportRefused(f"Import refused: {error} Nothing was written.") from None
    try:
        validate_gateway(payload)
    except (KeyError, TypeError, AttributeError):
        raise _invalid("gateway", "Invalid export settings") from None
    map_platforms(payload, platform_ids)
    if check:
        return ImportReport([])

    gateway = payload["gateway"]
    settings = dict(gateway["settings"], version=1, product_version=__version__)
    if gateway.get("syslog_ca_pem") is not None:
        settings["audit"] = dict(settings["audit"], ca_file=str(target.state / "gateway/syslog-ca.pem"))
    with ExitStack() as rollback:
        target.prepare(rollback)
        report = ImportReport([])
        stages = []
        for role in ("gateway", "helper", "auditor", "admin"):
            if role == "admin" and role not in payload:
                continue
            stage, result = target.stage(role, payload[role], rollback)
            stages.append(stage)
            if role == "admin":
                report.pending = [tuple(entry) for entry in result]

        for stage in stages:
            target.publish(stage, rollback)
        grants = gateway["auditor_delegation"]
        if grants:
            target.publish_grants(json.dumps(grants).encode(), rollback)
        target.commit(settings, rollback)
        rollback.pop_all()
        return report


def _changed_profiles(header, payload, changed_profiles):
    """The Admin profiles whose fingerprint changed since the source release (name, OS, bound devices)."""
    if "admin" not in payload:
        return
    devices = [device["platform"] for device in payload["admin"]["config"]["devices"].values()]
    changed = changed_profiles(header["product_version"], devices)
    if changed:
        print(f"Admin: {len(changed)} profiles changed their fingerprint since NetOps {header['product_version']}. "
              "An enrollment that binds one of them is not valid; Admin refuses changes on such a device until it "
              "is enrolled again by hand:")
        for name, system, count in changed:
            print(f"  {name} ({system}): {count} {'device' if count == 1 else 'devices'}")


def summary(header, payload, report, digest, *, check, enrollment_option, key_path, changed_profiles):

    gateway, helper, auditor = (payload[role] for role in ("gateway", "helper", "auditor"))
    settings = gateway["settings"]
    action = "Checked" if check else "Imported"
    print(f"{action} NetOps export: schema {header['schema']}, NetOps {header['product_version']}, "
          f"created {header['created']}, SHA-256 {digest}")
    print(f"Gateway: server name {settings['server_name']}, port {settings['external_port']}", end="")
    if check:
        print()
    else:
        tokens = "owner token and read token" if gateway["tokens"]["read"] is not None else "owner token"
        print(f"; CA, {tokens} imported (MCP clients keep their settings); server certificate issued again.")
    print(f"Helper: {len(helper['inventory']['devices'])} devices, {len(helper['vault']['credentials'])} credentials."
          + ("" if check else " Verify Helper reads after start."))
    count = len((auditor.get("inventory") or {}).get("devices", []))
    print(f"Auditor: {count} devices, {len(auditor['suppressions'])} suppressed findings, "
          f"{len(auditor['delegated'])} delegated profiles."
          + ("" if check else " Findings history was not imported; collect again."))
    if check:
        if "admin" in payload:
            print(f"Admin: {len(payload['admin']['config']['devices'])} devices will need enrollment.")
        _changed_profiles(header, payload, changed_profiles)
        print("Preflight only. Role configuration will be validated during import. Nothing was written.")
        return
    if report.pending:
        print(f"Admin: {len(report.pending)} devices wait for enrollment; changes are refused until a device is enrolled:")
        for name, platform in report.pending:
            print(f"  {name} ({platform}): netops admin enroll --device {name} {enrollment_option(platform)}")
    elif "admin" in payload:
        print("Admin: no devices configured.")
    _changed_profiles(header, payload, changed_profiles)
    print(f"State key: {key_path()} (netops-key/state.key beside compose.yaml). "
          "Back up the key directory separately.")
    print("Not imported: gateway audit, Admin journal (operations.jsonl, changes), configuration snapshots, "
          "findings history. Keep the old state volume for as long as you keep these records.")
