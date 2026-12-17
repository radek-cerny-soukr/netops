"""Schema 1 payload and offline export checks. The host owns locking, UIDs and encryption."""
import re
from typing import Protocol


SCHEMA = 1
ROLES = ["auditor", "gateway", "helper"]


class ExportRefused(ValueError):
    """An operator-visible refusal, without private state."""


class ExportFormatError(ExportRefused):
    """Safe for operator output. Never include a payload value or an untrusted field name."""


def _require(condition, section):
    if not condition:
        raise ExportFormatError(f"Invalid NetOps export payload: check {section} against schema 1.")


def _fields(obj, section, required, optional=()):
    _require(isinstance(obj, dict) and set(required) <= obj.keys() <= set(required).union(optional), section)


def _mapping(obj, section):
    _require(isinstance(obj, dict) and all(isinstance(name, str) for name in obj), section)
    return obj


def _vault(vault):
    _fields(vault, "vault", ("version", "credentials"))
    _require(vault["version"] == 2, "vault.version")
    for item in _mapping(vault["credentials"], "vault.credentials").values():
        _fields(item, "vault credential", ("kind", "value"), ("login", "priv_value", "auth_protocol", "priv_protocol"))


def _inventory(inventory):
    _fields(inventory, "inventory", ("version", "devices"))
    _require(inventory["version"] == 2 and isinstance(inventory["devices"], list), "inventory")
    for device in inventory["devices"]:
        _fields(device, "inventory device", ("name", "platform", "address", "port", "role", "credential",
                                            "host_key_fingerprint", "legacy_ssh", "auditor", "helper"), ("host_key",))


def _ca(ca):
    _fields(ca, "gateway.ca", ("certificate_pem", "key_pem"))
    _require(all(isinstance(value, str) for value in ca.values()), "gateway.ca")


def _gateway(gateway, admin):
    _fields(gateway, "gateway", ("settings", "ca", "tokens", "auditor_delegation"), ("retired_cas", "syslog_ca_pem"))
    settings = gateway["settings"]
    _fields(settings, "gateway.settings", ("server_name", "external_port", "admin_enabled", "audit"))
    _require(settings["admin_enabled"] is admin and isinstance(settings["server_name"], str)
             and type(settings["external_port"]) is int, "gateway.settings")
    audit = settings["audit"]
    _fields(audit, "gateway.settings.audit", ("mode", "budget_bytes", "segment_bytes", "retention_seconds"),
            ("host", "port", "ca_file"))
    _require(audit["mode"] in ("local", "syslog") and
             (audit["mode"] != "syslog" or {"host", "port"} <= audit.keys()), "gateway.settings.audit")
    _require(("ca_file" in audit) == ("syslog_ca_pem" in gateway), "gateway.syslog_ca_pem")
    if "ca_file" in audit:
        _require(audit["mode"] == "syslog" and isinstance(gateway["syslog_ca_pem"], str), "gateway.syslog_ca_pem")
    _ca(gateway["ca"])
    for name, ca in _mapping(gateway.get("retired_cas", {}), "gateway.retired_cas").items():
        _require(re.fullmatch(r"retired-ca-[0-9]+", name), "gateway.retired_cas")
        _ca(ca)
    tokens = gateway["tokens"]
    _fields(tokens, "gateway.tokens", ("owner", "read"))
    _require(isinstance(tokens["owner"], str) and isinstance(tokens["read"], (str, type(None))), "gateway.tokens")
    for digest, grant in _mapping(gateway["auditor_delegation"], "gateway.auditor_delegation").items():
        _require(re.fullmatch("[0-9a-f]{64}", digest), "gateway.auditor_delegation")
        _fields(grant, "Auditor grant", ("caller", "profile", "collect"))


def _auditor_profile(profile, *, delegated=False):
    # init creates neither file until the first configure with an inventory.
    if delegated or profile["inventory"] is not None or profile["vault"] is not None:
        _inventory(profile["inventory"])
        _vault(profile["vault"])
    # SQLite baseline entries never expire. Schema 1 suppressions have a separate expiry.
    baseline = profile.get("baseline", [])
    _require(isinstance(baseline, list), "auditor.baseline")
    for row in baseline:
        _fields(row, "Auditor baseline", ("tenant", "device", "fingerprint", "rule_id", "object_key",
                                          "accepted_at", "accepted_by", "note"))
    items = profile["suppressions"]
    _require(isinstance(items, list), "auditor.suppressions")
    for item in items:
        _fields(item, "Auditor suppression", ("fingerprint", "rule_id", "rule_version", "device", "object_key",
                                              "reason", "author", "created", "expires"))


def _admin(section):
    _fields(section, "admin", ("config", "vault", "notification"))
    _vault(section["vault"])
    _require(isinstance(section["notification"], (str, type(None))), "admin.notification")
    config = section["config"]
    _fields(config, "admin.config", ("version", "devices"),
            ("export_status_file", "export_status_require_audit_file", "notify", "limits", "mcp_undo", "lab_measurement"))
    _require(type(config["version"]) is int and config["version"] == 1, "admin.config.version")
    # Freeze the portable fields here so a new local state field never travels implicitly.
    for device in _mapping(config["devices"], "admin.config.devices").values():
        _fields(device, "Admin device", ("platform", "address", "host_key_fingerprint", "credential", "check_credential"),
                ("vdom", "port", "vault", "firmware", "safeguard_seconds", "confirm_margin_seconds",
                 "protected", "legacy_ssh", "accounts", "check_address", "audit_policy", "schema", "opt_in",
                 "wlans", "host_key", "fortiadc_https_port", "fortiadc_https_sha256", "fortiadc_maintenance",
                 "management_sources", "rescue_admin", "reauth_readback_seconds", "isolated_diagnostic_ports",
                 "junos_managed_login_users", "managed_accounts", "junos_reboot_return_seconds", "fortios_maintenance",
                 "eos_boot_wait_seconds", "fabric_engine_isolated"))


def check_payload(payload) -> None:
    """Check the closed transfer structure. Role loaders validate the settings on import."""
    _require(isinstance(payload, dict) and type(payload.get("schema")) is int and payload["schema"] == SCHEMA, "schema")
    admin = "admin" in payload
    roles = ["admin", *ROLES] if admin else ROLES
    _fields(payload, "top-level fields", ("schema", "roles", *roles))
    _require(payload["roles"] == roles, "roles")
    _gateway(payload["gateway"], admin)

    helper = payload["helper"]
    _fields(helper, "helper", ("inventory", "vault", "files"))
    _inventory(helper["inventory"])
    _vault(helper["vault"])
    # configure helper writes only inventory and vault in schema 1.
    _require(helper["files"] == {}, "helper.files")

    auditor = payload["auditor"]
    profile_fields = ("inventory", "vault", "suppressions")
    _fields(auditor, "auditor", ("tenant", "catalog", "delegated", *profile_fields), ("baseline",))
    _require(isinstance(auditor["tenant"], str) and isinstance(auditor["catalog"], str), "auditor")
    _auditor_profile(auditor)
    for name, profile in _mapping(auditor["delegated"], "auditor.delegated").items():
        _require(re.fullmatch("[a-z][a-z0-9_-]{0,63}", name), "auditor.delegated")
        _fields(profile, "delegated profile", profile_fields, ("baseline",))
        _auditor_profile(profile, delegated=True)

    if admin:
        _admin(payload["admin"])


PROBLEMS = {
    "unfinished": ("Export refused: an Admin change is not finished on {device} (operation {operation}). "
                   "Finish it or resolve it with the Admin recover command, then export again. Nothing was written."),
    "armed": ("Export refused: a safeguard is armed on {device} (operation {operation}). "
              "Wait until the change is confirmed or reverted, or resolve it with the Admin recover command, "
              "then export again. Nothing was written."),
    "blocked": ("Export refused: Admin device {device} is blocked ({reason}). Resolve it with the Admin recover "
                "or unblock command, then export again. A block is not exported, so the new instance would not "
                "know about it. Nothing was written."),
}


class RoleReader(Protocol):
    """Read one section under its own UID. Admin always inspects the journal."""

    def __call__(self, role: str, *, enabled: bool = True) -> dict | tuple | list: ...


def collect_payload(read_role: RoleReader) -> tuple[dict, int]:
    """Assemble sections under the host lock. Return the confirmed change count too."""
    gateway = read_role("gateway")
    enabled = gateway["settings"]["admin_enabled"]
    admin, problems, confirmed = read_role("admin", enabled=enabled)
    if problems:
        raise ExportRefused("\n".join(PROBLEMS[item["kind"]].format(**item) for item in problems))
    data = {"gateway": gateway, "helper": read_role("helper"), "auditor": read_role("auditor")}
    if enabled:
        data["admin"] = admin
    if not all(grant["profile"] in data["auditor"]["delegated"] for grant in gateway["auditor_delegation"].values()):
        raise ExportRefused("Export refused: missing delegated Auditor profile. Nothing was written.")
    return {"schema": SCHEMA, "roles": sorted(data), **data}, confirmed


def build_payload(locked, read_role: RoleReader) -> dict:
    with locked():
        payload, _ = collect_payload(read_role)
        check_payload(payload)
        return payload


def check_ready(locked, read_role: RoleReader, *, operator_errors=()) -> list[str]:
    """Only host errors explicitly marked safe for the operator may cross this boundary."""
    try:
        build_payload(locked, read_role)
    except (ExportRefused, *operator_errors) as error:
        return str(error).splitlines()
    return []
