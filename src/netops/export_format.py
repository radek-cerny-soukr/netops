"""Portable NetOps export, envelope 1 and payload schema 1.

Only the canonical header is public. The state key here is the decoded master
key, never the derived key used by a role or the base64 text from disk.
"""
from datetime import datetime, timezone
import hmac
import json
import os
import re

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import __version__
from .state import OperatorAccessError


MAGIC = b"NETOPS-EXPORT\x00\x01"
SCHEMA = 1
MAX_BYTES = 32 * 1024 * 1024
MAX_HEADER_BYTES = 4096
NONCE_BYTES = 12
TAG_BYTES = 16
KEY_INFO = b"netops-export-v1"
ID_INFO = b"netops-export-v1 key-id"
ALGORITHMS = {"format": "netops-export", "cipher": "AES-256-GCM", "kdf": "HKDF-SHA256"}
HEADER_FIELDS = ALGORITHMS.keys() | {"created", "key_id", "product_version", "roles", "salt", "schema"}
ROLES = ["auditor", "gateway", "helper"]
TIMESTAMP = "%Y-%m-%dT%H:%M:%SZ"

NOT_EXPORT = "Import refused: the input is not a NetOps export file."
UNSUPPORTED = ("Import refused: the export has schema {schema} from NetOps {product_version}; "
               "NetOps {version} imports schema 1. Import it into NetOps {product_version} or newer. "
               "Nothing was written.")
WRONG_KEY = ("Import refused: {path} is not the state key of the instance that made this export. "
             "Use the state.key from the netops-key directory of the source instance. Nothing was written.")
DAMAGED = ("Import refused: the export cannot be authenticated; the file is damaged or was modified. "
           "Copy it again and compare its SHA-256 with the value printed by the export. Nothing was written.")
TOO_LARGE = "The NetOps export exceeds the 32 MiB limit. Nothing was written."


class ExportFormatError(OperatorAccessError):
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


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _decode(raw, message):
    try:
        obj = json.loads(raw.decode("utf-8"))
        if _canonical(obj) == raw:
            return obj
    except (ValueError, RecursionError):
        pass
    raise ExportFormatError(message)


def _key_id(state_key):
    if not isinstance(state_key, bytes) or len(state_key) != 32:
        raise ExportFormatError("A decoded 32-byte state key is required.")
    return HKDF(hashes.SHA256(), length=16, salt=None, info=ID_INFO).derive(state_key).hex()


def _cipher(state_key, salt):
    # This wire format must remain independent of state_key.derive and its version prefix.
    key = HKDF(hashes.SHA256(), length=32, salt=salt, info=KEY_INFO).derive(state_key)
    return AESGCM(key)


def seal(payload: dict, state_key: bytes) -> bytes:
    check_payload(payload)
    salt = os.urandom(32)
    header = _canonical({**ALGORITHMS, "schema": SCHEMA, "product_version": __version__,
                         "created": datetime.now(timezone.utc).strftime(TIMESTAMP), "roles": payload["roles"],
                         "key_id": _key_id(state_key), "salt": salt.hex()})
    if not 1 <= len(header) <= MAX_HEADER_BYTES:
        raise ExportFormatError("Invalid NetOps export header length.")
    aad = MAGIC + len(header).to_bytes(4, "big") + header
    try:
        plaintext = _canonical(payload)
    except (ValueError, TypeError, RecursionError):
        raise ExportFormatError("Invalid NetOps export payload: expected UTF-8 JSON.") from None
    if len(plaintext) + len(aad) + NONCE_BYTES + TAG_BYTES > MAX_BYTES:
        raise ExportFormatError(TOO_LARGE)
    nonce = os.urandom(NONCE_BYTES)
    return aad + nonce + _cipher(state_key, salt).encrypt(nonce, plaintext, aad)


def _read_header(raw):
    header = _decode(raw, NOT_EXPORT)
    if (not isinstance(header, dict) or header.keys() != HEADER_FIELDS
            or any(header[k] != v for k, v in ALGORITHMS.items())
            or type(header["schema"]) is not int or header["schema"] < 1
            or header["roles"] not in (ROLES, ["admin", *ROLES])):
        raise ExportFormatError(NOT_EXPORT)
    for field, pattern in (("product_version", r"[0-9]+\.[0-9]+\.[0-9]+"), ("salt", "[0-9a-f]{64}"),
                           ("key_id", "[0-9a-f]{32}"), ("created", r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")):
        if not isinstance(header[field], str) or not re.fullmatch(pattern, header[field]):
            raise ExportFormatError(NOT_EXPORT)
    try:
        datetime.strptime(header["created"], TIMESTAMP)
        version = tuple(map(int, header["product_version"].split(".")))
    except ValueError:
        raise ExportFormatError(NOT_EXPORT) from None
    if header["schema"] != SCHEMA or version > tuple(map(int, __version__.split("."))):
        raise ExportFormatError(UNSUPPORTED.format(version=__version__, **header))
    return header


def open_export(data: bytes, state_key: bytes, *, source_key_path="the supplied file") -> tuple[dict, dict]:
    """Authenticate and decode a bounded export. The importer may supply the path for I5."""
    if len(data) > MAX_BYTES:
        raise ExportFormatError(TOO_LARGE)
    if not data.startswith(MAGIC):
        raise ExportFormatError(NOT_EXPORT)
    start = len(MAGIC) + 4
    length = int.from_bytes(data[len(MAGIC):start], "big")
    end = start + length
    if not 1 <= length <= MAX_HEADER_BYTES or len(data) < end + NONCE_BYTES + TAG_BYTES:
        raise ExportFormatError(NOT_EXPORT)
    header = _read_header(data[start:end])
    if not hmac.compare_digest(_key_id(state_key), header["key_id"]):
        raise ExportFormatError(WRONG_KEY.format(path=source_key_path))
    cipher = _cipher(state_key, bytes.fromhex(header["salt"]))
    try:
        plaintext = cipher.decrypt(data[end:end + NONCE_BYTES], data[end + NONCE_BYTES:], data[:end])
    except InvalidTag:
        raise ExportFormatError(DAMAGED) from None
    if len(plaintext) > MAX_BYTES:
        raise ExportFormatError(TOO_LARGE)
    payload = _decode(plaintext, "Invalid NetOps export payload: expected canonical UTF-8 JSON.")
    check_payload(payload)
    if header["roles"] != payload["roles"] or header["schema"] != payload["schema"]:
        raise ExportFormatError(DAMAGED)
    return header, payload
