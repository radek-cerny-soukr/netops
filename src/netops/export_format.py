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

from netops_core.transfer_export import ExportFormatError, ROLES, SCHEMA, check_payload

from . import __version__


MAGIC = b"NETOPS-EXPORT\x00\x01"
MAX_BYTES = 32 * 1024 * 1024
MAX_HEADER_BYTES = 4096
NONCE_BYTES = 12
TAG_BYTES = 16
KEY_INFO = b"netops-export-v1"
ID_INFO = b"netops-export-v1 key-id"
ALGORITHMS = {"format": "netops-export", "cipher": "AES-256-GCM", "kdf": "HKDF-SHA256"}
HEADER_FIELDS = ALGORITHMS.keys() | {"created", "key_id", "product_version", "roles", "salt", "schema"}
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
