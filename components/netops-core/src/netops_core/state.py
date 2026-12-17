"""Shared state schema and storage. The host supplies ownership and certificate validation."""
import json
import re

from . import __version__
from .validation import unprintable_character
from .files import read_private, write_private

INITIALIZE_HINT = "NetOps is not initialized; run docker compose run --rm netops init first"
_TRANSFER_TEMPLATE = (
    "Stop NetOps {source} after resolving all pending changes, safeguards and blocks. "
    "Using NetOps image {source}, run netops export --check, then netops export. Transfer the source state.key separately and "
    "import into an empty NetOps {target} instance with its own key before first start. Re-enroll Admin devices. "
    "Keep the original volume for audit and journal retention. See docs/transfer.md."
)


class StateCompatibilityError(ValueError):
    pass


class OperatorAccessError(ValueError):
    pass


def require_initialized(directory):
    try:
        (directory / "gateway" / "config.json").lstat()
    except FileNotFoundError:
        raise StateCompatibilityError(INITIALIZE_HINT) from None


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate state setting")
        result[key] = value
    return result


def _constant(value):
    raise ValueError("Nonfinite state setting")


def check_state_version(settings):
    if not isinstance(settings, dict) or type(settings.get("version")) is not int or settings["version"] != 1:
        raise StateCompatibilityError("Unsupported state schema; use the matching NetOps release and its verified recovery procedure")
    version = settings.get("product_version")
    if version != __version__:
        # Plan §1024-transfer-version will derive the source and target from TRANSFER_VERSION.
        source = "1.0.23" if __version__ == "1.0.24" else "1.0.22"
        if version == source:
            hint = f"NetOps {source} volumes must be transferred by export. "
        elif source == "1.0.23" and isinstance(version, str) and re.fullmatch(r"1\.0\.(?:[0-9]|1[0-9]|2[0-2])", version):
            hint = "Older volumes must be transferred by export. Follow the NetOps 1.0.23 transfer instructions first. "
        elif version == "1.0.21":
            hint = "For NetOps 1.0.21, use a restored copy with NetOps 1.0.22. "
        elif isinstance(version, str) and re.fullmatch(r"1\.0\.(?:[0-9]|1[0-9]|20)", version):
            hint = "For 1.0.20 or earlier, configure a clean installation of NetOps 1.0.22 from the original inputs. "
        else:
            raise StateCompatibilityError("State belongs to another product version. Use the matching release.")
        raise StateCompatibilityError("State belongs to another product version. " + hint +
                                      _TRANSFER_TEMPLATE.format(source=source, target=__version__))
    return settings


def validate_syslog_host(host, names):
    if not isinstance(host, str) or not host:
        raise ValueError("Syslog host must be a non-empty string")
    problem = unprintable_character(host)
    if problem is not None:
        raise ValueError("Syslog host must not contain " + problem)
    try:
        names(host)
    except ValueError:
        raise ValueError("Syslog host must be a valid DNS name or IP address") from None


def read_state_settings(directory, *, owner, names):
    try:
        raw = read_private(directory / "gateway" / "config.json", owner=owner)
        settings = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
    except FileNotFoundError:
        raise StateCompatibilityError(INITIALIZE_HINT) from None
    except (OSError, ValueError, RecursionError):
        raise StateCompatibilityError("Initialized private state cannot be read safely; initialize a new instance or use the matching release to inspect existing state") from None
    check_state_version(settings)
    audit = settings.get("audit")
    if isinstance(audit, dict) and audit.get("mode") == "syslog":
        try:
            validate_syslog_host(audit.get("host"), names)
        except ValueError as error:
            raise StateCompatibilityError("Invalid audit.host in initialized private state: " + str(error)) from None
    return settings


RECORD = "state-key.json"
RECORD_FORMAT = "netops-state-key/1"


class StateKeyError(OperatorAccessError):
    pass


def read_key_record(directory, *, owner):
    try:
        raw = read_private(directory / "gateway" / RECORD, 4096, owner)
    except FileNotFoundError:
        return None
    document = json.loads(raw)
    if (not isinstance(document, dict) or document.get("format") != RECORD_FORMAT
            or not isinstance(document.get("identifier"), str)):
        raise StateKeyError("Invalid state key record gateway/" + RECORD + "; inspect the state before retrying")
    return document["identifier"]


def write_key_record(directory, identifier, *, owner):
    raw = json.dumps({"format": RECORD_FORMAT, "identifier": identifier}).encode()
    write_private(directory / "gateway" / RECORD, raw, owner)
