import json
import re

from netops_core.validation import unprintable_character

from . import __version__
from .files import STATE, UIDS, read_private

INITIALIZE_HINT = "NetOps is not initialized; run docker compose run --rm netops init first"
TRANSFER_HINT = (
    "Stop NetOps 1.0.22 after resolving all pending changes, safeguards and blocks. "
    "Using NetOps image 1.0.22, run netops export --check, then netops export. Transfer the source state.key separately and "
    f"import into an empty NetOps {__version__} instance with its own key before first start. Re-enroll Admin devices. "
    "Keep the original volume for audit and journal retention. See docs/transfer.md."
)

class StateCompatibilityError(ValueError):
    pass

class OperatorAccessError(ValueError):
    pass

def require_initialized(directory=None):
    directory = STATE if directory is None else directory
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
        if version == "1.0.21":
            hint = "For NetOps 1.0.21, use a restored copy with NetOps 1.0.22. "
        elif version == "1.0.22":
            hint = "NetOps 1.0.22 volumes must be transferred by export. "
        elif isinstance(version, str) and re.fullmatch(r"1\.0\.(?:[0-9]|1[0-9]|20)", version):
            hint = "For 1.0.20 or earlier, configure a clean installation of NetOps 1.0.22 from the original inputs. "
        else:
            raise StateCompatibilityError("State belongs to another product version. Use the matching release.")
        raise StateCompatibilityError("State belongs to another product version. " + hint + TRANSFER_HINT)
    return settings

def validate_syslog_host(host):
    if not isinstance(host, str) or not host:
        raise ValueError("Syslog host must be a non-empty string")
    problem = unprintable_character(host)
    if problem is not None:
        raise ValueError("Syslog host must not contain " + problem)
    from .certificates import names
    try:
        names(host)
    except ValueError:
        raise ValueError("Syslog host must be a valid DNS name or IP address") from None

def read_state_settings(directory=None):
    directory = STATE if directory is None else directory
    try:
        raw = read_private(directory / "gateway" / "config.json", owner=UIDS["gateway"])
        settings = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
    except FileNotFoundError:
        raise StateCompatibilityError(INITIALIZE_HINT) from None
    except (OSError, ValueError, RecursionError):
        raise StateCompatibilityError("Initialized private state cannot be read safely; initialize a new instance or use the matching release to inspect existing state") from None
    check_state_version(settings)
    audit = settings.get("audit")
    if isinstance(audit, dict) and audit.get("mode") == "syslog":
        try:
            validate_syslog_host(audit.get("host"))
        except ValueError as error:
            raise StateCompatibilityError("Invalid audit.host in initialized private state: " + str(error)) from None
    return settings

AUDITOR_DEFAULTS = {"tenant": "default", "catalog": "fortios"}

def auditor_settings(directory, reader):
    try:
        settings = json.loads(reader(directory / "config.json", owner=UIDS["auditor"]))
    except FileNotFoundError:
        settings = AUDITOR_DEFAULTS
    values = {name: settings[name] for name in AUDITOR_DEFAULTS}
    if not all(isinstance(value, str) for value in values.values()):
        raise TypeError("Auditor tenant and catalog must be text")
    return values

def admin_devices(directory, reader):
    return json.loads(reader(directory / "config.json", owner=UIDS["admin"])).get("devices")
