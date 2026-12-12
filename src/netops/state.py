import json

from netops_core.validation import unprintable_character

from . import __version__
from .files import STATE, UIDS, read_private

INITIALIZE_HINT = "NetOps is not initialized; run docker compose run --rm netops init first"
STATE_PREDECESSORS = {"1.0.13": "1.0.12", "1.0.14": "1.0.13", "1.0.15": "1.0.14", "1.0.16": "1.0.15", "1.0.17": "1.0.16", "1.0.18": "1.0.17", "1.0.19": "1.0.18", "1.0.20": "1.0.19", "1.0.21": "1.0.20"}
STATE_PREDECESSORS["1.0.22"] = "1.0.21"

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

def check_state_version(settings, *, allow_previous=False):
    if not isinstance(settings, dict) or type(settings.get("version")) is not int or settings["version"] != 1:
        raise StateCompatibilityError("Unsupported state schema; use the matching NetOps release and its verified recovery procedure")
    previous = STATE_PREDECESSORS.get(__version__)
    belongs_to_previous = previous is not None and settings.get("product_version") == previous
    if settings.get("product_version") != __version__ and not (allow_previous and belongs_to_previous):
        if belongs_to_previous:
            raise StateCompatibilityError(
                f"State belongs to NetOps {previous}; start NetOps {__version__} to upgrade it before running this command. "
                "Do not reinitialize existing state")
        raise StateCompatibilityError("State belongs to another product version; automatic upgrade or downgrade is refused. Use the verified release procedure")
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

def read_state_settings(directory=None, *, allow_previous=False):
    directory = STATE if directory is None else directory
    try:
        raw = read_private(directory / "gateway" / "config.json", owner=UIDS["gateway"])
        settings = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
    except FileNotFoundError:
        raise StateCompatibilityError(INITIALIZE_HINT) from None
    except (OSError, ValueError, RecursionError):
        raise StateCompatibilityError("Initialized private state cannot be read safely; initialize a new instance or use the matching release to inspect existing state") from None
    check_state_version(settings, allow_previous=allow_previous)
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
