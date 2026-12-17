"""Role-specific state locations, owners and settings."""
import json

from netops_core import state
from netops_core.state import OperatorAccessError, StateCompatibilityError, check_state_version

from .files import STATE, UIDS


def require_initialized(directory=None):
    state.require_initialized(STATE if directory is None else directory)


def _names(host):
    from .certificates import names
    return names(host)


def validate_syslog_host(host):
    state.validate_syslog_host(host, _names)


def read_state_settings(directory=None):
    return state.read_state_settings(STATE if directory is None else directory, owner=UIDS["gateway"], names=_names)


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
