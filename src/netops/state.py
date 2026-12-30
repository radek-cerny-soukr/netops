"""Role-specific state locations, owners and settings."""
from collections.abc import Mapping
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


def auditor_catalog_status():
    from netops_core.api import Family
    from netops_core.registry import layer

    return layer(Family.FORTINET, "audit.catalog_status")


class _AuditorDefaults(Mapping):
    """Worker imports these settings before it selects a role. Resolve the catalog only on use."""

    def __iter__(self):
        return iter(("tenant", "catalog"))

    def __len__(self):
        return 2

    def __getitem__(self, name):
        if name == "tenant":
            return "default"
        if name == "catalog":
            return auditor_catalog_status().DEFAULT_CATALOG
        raise KeyError(name)


AUDITOR_DEFAULTS = _AuditorDefaults()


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
