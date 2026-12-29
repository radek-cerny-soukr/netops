"""Cisco contributions to the shared Admin access, account and port checks."""

from __future__ import annotations

from functools import partial
import re


def _device_access():
    from . import family_cisco_device_access

    return family_cisco_device_access


def __getattr__(name):
    """Resolve the device access tables only when the role needs them."""
    if name in ("access___SNAPSHOT_FAMILIES", "access___HELD_FAMILIES"):
        return _device_access()
    if name == "access__SHARED_SSH_PLATFORMS":
        return _device_access().SHARED_SSH_PLATFORMS
    if name == "access__MULTIPLEXED_SSH_PLATFORMS":
        return _device_access().MULTIPLEXED_SSH_PLATFORMS
    if name == "access__SESSION_LISTINGS":
        return _device_access().SESSION_LISTINGS
    raise AttributeError(name)


# The role combines these platforms with the other families in dispatch order.
def access__DeviceAccess_operation(self):
    return _device_access().MULTIPLEXED_SSH_PLATFORMS


def access__DeviceAccess__ssh_connection(self, credential, address):
    return _device_access().MULTIPLEXED_SSH_PLATFORMS


def access__DeviceAccess__host_key(self, address=None):
    return _device_access().SHARED_SSH_PLATFORMS


def access__DeviceAccess_cisco_password_query(self, login, password, command):
    return _device_access().cisco_password_query(self, login, password, command)


def access__DeviceAccess__query(self, credential, command: str, any_status: bool = False, address=None,
                                with_stderr: bool = False, with_status: bool = False, raw: bool = False, *,
                                suppress_login_banner: bool = False):
    return partial(_device_access().query_seconds, self.device.platform, command)


def access__DeviceAccess__session(self, *, check=False, keepalive=False):
    return _device_access().MULTIPLEXED_SSH_PLATFORMS


def access__DeviceAccess__lends_held(self, spec, check=False):
    return _device_access().MULTIPLEXED_SSH_PLATFORMS


def access__DeviceAccess_with_interactive_reader(self, spec, inspect, *, check=False):
    def answer(text, command):
        family = _device_access()
        if self.device.platform in family.ECHOED_READ_PLATFORMS:
            text = family.without_echo(text, command, spec)
        return text

    return answer


def admin_accounts__observe(runtime, adapter, access, device, text):
    return device.platform in ("ios", "iosxe", "nxos")


def admin_accounts__verify(runtime, plan, snapshot, expect):
    """The difference to report if verification of the original account fails."""
    if expect == "before":
        from ..plan import cisco_accounts

        if cisco_accounts.FIELD in plan:
            return "the original Cisco identity credential or scope differs"
    return None


def admin_accounts__save_baseline(runtime, device_name, observed, *, pending=None):
    return "cisco_inventory"


def admin_accounts__check_baseline(runtime, device, observed, *, preview=False, reconcile=True):
    return device.platform in ("ios", "iosxe", "nxos")


enrollment__PROBES = {
    "ios": lambda key, probe: ("interface", "update", {"description": key}),
    "iosxe": lambda key, probe: ("interface", "update", {"description": key}),
    "nxos": lambda key, probe: ("interface", "update", {"description": key}),
}
enrollment__INTERFACE_PROBES = ("ios", "iosxe", "nxos")


def enrollment___recovered_eos_baseline(runtime, device, accounts):
    def update(document, enrolled):
        inventory = document.get("cisco_inventory")
        if isinstance(inventory, dict):
            inventory["enrolled_accounts"] = enrolled

    return update


def enrollment___matched(runtime, device, accounts, firmware, certificate):
    return device.platform in ("ios", "iosxe", "nxos")


def enrolled_accounts(baseline):
    return (baseline.get("cisco_inventory") or {}).get("enrolled_accounts", baseline["accounts"])


def enrollment__run(runtime, device_name, probe, *, oneshot=False, fabric_engine=False):
    return enrollment__INTERFACE_PROBES


port_guard__CDP_AP_PLATFORM = re.compile(r"(?:Cisco[ \t]+)?(?:AIR-(?:AP|CAP|LAP)\d[\w-]*|(?:C|CW)91\d{2}[\w-]*)", re.I)
port_guard__NEIGHBOR_PLATFORMS = ("ios", "iosxe", "nxos")


def port_guard__applies(plan):
    return plan.get("platform") == "nxos" and plan.get("table") == "port-bounce"


def port_guard__before_consent(plan, observation, exc):
    return port_guard__NEIGHBOR_PLATFORMS
