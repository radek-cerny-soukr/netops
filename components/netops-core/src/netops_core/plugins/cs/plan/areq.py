"""Cisco inventory, profile, readiness and request rules for Admin."""

import re
from importlib import resources

from netops_core.admin_gate import NOT_GATED
from netops_core.api import Rejected, VALUE_INVALID
from netops_core.domain import Role
from netops_core.host import current_host

profiles__CISCO_EXEC_ACTIONS = {"checkpoint": "cisco-checkpoint", "upgrade": "cisco-upgrade"}
config__CISCO_OPT_IN = ("cisco-boot", *profiles__CISCO_EXEC_ACTIONS.values())
config__OPT_IN_TABLES = config__CISCO_OPT_IN
config__ACCOUNT_LIST_PLATFORMS = ("ios", "iosxe", "nxos")
config__FIRMWARE_PLATFORMS = ("ios", "iosxe")
config__PLATFORM_NAMES = {"ios": "Cisco IOS", "iosxe": "Cisco IOS XE", "nxos": "NX-OS"}


def config__opt_in(data, name, table, _require):
    if table in config__OPT_IN_TABLES:
        _require(data["platform"] in ("ios", "iosxe", "nxos"),
                 "device %s: %s is a Cisco table" % (name, table),
                 field='config.devices[].opt_in', code='opt-in')
        return True
    return False


def config__platforms(table, platforms, platform_label):
    from ..adapter import family_cisco_profile_rules

    if table in family_cisco_profile_rules.OPT_IN_PLATFORMS:
        cisco_platforms, cisco_label = family_cisco_profile_rules.OPT_IN_PLATFORMS[table]
        platforms, platform_label = platforms + cisco_platforms, platform_label + " or " + cisco_label
    return platforms, platform_label


def config__path(data, name, table, opt_in, protected, _require):
    if table == "ipsec-tunnel" and data["platform"] in ("ios", "iosxe"):
        _require(table not in opt_in or protected.get("interface"),
                 "device %s: %s changes need protected interface" % (name, table),
                 field='config.devices[].protected', code='required')
        return True
    return False


def config___device(name, data):
    return ("reauth_readback_seconds" not in data or data["platform"] in ("ios", "iosxe"),
            "reauth_readback_seconds is an IOS and IOS XE field")


def config__diagnostic_ports(data, protected_device, _require):
    diagnostic_ports = data.get("isolated_diagnostic_ports", [])
    if "isolated_diagnostic_ports" in data:
        from . import ios, nxos

        physical = nxos.ETHERNET if data["platform"] == "nxos" else ios.ETHERNET
        _require(data["platform"] in (*ios.PLATFORMS, "nxos") and not protected_device
                 and isinstance(diagnostic_ports, list)
                 and all(isinstance(item, str) and physical.fullmatch(item) for item in diagnostic_ports)
                 and len(set(diagnostic_ports)) == len(diagnostic_ports),
                 "isolated_diagnostic_ports requires distinct physical Cisco ports on an isolated device",
                 field="config.devices[].isolated_diagnostic_ports")
    return diagnostic_ports


# Keep the shared backup-unseal command between the two groups.
gate__CLI_COMMANDS = {"backup-nxos": NOT_GATED, "backup-xe": NOT_GATED, "backup-xe-status": NOT_GATED}
gate__IOS_COMMANDS = {"backup-ios": NOT_GATED, "backup-ios-status": NOT_GATED}

profiles__SECRET_ALPHABETS = {"cisco-token": re.compile(r"[A-Za-z0-9_-]+")}
profiles__KEY_ONLY_TABLES = {"ios": ("dhcp-exclusion", "dhcp-relay"),
                             "iosxe": ("dhcp-exclusion", "dhcp-relay")}
profiles__ACTIONS = {"poe-cycle": ("ios", "iosxe"), "port-bounce": ("nxos", "ios", "iosxe")}
profiles__PLATFORM_NAMES = {"ios": "Cisco IOS", "iosxe": "Cisco IOS XE"}
profiles__NXOS_NAME = {"nxos": "Cisco NX-OS"}


def profiles__family_rule(platform, name, default=None):
    """Supply the rules module at its position in the role's family lookup."""
    from ..adapter import family_cisco_profile_rules

    return family_cisco_profile_rules


def profiles__parse_profile(data):
    return data["platform"] in ("ios", "iosxe") and data["table"] in ("ntp-server", "syslog-host")


def profiles__account(data, account_key):
    from . import cisco_accounts

    accounts = current_host(Role.ADMIN).admin_accounts
    account = accounts.supports(data["platform"], data["table"]) and data["table"] in (
        cisco_accounts.USER, account_key())
    account_slot = accounts.secret_slot(data["platform"], data["table"], "update")
    return account, account_slot


def profiles__check_secret_profiles(profiles: dict):
    """Build the per-table check used before the other families' account checks."""
    from . import cisco_port_settings, cisco_snmp_profile

    def check(platform, table, writes, RegistryError):
        if platform in cisco_port_settings.PLATFORMS and table == cisco_snmp_profile.USER:
            if writes != tuple(sorted(cisco_snmp_profile.USER_SLOTS)):
                raise RegistryError("Cisco SNMPv3 users require both secret slots")
            return True
        return False

    return check


def profiles__check_account(platform, table, writes, RegistryError):
    accounts = current_host(Role.ADMIN).admin_accounts
    if accounts.supports(platform, table):
        slot = accounts.secret_slot(platform, table, "update")
        if writes != ((slot,) if slot else ()):
            raise RegistryError("local identity profile disagrees with its secret slots")
        return True
    return False


def profiles___check_role_profiles(profiles):
    from . import cisco_routing

    missing = cisco_routing.profile_keys() - profiles.keys()
    if missing:
        ProfileError = current_host(Role.ADMIN).profiles.ProfileError
        raise ProfileError("missing scoped Cisco profiles: %s" % sorted(missing))


def profiles___checked_profiles():
    return resources.files(__package__) / "profiles"


def profiles__check_adapter(profile, entry, _require):
    from . import cisco_port_settings
    from ..adapter import cisco_identity

    if profile.platform in cisco_port_settings.PLATFORMS and profile.table in cisco_port_settings.TABLES:
        _require(profile.ops == ("update",) and profile.table_scoped_key and
                 set(profile.attributes) == cisco_port_settings.attributes(profile.platform, profile.table),
                 "%s: Cisco port profile and adapter disagree" % entry.name)
    if profile.platform in cisco_port_settings.PLATFORMS and profile.table in cisco_identity.TABLES:
        _require(cisco_identity.supports(profile.platform, profile.table) and profile.table_scoped_key,
                 "%s: Cisco identity profile and adapter disagree" % entry.name)


readiness__IDENTITY_PROBES = {"nxos": ("interface", "Ethernet1/1"),
                              "ios": ("interface", "description table"), "iosxe": ("interface", "description table")}


def readiness___operations(platform, firmware, *, lab_measurement=False):
    """Supply the per-table safeguard check for this platform."""
    def describe(table, one_shot, operations):
        from . import nxos

        nxos_bounce = platform == "nxos" and table == nxos.BOUNCE_TABLE
        if one_shot or nxos_bounce:
            safeguard = "with a safeguard" if nxos_bounce else "one-shot, without a safeguard"
            return "%s (%s)" % (operations, safeguard)
        return None

    return describe


def readiness___clear_versions(platform):
    from . import ios

    if platform in ios.PLATFORMS:
        return {**{"clear " + table: versions for table, versions in ios.CLEAR_FIRMWARE.items()},
                "clear " + ios.WIRELESS_CLIENT: ios.WIRELESS_FIRMWARE}
    return None


def readiness__gate_operations(platform, firmware, model=None):
    from ..adapter import nxos_clear

    return {"nxos": ("clear", nxos_clear.FIRMWARE)}


request__REQUEST_OPS = tuple(profiles__CISCO_EXEC_ACTIONS)


def request__canonical_value(attribute, value, platform: str):
    """Return the converted input and, for addresses, the final result."""
    name = attribute.name
    if platform in ("ios", "iosxe") and name == "voice-vlan" and type(value) is int:
        if not 1 <= value <= 4094:
            raise Rejected(["voice-vlan must lie in 1..4094"], reason_codes=[VALUE_INVALID])
        value = str(value)
    if platform in ("ios", "iosxe") and name in ("next-hop", "ipv4-address", "ipv6-address"):
        from .ios import canonical_address
        return value, canonical_address(name, value)
    if platform == "nxos" and name in ("next-hop", "ipv4-address", "ipv6-address"):
        from .nxos import canonical_address
        return value, canonical_address(name, value)
    return value, None


def request__allowed_vlans(platform, name):
    return platform in ("ios", "iosxe", "nxos") and name == "allowed-vlans"


def request__vlans(value, vlan_numbers, vlan_text):
    return vlan_text(vlan_numbers(value))
