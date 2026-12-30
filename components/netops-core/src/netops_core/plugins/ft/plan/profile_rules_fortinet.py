"""FortiOS and FortiADC rules of the Admin profiles, the inventory and the request.

The role keeps the order of the checks and asks for a rule by its name at a fixed point. What a rule needs of the
role (its check functions, its error class, its table lists) arrives as a parameter."""

from __future__ import annotations

import ipaddress
import re

from netops_core.api import Rejected, VALUE_INVALID

from ..adapter import fortiadc_snmp
from ..identity import fortios as l1_fortios
from . import fortios_tab_admin, fortios_tables, fortios_write_scope
from .fortios import FORTIOS_GROUP_MEMBER, FORTIOS_POLICY_LIST_FIELDS, FORTIOS_PORT_VLAN_LISTS, FORTIOS_VLAN_NAME
from .fortios_tables import RegistryError

PLATFORMS = frozenset(("fortios", "fortiadc"))
# The properties below name the platforms they hold for.
# The inventory: a lab measurement, a REST schema binding and the pin of the HTTPS management certificate.
LAB_MEASUREMENT = frozenset(("fortios",))
SCHEMA_BINDING = frozenset(("fortios",))
HTTPS_PIN = frozenset(("fortiadc",))
# Every table may take a secret from the vault; check_registered_secrets compares the tables that do.
VAULT_PROFILES = frozenset(("fortios",))
# The measured evidence of a port action names no neighbor class.
NO_NEIGHBOR_CLASS = frozenset(("fortios",))


# Printable ASCII except the characters escaped by FortiOS CLI quoting.
# WPA also accepts exactly 64 hexadecimal digits.
profiles__SECRET_ALPHABETS = {
    "fortios-printable": re.compile(r'[!#-/0-9:->@-\[\]-~]+'),
    "wpa-passphrase": re.compile(r'[!#-/0-9:->@-\[\]-~]{8,63}|[0-9A-Fa-f]{64}'),
}


def readiness__identity_probes():
    """The two positions in the doctor's ordered list of probes."""
    from .readiness import IDENTITY_PROBES

    return {"fortios": IDENTITY_PROBES["fortios"]}, {"fortiadc": IDENTITY_PROBES["fortiadc"]}


def readiness__oneshot_probe(probes):
    return probes["fortios"]


def readiness__rights_checks(*, fortios_write, fortios_check, fortiadc_write, fortiadc_check):
    return {"fortios": (fortios_write, fortios_check),
            "fortiadc": (lambda access, firmware: fortiadc_write(access), fortiadc_check)}


# The inventory -----------------------------------------------------------------------------

# system interface and router static change the network path: opt-in and protected system interface
IPSEC_TABLES = ("vpn ipsec phase2-interface", "ipsec-tunnel")
NAT_TABLES = ("firewall vip", "firewall ippool")
# router static6 is on the management path like router static; system dns changes name resolution
# the SD-WAN members, rules and health checks select the path of the traffic (fortios_path_profiles)
SDWAN_TABLES = ("system sdwan/members", "system sdwan/health-check", "system sdwan/service")
PATH_TABLES = ("firewall policy", "system interface", "router static", *IPSEC_TABLES, *NAT_TABLES, "router static6",
               *SDWAN_TABLES)
FORTIADC_SNMP_LIFECYCLE = "system snmp user/lifecycle"
# The SNMP agent and the URL filter entries change what the device answers or lets through
E15_TABLES = ("system snmp sysinfo", "webfilter urlfilter/entries", "system snmp community")
FORTIADC_OPT_IN = ("system interface", "router static", "system dns")
FORTIOS_OPT_IN = (*PATH_TABLES, "firewall service custom", "system dns", "system ntp", "system ntp/ntpserver",
                  "system admin")
ADDITIONAL_OPT_IN = (FORTIADC_SNMP_LIFECYCLE, *E15_TABLES)


def check_path(table, name, opt_in, protected, require):
    require(table not in opt_in or protected.get("system interface") or
            (table in (*IPSEC_TABLES, *NAT_TABLES) and protected.get("interface")),
            "device %s: %s changes need protected system interface" % (name, table),
            field="config.devices[].protected", code="required")


def https_pin(data, require):
    pin = data.get("fortiadc_https_sha256")
    require(("fortiadc_https_port" not in data and "fortiadc_https_sha256" not in data) or
            (data["platform"] in HTTPS_PIN and isinstance(pin, str) and re.fullmatch(r"[a-f0-9]{64}", pin) is not None),
            "FortiADC certificate management requires a lowercase SHA-256 HTTPS certificate pin",
            field="config.devices[].fortiadc_https_sha256", code="digest")
    return pin


def opt_in_platforms(table):
    """The platforms that an opt-in table belongs to and their names in a refusal."""
    if table == FORTIADC_SNMP_LIFECYCLE:
        return ("fortiadc",), "FortiADC"
    if table in FORTIADC_OPT_IN:
        return ("fortios", "fortiadc"), "FortiOS or FortiADC"
    return ("fortios",), "FortiOS"


def legacy_binding(platform, legacy_fortios):
    """Only current FortiOS enrollments bind the trusthost profile."""
    return legacy_fortios or platform != "fortios"


def profile_vdom(data, schema_binding, *, require):
    vdom = data.get("vdom")
    if "vdom" in data:
        require(data["platform"] == "fortios" and schema_binding is None and fortios_write_scope.valid_name(vdom),
                "vdom must name one FortiOS profile VDOM", field="config.devices[].vdom", code="vdom")
    return vdom


def fortiadc_maintenance(data, *, require, absolute):
    maintenance = data.get("fortiadc_maintenance")
    if "fortiadc_maintenance" in data:
        field = "config.devices[].fortiadc_maintenance"
        required = {"backup_file", "console_check_file"}
        require(data["platform"] == "fortiadc" and isinstance(maintenance, dict)
                and required <= maintenance.keys() <= required | {"firmware_planning"}
                and type(maintenance.get("firmware_planning", False)) is bool,
                "FortiADC maintenance requires backup and console evidence paths", field=field)
        for path in required:
            absolute(maintenance[path], path, field=f"{field}.{path}")
    return maintenance


def _trusthost_fields(data, accounts, check_address, opt_in, *, require):
    ACCOUNT = fortios_tab_admin.ACCOUNT
    TABLE = fortios_tab_admin.TABLE
    canonical_network = fortios_tab_admin.canonical_network

    sources = data.get("management_sources")
    rescue = data.get("rescue_admin")
    if sources is None and rescue is None and TABLE not in opt_in and not (
        {"management_sources", "rescue_admin"} & data.keys()
    ):
        return None, None
    require(data["platform"] == "fortios" and isinstance(sources, dict)
            and sources.keys() == {"ipv4", "ipv6"}, "management_sources requires FortiOS and ipv4 and ipv6 lists",
            field="config.devices[].management_sources")
    try:
        parsed = {}
        for label, family in (("ipv4", 4), ("ipv6", 6)):
            values = sources[label]
            if not isinstance(values, list):
                raise ValueError
            parsed[label] = tuple(str(canonical_network(value, family, default=True)) for value in values)
            if len(set(parsed[label])) != len(values):
                raise ValueError
        if not any(parsed.values()):
            raise ValueError
    except ValueError:
        require(False, "management_sources requires distinct canonical CIDRs and at least one source",
                field="config.devices[].management_sources")
    require(isinstance(rescue, dict) and rescue.keys() == {"name", "address", "credential"}
            and all(isinstance(value, str) and value for value in rescue.values())
            and ACCOUNT.fullmatch(rescue["name"])
            and rescue["name"].casefold() not in {account.casefold() for account in accounts}
            and rescue["credential"] not in (data["credential"], data["check_credential"]),
            "rescue_admin requires an independent name, address and vault credential",
            field="config.devices[].rescue_admin")
    try:
        address = ipaddress.ip_address(rescue["address"])
        if address.is_unspecified or address.is_loopback or address.is_multicast or "%" in str(address):
            raise ValueError
    except ValueError:
        require(False, "rescue_admin address must be a usable management IP literal",
                field="config.devices[].rescue_admin.address")
    require(str(address) not in (data["address"], check_address),
            "rescue_admin must name an independent management address",
            field="config.devices[].rescue_admin.address")
    return parsed, {**rescue, "address": str(address)}


def _fortios_maintenance(name, data, *, require, absolute, device_name: re.Pattern):
    field = "config.devices[].fortios_maintenance"
    if "fortios_maintenance" not in data:
        return None
    settings = data["fortios_maintenance"]
    switches = ("allow_failover", "allow_restart", "allow_firmware", "allow_restore")
    require(data["platform"] == "fortios" and isinstance(settings, dict)
            and settings.keys() <= {"backup", "console_evidence", "ha_peer", *switches}
            and all(type(settings.get(key, False)) is bool for key in switches),
            "fortios_maintenance requires FortiOS and known maintenance fields", field=field)
    parsed = {key: settings.get(key, False) for key in switches}
    for key in ("backup", "console_evidence"):
        if key in settings:
            parsed[key] = absolute(settings[key], key, field=field + "." + key)
    if "ha_peer" in settings:
        peer = settings["ha_peer"]
        require(isinstance(peer, str) and device_name.fullmatch(peer) and peer != name,
                "ha_peer must name the other inventory member", field=field + ".ha_peer")
        parsed["ha_peer"] = peer
    return parsed


# The profiles ------------------------------------------------------------------------------

def snmp_user_slots(platform, table):
    """The secret slots of the SNMPv3 user table; None for any other table."""
    return fortiadc_snmp.SLOTS if (platform, table) == ("fortiadc", fortiadc_snmp.TABLE) else None


def secret_writes(profile):
    return fortios_tables._secret_writes(profile)


def check_secret_writes(platform, table, writes, *, error):
    """Whether the family decides about the secret slots of this table; a wrong set of slots is refused."""
    if platform == "fortios":
        return True
    if (platform, table) == ("fortiadc", fortiadc_snmp.TABLE):
        if writes != tuple(sorted(fortiadc_snmp.SLOTS)):
            raise error("FortiADC SNMPv3 users require both secret slots")
        return True
    return False


def check_registered_secrets(profiles):
    fortios_tables.check_secret_profiles(profiles)


def check_isolated_update(profile, name, *, error):
    if profile.platform == "fortios" and profile.isolated_update:
        try:
            fortios_tables.check_profile(profile)
        except Rejected as exc:
            raise error("%s: %s" % (name, "; ".join(exc.reasons))) from None


# The request -------------------------------------------------------------------------------

def undo_policy(profile):
    return (profile.platform, profile.table) == ("fortios", "firewall policy")


def _undo_hooks(profile):
    return fortios_tables.hooks(profile.table) if profile.platform == "fortios" else None


def restored_changes(profile, op, changes):
    registered = _undo_hooks(profile)
    if op == "create" and registered is not None and registered.restore is not None:
        # the recreation of a deleted object names the measured defaults its create needs
        return registered.restore(profile, dict(changes))
    return changes


def undo_position(profile, op, name):
    return op == "move" and undo_policy(profile) and name in ("before", "after")


def undo_explicit_default(profile, attribute, value):
    """The undo planner restores the measured default explicitly."""
    return value is None and _undo_hooks(profile) and fortios_tables.explicit_default(attribute)


def group_members_text(values) -> str:
    # Keep existing plan strings for unquoted names and preserve token boundaries for names with spaces.
    items = []
    for value in sorted(values):
        if not value or value == "''" or any(c in value for c in ' "\\'):
            value = '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
        items.append(value)
    return " ".join(items)


def list_items(attribute, value, platform):
    """The items of a list in the FortiOS token syntax; None for a list without quoted names."""
    if platform == "fortios" and attribute.name in FORTIOS_POLICY_LIST_FIELDS | FORTIOS_PORT_VLAN_LISTS | {"member"}:
        return l1_fortios.tokenize(value)
    return None


def canonical_name_list(platform, name, value):
    """The text of a list with its own name syntax; None leaves the list to the common check."""
    if platform == "fortios" and name in FORTIOS_PORT_VLAN_LISTS:
        if not isinstance(value, list) or len(value) > 128 or not all(
            isinstance(item, str) and FORTIOS_VLAN_NAME.fullmatch(item) for item in value
        ) or len(value) != len({item.casefold() for item in value}):
            raise Rejected(["attribute %s must be a list of distinct FortiLink VLAN interface names" % name],
                           reason_codes=[VALUE_INVALID])
        return group_members_text(value)
    return None


def quoted_member(platform, name):
    """The name syntax of a list whose members may need quotes (group_members_text); None for any other list."""
    if platform == "fortios" and name in FORTIOS_POLICY_LIST_FIELDS | {"member"}:
        return FORTIOS_GROUP_MEMBER
    return None


def network_text(platform, network):
    """The IPv4 network in the form of FortiADC; None for the common form with a mask."""
    return network.with_prefixlen if platform == "fortiadc" else None
