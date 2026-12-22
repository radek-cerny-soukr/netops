from __future__ import annotations

import os
import re
import ipaddress
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from netops_admin.errors import Rejected, shown
from netops_admin.jsontext import loads
from netops_admin import junos_maintenance, plugin_host
from netops_admin.profiles import CISCO_EXEC_ACTIONS, PLATFORM_NAMES as PROFILE_NAMES, PLATFORMS as ADMIN_PLATFORMS
from netops_core.config import audit_policy
from netops_core.hostkey import HostKeyError, checked_public_key
from netops_core.inputs import InputError, read_regular
from netops_core.platforms import AUDITOR_CATALOGS
from netops_core.validation import unprintable_character

fortios_write_scope = plugin_host.exports("fortios_write_scope")

CONFIG_VERSION = 1
CONFIG_MAX_BYTES = 1024 * 1024
SAFEGUARD_MAX_SECONDS = 900
EOS_BOOT_WAIT_SECONDS = 900
CONFIG_FIELDS = frozenset(("version", "state_dir", "audit_file", "export_status_file", "export_status_require_audit_file",
                           "notify", "limits", "devices", "mcp_undo", "lab_measurement"))
DEVICE_FIELDS = frozenset((
    "vdom",
    "platform", "address", "port", "host_key_fingerprint", "vault", "credential", "firmware",
    "safeguard_seconds", "confirm_margin_seconds", "protected", "legacy_ssh", "accounts", "check_credential",
    "check_address", "audit_policy", "schema", "opt_in", "wlans", "host_key",
    "fortiadc_https_port", "fortiadc_https_sha256", "fortiadc_maintenance",
    "management_sources", "rescue_admin", "reauth_readback_seconds", "isolated_diagnostic_ports",
    "junos_managed_login_users", "managed_accounts", junos_maintenance.WINDOW, "fortios_maintenance",
    "eos_boot_wait_seconds", "fabric_engine_isolated",
))
# system interface and router static change the network path: opt-in and protected system interface
IPSEC_TABLES = ("vpn ipsec phase2-interface", "ipsec-tunnel")
NAT_TABLES = ("firewall vip", "firewall ippool")
# router static6 is on the management path like router static; system dns changes name resolution
# the SD-WAN members, rules and health checks select the path of the traffic (fortios_path_profiles)
SDWAN_TABLES = ("system sdwan/members", "system sdwan/health-check", "system sdwan/service")
PATH_TABLES = ("firewall policy", "system interface", "router static", *IPSEC_TABLES, *NAT_TABLES, "router static6",
               *SDWAN_TABLES)
ACCOUNT_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
CISCO_OPT_IN = ("cisco-boot", *CISCO_EXEC_ACTIONS.values())
JUNOS_OPT_IN = ("authentication-order", "radius-target", "tacplus-target", "system-reboot")
FORTIADC_SNMP_LIFECYCLE = "system snmp user/lifecycle"
# E15 (1.0.16): the SNMP agent and the URL filter entries change what the device answers or lets through
E15_TABLES = ("system snmp sysinfo", "webfilter urlfilter/entries", "system snmp community")
OPT_IN_TABLES = (*JUNOS_OPT_IN, *PATH_TABLES, "firewall service custom", "system dns", "system ntp", "system ntp/ntpserver",
                 "system admin", *CISCO_OPT_IN, FORTIADC_SNMP_LIFECYCLE, *E15_TABLES)
FORTIADC_OPT_IN = ("system interface", "router static", "system dns")
# platforms with a single administrator account: the check reads use the write account in an independent session
SINGLE_ACCOUNT_PLATFORMS = ("ruckus", "ruckus_zoneflex")
# platforms whose device entry must list the expected local accounts (the snapshot shows them)
ACCOUNT_LIST_PLATFORMS = ("exos", "eos", "ios", "iosxe", "nxos", "junos")
# platforms whose snapshot does not name the full firmware: the device entry states it and the prechecks compare it
# with the live show version (Junos names it in the "set version" line of its snapshot)
FIRMWARE_PLATFORMS = ("exos", "ios", "iosxe", "fabric_engine")
# the Extreme names come from the Core name table through the Admin profile names
PLATFORM_NAMES = {"exos": PROFILE_NAMES["exos"], "eos": "EOS", "ios": "Cisco IOS", "iosxe": "Cisco IOS XE",
                  "nxos": "NX-OS", "junos": "Junos", "ruckus": "Ruckus Unleashed",
                  "fabric_engine": PROFILE_NAMES["fabric_engine"],
                  "ruckus_zoneflex": "Ruckus ZoneFlex standalone", "linux": "Linux"}
# Junos commits the change with "commit confirmed 10" (the timer of the safeguard restarts with every commit
# confirmed, so the change commit carries the same minutes); a commit took up to 150 s on the measured vJunos, so the
# confirmation needs a margin that covers one commit with a reserve (exec_junos.py)
JUNOS_SAFEGUARD_SECONDS = 600
JUNOS_MIN_CONFIRM_MARGIN_SECONDS = 240
NOTIFY_FIELDS = frozenset(("server", "topic_file", "timeout_seconds", "x509_strict"))
DEFAULT_LIMITS = {
    "export_max_pending": 1000, "export_max_age_seconds": 900, "export_status_max_age_seconds": 120,
    "changes_per_device_per_hour": 6, "changes_per_day": 40, "rejections_per_hour": 30,
    "plan_commands": 32, "journal_records": 20000,
}
LIMIT_FIELDS = frozenset(DEFAULT_LIMITS)
NOTIFY_TIMEOUT_SECONDS = (1, 60)
DEVICE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
WLAN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
PIN = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")


@dataclass(frozen=True)
class Device:
    name: str
    platform: str
    address: str
    port: int
    host_key_fingerprint: str
    vault: str
    credential: str
    firmware: str | None
    safeguard_seconds: int
    confirm_margin_seconds: int
    protected: dict
    legacy_ssh: str | None = None
    accounts: tuple = ()
    check_credential: str = ""
    check_address: str | None = None
    audit_policy: dict | None = None
    schema: dict | None = None
    opt_in: tuple = ()
    # Ruckus Unleashed: the WLANs Admin may write; every other WLAN is refused
    wlans: tuple = ()
    host_key: str | None = None
    fortiadc_https_port: int = 443
    fortiadc_https_sha256: str | None = None
    management_sources: dict | None = None
    rescue_admin: dict | None = None
    protected_device: bool = False
    reauth_readback_seconds: int = 60
    isolated_diagnostic_ports: tuple[str, ...] = ()
    junos_managed_login_users: tuple = ()
    fortiadc_maintenance: dict | None = None
    # ExtremeXOS: the local accounts the account table of Admin may create, rotate and delete; they stay out of
    # the account fingerprint of the enrollment and never overlap accounts
    managed_accounts: tuple = ()
    junos_reboot_return_seconds: int = junos_maintenance.RETURN_SECONDS
    fortios_maintenance: dict | None = None
    vdom: str | None = None
    eos_boot_wait_seconds: int = EOS_BOOT_WAIT_SECONDS
    fabric_engine_isolated: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Notify:
    server: str
    topic_file: str
    timeout_seconds: float
    x509_strict: bool


@dataclass(frozen=True)
class Config:
    state_dir: str
    audit_file: str
    export_status_file: str | None
    notify: Notify | None
    limits: dict
    devices: dict
    export_status_require_audit_file: bool = False
    # decision of the administrator 2026-11-18: the MCP tools admin_undo, admin_unblock_preview and
    # admin_unblock are off unless the configuration opts in; the operator commands do not depend on it
    mcp_undo: bool = False
    lab_measurement: dict = field(default_factory=dict)


@cache
def policy_facts() -> audit_policy.PolicyFacts:
    """The rule-engine facts of the audit policy check, from the Admin registry (the Fortinet plugin's FortiOS
    management rules and FortiADC certificate warning field); the Admin reads no FortiSwitch."""
    prefix = "fortios.management."
    engine = plugin_host.native("audit.engine", "fortios")
    fortios = tuple(dict.fromkeys(rule.id.removeprefix(prefix) for rule in engine.load_catalog("fortios")
                                  if rule.id.startswith(prefix)))
    adc = plugin_host.exports("checks_fortiadc", "fortiadc")
    return audit_policy.PolicyFacts(frozenset(AUDITOR_CATALOGS), {"fortios": fortios, "exos": audit_policy.EXOS_RULES},
                                    adc.CERTIFICATE_WARNING_FIELD, adc.MAX_CERTIFICATE_WARNING_DAYS, None)


def load_policy(path, platform):
    """The audit policy of a device (Auditor platform names), checked like the Auditor checks it."""
    return audit_policy.load_policy(path, platform, policy_facts())


def summary(config) -> dict:
    return {"export_status_require_audit_file": config.export_status_require_audit_file}


def lab_device_enabled(lab_measurement, device) -> bool:
    if device.platform != "fortios" or device.protected_device or device.name not in lab_measurement:
        return False
    pin = lab_measurement[device.name]
    return isinstance(pin, str) and PIN.fullmatch(pin) is not None and pin == device.host_key_fingerprint


def _require(condition, message, *, field="config", code="invalid"):
    if not condition:
        error = Rejected(["configuration: %s" % message])
        error.diagnostic = (field, code)
        raise error


def _absolute(value, label, *, field=None):
    _require(isinstance(value, str) and os.path.isabs(value) and "\x00" not in value,
             "%s must be an absolute path" % label, field=field or "config." + label.replace(" ", "."), code='absolute')
    return value


def _network_text(value, label, *, field, code="text"):
    """A host, address or URL that may reach the resolver: a non-empty string without NUL or control characters."""
    _require(isinstance(value, str) and value.strip() != "", "%s must be a non-empty string" % label, field=field, code=code)
    problem = unprintable_character(value)
    _require(problem is None, "%s must not contain %s" % (label, problem), field=field, code="control-character")
    return value


def _integer(value, label, low, high, *, field=None):
    _require(isinstance(value, int) and not isinstance(value, bool) and low <= value <= high,
             "%s must be an integer in %d..%d" % (label, low, high), field=field or "config." + label.replace(" ", "."), code='integer')
    return value


def _trusthost_fields(data, accounts, check_address, opt_in):
    ACCOUNT = plugin_host.exports("fortios_tab_admin").ACCOUNT
    TABLE = plugin_host.exports("fortios_tab_admin").TABLE
    canonical_network = plugin_host.exports("fortios_tab_admin").canonical_network

    sources = data.get("management_sources")
    rescue = data.get("rescue_admin")
    if sources is None and rescue is None and TABLE not in opt_in and not (
        {"management_sources", "rescue_admin"} & data.keys()
    ):
        return None, None
    _require(data["platform"] == "fortios" and isinstance(sources, dict)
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
        _require(False, "management_sources requires distinct canonical CIDRs and at least one source",
                 field="config.devices[].management_sources")
    _require(isinstance(rescue, dict) and rescue.keys() == {"name", "address", "credential"}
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
        _require(False, "rescue_admin address must be a usable management IP literal",
                 field="config.devices[].rescue_admin.address")
    _require(str(address) not in (data["address"], check_address),
             "rescue_admin must name an independent management address",
             field="config.devices[].rescue_admin.address")
    return parsed, {**rescue, "address": str(address)}


def _fortios_maintenance(name, data):
    field = "config.devices[].fortios_maintenance"
    if "fortios_maintenance" not in data:
        return None
    settings = data["fortios_maintenance"]
    switches = ("allow_failover", "allow_restart", "allow_firmware", "allow_restore")
    _require(data["platform"] == "fortios" and isinstance(settings, dict)
             and settings.keys() <= {"backup", "console_evidence", "ha_peer", *switches}
             and all(type(settings.get(key, False)) is bool for key in switches),
             "fortios_maintenance requires FortiOS and known maintenance fields", field=field)
    parsed = {key: settings.get(key, False) for key in switches}
    for key in ("backup", "console_evidence"):
        if key in settings:
            parsed[key] = _absolute(settings[key], key, field=field + "." + key)
    if "ha_peer" in settings:
        peer = settings["ha_peer"]
        _require(isinstance(peer, str) and DEVICE_NAME.fullmatch(peer) and peer != name,
                 "ha_peer must name the other inventory member", field=field + ".ha_peer")
        parsed["ha_peer"] = peer
    return parsed


def _device(name, data) -> Device:
    _require(DEVICE_NAME.fullmatch(name) is not None, "device name is not an inventory alias", field='config.devices[].name', code='component')
    _require(isinstance(data, dict) and not set(data) - DEVICE_FIELDS,
             "device %s has unknown fields" % name, field='config.devices[]', code='unknown-fields')
    for field in ("platform", "address", "host_key_fingerprint", "vault", "credential", "check_credential"):
        _require(field in data, "device %s needs %s" % (name, field), field="config.devices[]." + field, code='required')
    _network_text(data["address"], "device %s address" % name, field="config.devices[].address")
    _require(data["platform"] in ADMIN_PLATFORMS, "device %s platform must be one of %s"
             % (name, ", ".join(ADMIN_PLATFORMS)), field='config.devices[].platform', code='admin-platform')
    _require(isinstance(data["host_key_fingerprint"], str) and PIN.fullmatch(data["host_key_fingerprint"]) is not None,
             "device %s host_key_fingerprint must be an OpenSSH SHA256 pin" % name, field='config.devices[].host_key_fingerprint', code='ssh-pin')
    public_key = data.get("host_key")
    is_fabric_engine = data["platform"] == "fabric_engine"
    _require(data["platform"] not in ("fabric_engine", "ruckus_zoneflex") or public_key is not None,
             "device %s: %s requires the enrolled SSH host public key"
             % (name, "Fabric Engine" if is_fabric_engine else "ZoneFlex"),
             field="config.devices[].host_key", code="required")
    if "host_key" in data:
        try:
            public_key = checked_public_key(public_key, data["host_key_fingerprint"])
        except HostKeyError as exc:
            _require(False, "device %s: %s" % (name, exc), field="config.devices[].host_key", code="ssh-public-key")
    protected = data.get("protected", {})
    protected_device = protected is True
    if protected_device:
        protected = {}
    _require(isinstance(protected, dict) and all(
        isinstance(table, str) and isinstance(names, list) and all(isinstance(item, str) for item in names)
        for table, names in protected.items()
    ), "device %s protected must map a table to names" % name, field='config.devices[].protected', code='protected')
    isolated = data.get("fabric_engine_isolated", {})
    _require(("fabric_engine_isolated" not in data or is_fabric_engine)
             and isinstance(isolated, dict) and all(
                 isinstance(table, str) and table and isinstance(names, list)
                 and all(isinstance(item, str) and item and item.isprintable() for item in names)
                 and len(set(names)) == len(names) for table, names in isolated.items()),
             "fabric_engine_isolated must map Fabric Engine resource types to distinct keys",
             field="config.devices[].fabric_engine_isolated", code="protected")
    opt_in = data.get("opt_in", [])
    _require(isinstance(opt_in, list) and all(isinstance(item, str) and item in OPT_IN_TABLES for item in opt_in)
             and len(set(opt_in)) == len(opt_in), "device %s opt_in must list distinct opt-in tables" % name,
             field='config.devices[].opt_in', code='opt-in')
    for table in opt_in:
        if table in JUNOS_OPT_IN:
            _require(data["platform"] == "junos", "device %s: %s is a Junos table" % (name, table),
                     field='config.devices[].opt_in', code='opt-in')
            continue
        if table in CISCO_OPT_IN:
            _require(data["platform"] in ("ios", "iosxe", "nxos"),
                     "device %s: %s is a Cisco table" % (name, table),
                     field='config.devices[].opt_in', code='opt-in')
            continue
        if table == "ipsec-tunnel":
            platforms, platform_label = ("fortios", "ios", "iosxe"), "FortiOS or Cisco IOS or Cisco IOS XE"
        elif table == FORTIADC_SNMP_LIFECYCLE:
            platforms, platform_label = ("fortiadc",), "FortiADC"
        else:
            platforms = ("fortios", "fortiadc") if table in FORTIADC_OPT_IN else ("fortios",)
            platform_label = "FortiOS or FortiADC" if table in FORTIADC_OPT_IN else "FortiOS"
        _require(data["platform"] in platforms, "device %s: %s is a %s table" % (name, table, platform_label),
                 field='config.devices[].opt_in', code='opt-in')
    for table in PATH_TABLES:
        if table == "ipsec-tunnel" and data["platform"] in ("ios", "iosxe"):
            _require(table not in opt_in or protected.get("interface"),
                     "device %s: %s changes need protected interface" % (name, table),
                     field='config.devices[].protected', code='required')
            continue
        _require(table not in opt_in or protected.get("system interface") or
                 (table in (*IPSEC_TABLES, *NAT_TABLES) and protected.get("interface")),
                 "device %s: %s changes need protected system interface" % (name, table),
                 field='config.devices[].protected', code='required')
    firmware = data.get("firmware")
    _require(firmware is None or isinstance(firmware, str), "device %s firmware must be a string" % name, field='config.devices[].firmware', code='text')
    _require(data["platform"] not in FIRMWARE_PLATFORMS or firmware, "device %s: %s needs the firmware stated" % (name, PLATFORM_NAMES.get(data["platform"])), field='config.devices[].firmware', code='required')
    legacy = data.get("legacy_ssh")
    _require(legacy is None or isinstance(legacy, str), "device %s legacy_ssh must be a profile name" % name, field='config.devices[].legacy_ssh', code='text')
    accounts = data.get("accounts", [])
    _require(isinstance(accounts, list) and all(isinstance(item, str) and item for item in accounts)
             and len(set(accounts)) == len(accounts), "device %s accounts must be distinct names" % name, field='config.devices[].accounts', code='distinct-names')
    _require(data["platform"] not in ACCOUNT_LIST_PLATFORMS or accounts, "device %s: %s needs the expected accounts" % (name, PLATFORM_NAMES.get(data["platform"])), field='config.devices[].accounts', code='required')
    managed = data.get("managed_accounts", [])
    _require(isinstance(managed, list) and all(isinstance(item, str) and ACCOUNT_NAME.fullmatch(item) for item in managed)
             # account names are compared without case (an account differing only in case is the same account)
             and len({item.casefold() for item in managed}) == len(managed)
             and not {item.casefold() for item in managed} & {str(item).casefold() for item in accounts}
             and not {item.casefold() for item in managed} & {"admin", "user"},
             "device %s managed_accounts must be distinct account names outside accounts and the default accounts "
             "admin and user"
             % name,
             field='config.devices[].managed_accounts', code='distinct-names')
    _require(data["platform"] == "exos" or not managed, "device %s: managed_accounts is an Extreme Switch Engine (EXOS) field" % name,
             field='config.devices[].managed_accounts', code='managed-accounts')
    check_address = data.get("check_address")
    if check_address is not None:
        _network_text(check_address, "device %s check_address" % name, field="config.devices[].check_address",
                      code="different-address")
    _require(check_address is None or (isinstance(check_address, str) and check_address
                                        and check_address != data["address"]),
             "device %s check_address must be another address than address" % name, field='config.devices[].check_address', code='different-address')
    wlans = data.get("wlans", [])
    _require(isinstance(wlans, list) and all(isinstance(item, str) and WLAN_NAME.fullmatch(item) for item in wlans)
             and len({item.casefold() for item in wlans}) == len(wlans),
             "device %s wlans must list distinct WLAN names" % name, field='config.devices[].wlans', code='distinct-wlans')
    _require(data["platform"] == "ruckus" or not wlans, "device %s: wlans is a Ruckus Unleashed field" % name,
             field='config.devices[].wlans', code='wlans')
    _require(data["platform"] != "ruckus" or wlans, "device %s: Ruckus Unleashed needs the WLANs Admin may write (wlans)" % name,
             field='config.devices[].wlans', code='required')
    _require(data["platform"] in SINGLE_ACCOUNT_PLATFORMS or data["check_credential"] != data["credential"],
             "device %s: the check credential must be another account than the write credential" % name, field='config.devices[].check_credential', code='different-credential')
    safeguard = _integer(data.get("safeguard_seconds", 180), "safeguard_seconds", 60, SAFEGUARD_MAX_SECONDS, field="config.devices[].safeguard_seconds")
    _require(not is_fabric_engine or safeguard % 60 == 0,
             "device %s: Fabric Engine safeguard_seconds must be a whole number of minutes" % name,
             field="config.devices[].safeguard_seconds", code="integer")
    margin = _integer(data.get("confirm_margin_seconds", 45), "confirm_margin_seconds", 15, safeguard - 15, field="config.devices[].confirm_margin_seconds")
    _require(data["platform"] != "junos" or safeguard == JUNOS_SAFEGUARD_SECONDS,
             "device %s: Junos needs safeguard_seconds %d (commit confirmed %d)" % (name, JUNOS_SAFEGUARD_SECONDS, JUNOS_SAFEGUARD_SECONDS // 60),
             field="config.devices[].safeguard_seconds", code="integer")
    _require(data["platform"] != "junos" or margin >= JUNOS_MIN_CONFIRM_MARGIN_SECONDS,
             "device %s: Junos needs confirm_margin_seconds of at least %d (a commit took up to 150 s)" % (name, JUNOS_MIN_CONFIRM_MARGIN_SECONDS),
             field="config.devices[].confirm_margin_seconds", code="integer")
    policy = None
    if "audit_policy" in data:
        try:
            policy = load_policy(_absolute(data["audit_policy"], "audit_policy", field="config.devices[].audit_policy"),
                                 data["platform"])
        except (OSError, ValueError, UnicodeError):
            error = Rejected(["configuration: audit policy cannot be loaded or is invalid"])
            error.diagnostic = ("config.devices[].audit_policy", "policy")
            raise error from None
    schema_binding = data.get("schema")
    vdom = data.get("vdom")
    if "vdom" in data:
        _require(data["platform"] == "fortios" and schema_binding is None and fortios_write_scope.valid_name(vdom),
                 "vdom must name one FortiOS profile VDOM", field="config.devices[].vdom", code="vdom")
    if schema_binding is not None:
        fields = {"library","schema_sha256","calibration","calibration_sha256","vdoms"}
        _require(data["platform"] == "fortios" and isinstance(schema_binding,dict)
                 and set(schema_binding) == fields, "schema binding fields are invalid", field='config.devices[].schema', code='schema')
        for field in ("library","calibration"):
            _absolute(schema_binding[field], "schema "+field, field="config.devices[].schema." + field)
        for field in ("schema_sha256","calibration_sha256"):
            _require(isinstance(schema_binding[field],str) and re.fullmatch(r"[a-f0-9]{64}",schema_binding[field]),
                     "schema binding digest is invalid", field='config.devices[].schema', code='digest')
        domains = schema_binding["vdoms"]
        _require(isinstance(domains,list) and 1 <= len(domains) <= 64
                 and all(isinstance(x,str) and x and x.isprintable() and len(x.encode()) <= 128 and "%%" not in x for x in domains)
                 and len(set(domains)) == len(domains), "schema VDOM inventory is invalid", field='config.devices[].schema.vdoms', code='vdoms')
    adc_pin = data.get("fortiadc_https_sha256")
    _require(("fortiadc_https_port" not in data and "fortiadc_https_sha256" not in data) or
             (data["platform"] == "fortiadc" and isinstance(adc_pin, str)
              and re.fullmatch(r"[a-f0-9]{64}", adc_pin) is not None),
             "FortiADC certificate management requires a lowercase SHA-256 HTTPS certificate pin",
             field="config.devices[].fortiadc_https_sha256", code="digest")
    maintenance = data.get("fortiadc_maintenance")
    if "fortiadc_maintenance" in data:
        field = "config.devices[].fortiadc_maintenance"
        required = {"backup_file", "console_check_file"}
        _require(data["platform"] == "fortiadc" and isinstance(maintenance, dict)
                 and required <= maintenance.keys() <= required | {"firmware_planning"}
                 and type(maintenance.get("firmware_planning", False)) is bool,
                 "FortiADC maintenance requires backup and console evidence paths", field=field)
        for path in required:
            _absolute(maintenance[path], path, field=f"{field}.{path}")
    management_sources, rescue_admin = _trusthost_fields(data, accounts, check_address, opt_in)
    _require("reauth_readback_seconds" not in data or data["platform"] in ("ios", "iosxe"),
             "reauth_readback_seconds is an IOS and IOS XE field",
             field="config.devices[].reauth_readback_seconds", code="platform")
    _require("eos_boot_wait_seconds" not in data or data["platform"] == "eos",
             "eos_boot_wait_seconds is an EOS field", field="config.devices[].eos_boot_wait_seconds", code="platform")
    diagnostic_ports = data.get("isolated_diagnostic_ports", [])
    if "isolated_diagnostic_ports" in data:
        from netops_admin import ios, nxos

        physical = nxos.ETHERNET if data["platform"] == "nxos" else ios.ETHERNET
        _require(data["platform"] in (*ios.PLATFORMS, "nxos") and not protected_device
                 and isinstance(diagnostic_ports, list)
                 and all(isinstance(item, str) and physical.fullmatch(item) for item in diagnostic_ports)
                 and len(set(diagnostic_ports)) == len(diagnostic_ports),
                 "isolated_diagnostic_ports requires distinct physical Cisco ports on an isolated device",
                 field="config.devices[].isolated_diagnostic_ports")
    managed_users = data.get("junos_managed_login_users", [])
    if "junos_managed_login_users" in data:
        from .junos_management_profiles import LOGIN_NAME

        _require(data["platform"] == "junos" and isinstance(managed_users, list)
                 and all(isinstance(user, str) and LOGIN_NAME.fullmatch(user)
                         and user not in ("root", "remote") for user in managed_users)
                 and len(set(managed_users)) == len(managed_users)
                 and not {user.casefold() for user in accounts} & set(managed_users),
                 "junos_managed_login_users requires distinct Junos read-only users outside accounts",
                 field="config.devices[].junos_managed_login_users")
    reboot_window_field = "config.devices[]." + junos_maintenance.WINDOW
    _require(junos_maintenance.WINDOW not in data or data["platform"] == "junos",
             "junos_reboot_return_seconds is only available for Junos", field=reboot_window_field, code="platform")
    return Device(
        name=name, platform=data["platform"], address=data["address"],
        port=_integer(data.get("port", 22), "port", 1, 65535, field="config.devices[].port"),
        host_key_fingerprint=data["host_key_fingerprint"], vault=_absolute(data["vault"], "vault", field="config.devices[].vault"),
        credential=str(data["credential"]), firmware=firmware, safeguard_seconds=safeguard,
        confirm_margin_seconds=margin, protected={table: list(names) for table, names in protected.items()},
        legacy_ssh=legacy, accounts=tuple(accounts), check_credential=str(data["check_credential"]),
        check_address=check_address, audit_policy=policy, schema=schema_binding,
        opt_in=tuple(opt_in), wlans=tuple(wlans), host_key=public_key,
        fortiadc_https_sha256=adc_pin,
        management_sources=management_sources, rescue_admin=rescue_admin,
        protected_device=protected_device,
        reauth_readback_seconds=_integer(data.get("reauth_readback_seconds", 60), "reauth_readback_seconds", 5, 120,
                                         field="config.devices[].reauth_readback_seconds"),
        isolated_diagnostic_ports=tuple(diagnostic_ports),
        junos_managed_login_users=tuple(managed_users),
        fortiadc_maintenance=maintenance,
        managed_accounts=tuple(managed),
        junos_reboot_return_seconds=_integer(
            data.get(junos_maintenance.WINDOW, junos_maintenance.RETURN_SECONDS), junos_maintenance.WINDOW,
            junos_maintenance.MIN_RETURN_SECONDS, junos_maintenance.MAX_RETURN_SECONDS, field=reboot_window_field),
        fortios_maintenance=_fortios_maintenance(name, data),
        fabric_engine_isolated=tuple(sorted((table, key) for table, keys in isolated.items() for key in keys)),
        vdom=vdom,
        eos_boot_wait_seconds=_integer(data.get("eos_boot_wait_seconds", EOS_BOOT_WAIT_SECONDS),
                                      "eos_boot_wait_seconds", 60, 1800, field="config.devices[].eos_boot_wait_seconds"),
        fortiadc_https_port=_integer(data.get("fortiadc_https_port", 443), "fortiadc_https_port", 1, 65535,
                                    field="config.devices[].fortiadc_https_port"),
    )


def load_config(path) -> Config:
    name = shown(Path(path).name)
    try:
        raw = read_regular(path, CONFIG_MAX_BYTES)
    except (OSError, InputError) as cause:
        error = Rejected(["configuration %s cannot be read: %s" % (name, getattr(cause, "strerror", None) or cause)])
        error.diagnostic = ("config", "read")
        raise error from None
    try:
        data = loads(raw, "configuration %s" % name)
    except Rejected as error:
        error.diagnostic = ("config", "json")
        raise
    _require(isinstance(data, dict), "must be a JSON object", field='config', code='object')
    _require(not set(data) - CONFIG_FIELDS, "unknown fields %s" % sorted(set(data) - CONFIG_FIELDS), field='config', code='unknown-fields')
    _require(data.get("version") == CONFIG_VERSION, "version must be %d" % CONFIG_VERSION, field='config.version', code='version1')
    devices = data.get("devices")
    _require(isinstance(devices, dict) and devices, "devices must be a non-empty object", field='config.devices', code='nonempty-object')
    notify = data.get("notify")
    if notify is not None:
        _require(isinstance(notify, dict) and not set(notify) - NOTIFY_FIELDS and "server" in notify
                 and "topic_file" in notify, "notify needs server and topic_file only", field='config.notify', code='notify-fields')
        _network_text(notify["server"], "notify server", field="config.notify.server", code="https")
        _require(notify["server"].startswith("https://"), "notify server must use https", field='config.notify.server', code='https')
        _require(isinstance(notify.get("x509_strict", True), bool), "notify x509_strict must be true or false", field='config.notify.x509_strict', code='boolean')
        timeout = notify.get("timeout_seconds", 10)
        low, high = NOTIFY_TIMEOUT_SECONDS
        _require(isinstance(timeout, (int, float)) and not isinstance(timeout, bool) and low <= timeout <= high,
                 "notify timeout_seconds must be a number in %d..%d" % (low, high), field='config.notify.timeout_seconds', code='notify-timeout')
        notify = Notify(server=notify["server"], topic_file=_absolute(notify["topic_file"], "notify topic_file"),
                        timeout_seconds=float(timeout),
                        x509_strict=notify.get("x509_strict", True))
    limits = dict(DEFAULT_LIMITS)
    given = data.get("limits", {})
    _require(isinstance(given, dict) and not set(given) - LIMIT_FIELDS, "limits has unknown fields", field='config.limits', code='unknown-fields')
    for field, value in given.items():
        limits[field] = _integer(value, field, 1, 10 ** 6, field="config.limits." + field)
    export_status = data.get("export_status_file")
    require_audit_file = data.get("export_status_require_audit_file", False)
    _require(isinstance(require_audit_file, bool), "export_status_require_audit_file must be true or false", field='config.export_status_require_audit_file', code='boolean')
    mcp_undo = data.get("mcp_undo", False)
    _require(isinstance(mcp_undo, bool), "mcp_undo must be true or false", field='config.mcp_undo', code='boolean')
    devices = {name: _device(name, value) for name, value in devices.items()}
    lab_measurement = data.get("lab_measurement", {})
    _require(isinstance(lab_measurement, dict), "lab_measurement must map FortiOS lab devices to their SSH pins",
             field="config.lab_measurement", code="object")
    for name in lab_measurement:
        device = devices.get(name)
        _require(device is None or not device.protected_device, "lab_measurement is forbidden on a protected device",
                 field="config.lab_measurement", code="lab-protected")
        _require(device is not None and lab_device_enabled(lab_measurement, device),
                 "lab_measurement must name a configured FortiOS device and repeat its SSH pin",
                 field="config.lab_measurement", code="ssh-pin")
    return Config(
        state_dir=_absolute(data.get("state_dir"), "state_dir"),
        audit_file=_absolute(data.get("audit_file"), "audit_file"),
        export_status_file=None if export_status is None else _absolute(export_status, "export_status_file"),
        notify=notify, limits=limits,
        devices=devices,
        export_status_require_audit_file=require_audit_file,
        mcp_undo=mcp_undo,
        lab_measurement=lab_measurement,
    )
