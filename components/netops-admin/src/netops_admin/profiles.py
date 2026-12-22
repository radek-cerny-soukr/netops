from __future__ import annotations

import datetime
import json
import re
from dataclasses import dataclass

from netops_admin import plugin_host
from netops_admin import cisco_accounts, cisco_identity, cisco_port_settings, cisco_snmp_profile
from netops_admin import ruckus_management_profiles, ruckus_radio_profiles, ruckus_users
from netops_admin.endpoint_neighbors import SWITCH_CLASS
from importlib import resources

from netops_admin.errors import Rejected
from netops_core import platforms, tested

from netops_admin import eos_identity, eos_snmp_user, live_admin_builds

fortios_scoped_actions = plugin_host.exports("fortios_scoped_actions")

PLATFORMS = tuple(platforms.ADMIN_PROFILES)


def admin_os(platform: str) -> str:
    """The Core OS of an Admin platform (platforms.ADMIN_PROFILES); an unknown name stays as it is."""
    return platforms.ADMIN_PROFILES.get(platform, platform)


OPS = ("create", "update", "delete", "move")
RUNTIME_TABLES = {"fortios": fortios_scoped_actions.TABLES}
# ipv4-interface: an interface address with its mask, host bits set (FortiOS system interface ip)
LIST_TYPES = ("name-list", "mac-address-list")
# ipv6-network, ipv6-address: a compressed IPv6 prefix without host bits and a compressed IPv6 address
# secret-ref: the request names a vault item (never the secret); the device attribute in
# writes (the profile name without -ref) is written from it at the transport and never shown, stored or hashed
SECRET_REF = "secret-ref"
ATTRIBUTE_TYPES = ("ipv4-network", "ipv4-address", "ipv4-interface", "mac-address", *LIST_TYPES, "text", "integer",
                   "ipv6-network", "ipv6-address", SECRET_REF)
# the values a secret may take: printable ASCII 0x21-0x7E without the characters FortiOS CLI quoting would escape
# (", \, ?); wpa-passphrase also takes exactly 64 hexadecimal digits (a WPA2 PSK); otherwise secret_value_unsupported
SECRET_ALPHABETS = {
    "junos-token": re.compile(r"[A-Za-z0-9][A-Za-z0-9._~+@!#%^&*:=/-]*"),
    "cisco-token": re.compile(r"[A-Za-z0-9_-]+"),
    "eos-ed25519-key": eos_identity.PUBLIC_KEY,
    "fortios-printable": re.compile(r'[!#-/0-9:->@-\[\]-~]+'),
    "wpa-passphrase": re.compile(r'[!#-/0-9:->@-\[\]-~]{8,63}|[0-9A-Fa-f]{64}'),
    # ExtremeXOS CLI word: no space, quote, backslash, ? (help), # or $ (comment and script expansion forms)
    "exos-word": re.compile(r'[A-Za-z0-9_.,:;@%+=~^*!-]+'),
}
PROFILE_FIELDS = frozenset((
    "platform", "table", "versions", "ops", "key_pattern", "protected_keys", "attributes",
    "fixed", "volatile", "reserved_values", "inverse_identity_changes", "rollback_evidence", "measured",
))
ATTRIBUTE_FIELDS = frozenset((
    "type", "default", "required_on_create", "update", "unset", "referenced_update",
    "max_length", "minimum", "maximum", "forbidden_values", "pattern", "undo_to_default",
    "writes", "length", "alphabet",
))
OPTIONAL_PROFILE_FIELDS = frozenset((
    "implicit_keys", "undo_ops", "exact_versions", "table_scoped_key", "create_values", "create_position",
    "isolated_update", "provisional", "value_requires", "measured_evidence", "action",
))
# Every profile states measured explicitly; a measured profile names its live measurements, each with
# the device type and firmware it ran on (product type only), the day (or the month when only that is recorded, null
# when the record does not hold it) and the operations it covered: apply (a confirmed live write read back by the
# check account), undo (the return through Admin) and rollback (the return by the safeguard of an unconfirmed change)
EVIDENCE_FIELDS = frozenset(("platform", "version", "date", "operations"))
LAB_EVIDENCE_FIELDS = frozenset(("change_id", "device", "plan_sha256", "lab"))
EVIDENCE_OPERATIONS = ("apply", "undo", "rollback")
EVIDENCE_DATE = re.compile(r"20[0-9]{2}-[0-9]{2}(-[0-9]{2})?")
EXOS_EVIDENCE_BUILD = re.compile(r"([0-9]+(?:\.[0-9]+){3})-patch[0-9]+(?:-[0-9]+)?")
# Tables whose object is its key alone and have empty attributes: an ExtremeXOS NTP server, DNS server or DNS suffix,
# local-only virtual router or trusted DHCP server port and
# an IOS/IOS XE DHCP exclusion range or DHCP relay address. Their state is the presence of the key, so the check account
# proves only that the key exists after a create and is gone after a delete (for example EXOS show dns-client lists
# the suffix); there is no attribute value to compare.
KEY_ONLY_TABLES = {"exos": ("ntp-server", "dns-server", "dns-suffix", "virtual-router", "dhcp-trusted-port",
                            "netlogin-port"),
                   "ios": ("dhcp-exclusion", "dhcp-relay"),
                   "iosxe": ("dhcp-exclusion", "dhcp-relay"),
                   "linux": ("ip-address", "vlan", "ntp-server")}
KEY_ONLY_TABLES["linux"] += ("ssh-key",)
# a table changed only by its own operation (never by admin_apply or admin_preview)
# EOS has the PoE cycle and the port bounce
# Maintenance outside the profile tables, each with its own command and plan_sha256 approval and without an Admin undo
# (the return is the same command with the earlier value, shown by the preview); a restart and a change of the boot
# image need the operator proof of a separate console (exos_maintenance.console_checked).
MAINTENANCE = {"exos": {"exos-restore": ("restore",), "exos-maintenance": ("status", "download", "select-image", "restart")}}
MAINTENANCE_EVIDENCE = {
    "exos-restore": "use configuration NAME selects the verified saved file as the boot configuration; the write and "
                    "the check account read Config Selected back; return: use configuration with the file selected "
                    "before; the running configuration changes only with a restart.",
    "exos-maintenance": "download image into the partition that did not boot, use image PARTITION and reboot; the "
                        "write and the check account read show switch back; a restart is verified only by a later "
                        "status (Image and Config Booted equal the selected ones).",
}
ACTIONS = {"poe-cycle": ("exos", "eos", "fortios", "junos", "ios", "iosxe"), "port-bounce": ("exos", "eos", "fortios", "junos", "nxos", "ios", "iosxe")}
CISCO_EXEC_ACTIONS = {"checkpoint": "cisco-checkpoint", "upgrade": "cisco-upgrade"}


# E23 Ruckus Unleashed tables and the attributes their modules read and write
E23_ATTRIBUTES = {
    ruckus_radio_profiles.TABLE: frozenset(ruckus_radio_profiles.FIELDS),
    ruckus_management_profiles.SNMP_TABLE: frozenset(("status", "contact", "location", "ro-community-ref")),
    ruckus_management_profiles.AAA_TABLE: frozenset(("type", "ip-addr", "port")),
}
RUCKUS_PROFILE_CONTRACTS = {
    ruckus_radio_profiles.ROAMING_TABLE: (("update",), (), frozenset(ruckus_radio_profiles.ROAMING_FIELDS)),
    ruckus_users.TABLE: (("create", "update"), ("delete",), frozenset(("full-name", "role", "password-ref"))),
    ruckus_management_profiles.TRAP_TABLE: (("create",), ("delete",), frozenset(("ip-addr", "community-ref"))),
}


class ProfileError(Exception):
    pass


@dataclass(frozen=True)
class Attribute:
    name: str
    type: str
    default: str | None
    required_on_create: bool
    update: bool
    unset: bool
    referenced_update: bool
    max_length: int | None
    minimum: int | None
    maximum: int | None
    forbidden_values: tuple
    pattern: re.Pattern | None = None
    undo_to_default: bool = False
    # secret-ref only: the device attribute written, the length bounds and the alphabet of the secret value
    writes: str | None = None
    length: tuple | None = None
    alphabet: str | None = None


@dataclass(frozen=True)
class Profile:
    platform: str
    table: str
    versions: tuple
    ops: tuple
    key_pattern: re.Pattern
    protected_keys: tuple
    attributes: dict
    fixed: dict
    volatile: tuple
    reserved_values: dict
    inverse_identity_changes: dict
    rollback_evidence: str
    implicit_keys: bool = False
    undo_ops: tuple = ()
    exact_versions: bool = False
    table_scoped_key: bool = False
    create_values: dict = None
    create_position: str | None = None
    isolated_update: tuple = ()
    provisional: bool = False
    value_requires: dict = None
    measured: bool = False
    action: str | None = None
    measured_evidence: tuple = ()


@dataclass(frozen=True)
class Evidence:
    platform: str
    version: str
    date: str | None
    operations: tuple
    profile_version: str = None
    change_id: str | None = None
    device: str | None = None
    plan_sha256: str | None = None
    lab: bool = False
    neighbor_class: str | None = None


def _require(condition, message):
    if not condition:
        raise ProfileError(message)


def _strings(value, label):
    _require(isinstance(value, list) and all(isinstance(item, str) and item for item in value),
             "%s must be a list of non-empty strings" % label)
    _require(len(set(value)) == len(value), "%s holds duplicates" % label)
    return tuple(value)


def _attribute(name, data, *, secret_update=False):
    _require(isinstance(data, dict), "attribute %s must be an object" % name)
    unknown = set(data) - ATTRIBUTE_FIELDS
    _require(not unknown, "attribute %s has unknown fields: %s" % (name, sorted(unknown)))
    kind = data.get("type")
    _require(kind in ATTRIBUTE_TYPES, "attribute %s has an unknown type" % name)
    for flag in ("required_on_create", "update", "unset", "referenced_update"):
        _require(isinstance(data.get(flag), bool), "attribute %s needs boolean %s" % (name, flag))
    default = data.get("default")
    _require(default is None or isinstance(default, str), "attribute %s default must be a string" % name)
    max_length = data.get("max_length")
    minimum, maximum = data.get("minimum"), data.get("maximum")
    if kind == "text":
        _require(isinstance(max_length, int) and not isinstance(max_length, bool) and max_length > 0,
                 "text attribute %s needs max_length" % name)
    else:
        _require(max_length is None, "attribute %s: max_length is only for text" % name)
    if kind == "integer":
        _require(all(isinstance(item, int) and not isinstance(item, bool) for item in (minimum, maximum))
                 and minimum <= maximum, "integer attribute %s needs minimum <= maximum" % name)
    else:
        _require(minimum is None and maximum is None, "attribute %s: bounds are only for integers" % name)
    forbidden = _strings(data.get("forbidden_values", []), "attribute %s forbidden_values" % name)
    pattern = data.get("pattern")
    if pattern is not None:
        _require(kind == "text" and isinstance(pattern, str) and pattern.startswith("^") and pattern.endswith("$"),
                 "attribute %s: pattern must be an anchored expression of a text attribute" % name)
        try:
            pattern = re.compile(pattern)
        except re.error as exc:
            raise ProfileError("attribute %s: pattern does not compile: %s" % (name, exc)) from exc
    _require(not (data["required_on_create"] and data["unset"]),
             "attribute %s cannot be both required and unsettable" % name)
    undo_to_default = data.get("undo_to_default", False)
    _require(isinstance(undo_to_default, bool), "attribute %s: undo_to_default must be true or false" % name)
    _require(not undo_to_default or (default is not None and not data["unset"]),
             "attribute %s: undo_to_default needs a default and excludes unset" % name)
    writes, length, alphabet = _secret_ref(name, kind, data, secret_update=secret_update)
    return Attribute(
        name=name, type=kind, default=default,
        required_on_create=data["required_on_create"], update=data["update"], unset=data["unset"],
        referenced_update=data["referenced_update"], max_length=max_length,
        minimum=minimum, maximum=maximum,
        forbidden_values=tuple(item.casefold() for item in forbidden), pattern=pattern,
        undo_to_default=undo_to_default, writes=writes, length=length, alphabet=alphabet,
    )


def _secret_ref(name, kind, data, *, secret_update=False):
    """A secret is written from a vault reference with an explicit profile write path."""
    fields = ("writes", "length", "alphabet")
    if kind != SECRET_REF:
        _require(all(field not in data for field in fields), "attribute %s: %s are only for secret-ref"
                 % (name, ", ".join(fields)))
        return None, None, None
    _require(name.endswith("-ref") and len(name) > 4, "secret-ref attribute %s must end with -ref" % name)
    _require(data.get("writes") == name[:-4], "secret-ref attribute %s writes %s" % (name, name[:-4]))
    length = data.get("length")
    _require(isinstance(length, list) and len(length) == 2
             and all(isinstance(item, int) and not isinstance(item, bool) for item in length)
             and 1 <= length[0] <= length[1] <= 128, "secret-ref attribute %s needs length [minimum, maximum]" % name)
    _require(data.get("alphabet") in SECRET_ALPHABETS, "secret-ref attribute %s needs an alphabet of %s"
             % (name, sorted(SECRET_ALPHABETS)))
    _require((secret_update or not data["update"]) and not data["unset"] and not data["referenced_update"]
             and data.get("default") is None and not data.get("undo_to_default", False)
             and not data.get("forbidden_values") and data.get("pattern") is None,
             "secret-ref attribute %s is written on create only: no update, unset, default or value rules" % name)
    return data["writes"], tuple(length), data["alphabet"]


def secret_value_valid(attribute: Attribute, value) -> bool:
    """Whether a secret value read from the vault may be written (length and alphabet of the profile);
    the caller refuses another value with secret_value_unsupported and never shows it."""
    if attribute.type != SECRET_REF or not isinstance(value, str):
        return False
    minimum, maximum = attribute.length
    return (minimum <= len(value) <= maximum and SECRET_ALPHABETS[attribute.alphabet].fullmatch(value) is not None
            and (attribute.alphabet != "eos-ed25519-key" or eos_identity.public_key(value)))


def _evidence_date(date) -> bool:
    """A real calendar day (YYYY-MM-DD) or month (YYYY-MM) as the whole string, or null."""
    if date is None:
        return True
    if not isinstance(date, str) or not EVIDENCE_DATE.fullmatch(date):
        return False
    try:
        datetime.date.fromisoformat(date if len(date) == 10 else date + "-01")
    except ValueError:
        return False
    return True


def _evidence_version(version, versions, platform):
    """The profile version a measured firmware belongs to: the version itself, or on ExtremeXOS the version a build
    with a patch suffix extends (33.7.1.6-patch1-11 belongs to 33.7.1.6)."""
    if not isinstance(version, str):
        return None
    if version in versions:
        return version
    if platform != "exos":
        return None
    build = EXOS_EVIDENCE_BUILD.fullmatch(version)
    if build is not None and build[1] in versions:
        return build[1]
    return None


def _evidence(data, measured, versions) -> tuple:
    platform = data["platform"]
    if not measured:
        # an explicit null is a stated field, not a missing one
        _require("measured_evidence" not in data, "measured_evidence belongs only to a measured profile")
        return ()
    action = data.get("action")
    data = data.get("measured_evidence")
    _require(isinstance(data, list) and data, "a measured profile needs measured_evidence")
    records = []
    for item in data:
        _require(isinstance(item, dict) and set(item) - {"neighbor_class"} in (
            EVIDENCE_FIELDS, EVIDENCE_FIELDS | LAB_EVIDENCE_FIELDS),
                 "measured_evidence records need exactly %s, plus %s on lab records"
                 % (sorted(EVIDENCE_FIELDS), sorted(LAB_EVIDENCE_FIELDS)))
        _require(isinstance(item["platform"], str) and item["platform"].strip() == item["platform"] != "",
                 "measured_evidence platform must be a non-empty string")
        profile_version = _evidence_version(item["version"], versions, platform)
        _require(profile_version is not None, "measured_evidence version must be a version of the profile")
        date = item["date"]
        _require(_evidence_date(date), "measured_evidence date must be YYYY-MM-DD, YYYY-MM or null")
        operations = _strings(item["operations"], "measured_evidence operations")
        _require(operations and set(operations) <= set(EVIDENCE_OPERATIONS),
                 "measured_evidence operations must be a non-empty subset of %s" % (EVIDENCE_OPERATIONS,))
        provenance = {field: item[field] for field in LAB_EVIDENCE_FIELDS} if "lab" in item else {}
        if provenance:
            _require(item["lab"] is True, "measured_evidence lab must be true")
            for field, pattern in (("change_id", r"[0-9a-f]{32}"), ("device", r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"),
                                   ("plan_sha256", r"[0-9a-f]{64}")):
                _require(isinstance(item[field], str) and re.fullmatch(pattern, item[field]) is not None,
                         "measured_evidence has invalid lab %s" % field)
        if "neighbor_class" in item:
            _require(action in ACTIONS and platform in ACTIONS[action] and platform != "fortios"
                     and item["neighbor_class"] == SWITCH_CLASS,
                     "measured_evidence neighbor_class must be downstream_switch on a supported port action")
        records.append(Evidence(item["platform"], item["version"], date, operations, profile_version,
                                neighbor_class=item.get("neighbor_class"), **provenance))
    _require(any("apply" in record.operations for record in records),
             "measured_evidence needs a live write (apply)")
    return tuple(records)


def parse_profile(data) -> Profile:
    _require(isinstance(data, dict), "profile must be an object")
    _require(PROFILE_FIELDS <= set(data) <= PROFILE_FIELDS | OPTIONAL_PROFILE_FIELDS,
             "profile fields differ: missing %s, unknown %s"
             % (sorted(PROFILE_FIELDS - set(data)), sorted(set(data) - PROFILE_FIELDS - OPTIONAL_PROFILE_FIELDS)))
    implicit = data.get("implicit_keys", False)
    _require(isinstance(implicit, bool), "implicit_keys must be true or false")
    _require(not implicit or tuple(data["ops"]) == ("update",),
             "a table whose objects always exist allows update only")
    _require(data["platform"] in PLATFORMS, "unknown platform")
    _require(isinstance(data["table"], str) and data["table"], "table must be a non-empty string")
    versions = _strings(data["versions"], "versions")
    _require(versions, "a profile needs at least one tested version")
    ops = _strings(data["ops"], "ops")
    save_profile = data["platform"] in ("eos", "nxos", "ios", "iosxe", "fabric_engine") and data["table"] == "startup-config"
    if save_profile:
        _require(ops == ("save",), "startup-config has only the save operation")
    else:
        _require(set(ops) <= set(OPS) and ops, "ops must be a subset of %s" % (OPS,))
    _require(isinstance(data["key_pattern"], str), "key_pattern must be a string")
    try:
        key_pattern = re.compile(data["key_pattern"])
    except re.error as exc:
        raise ProfileError("key_pattern does not compile: %s" % exc) from exc
    _require(key_pattern.pattern.startswith("^") and key_pattern.pattern.endswith("$"),
             "key_pattern must be anchored")
    attributes_data = data["attributes"]
    attribute_free = (save_profile or (data["platform"], data["table"]) == ("eos", "syslog-host")
                      or (data["platform"] in ("ios", "iosxe") and data["table"] in ("ntp-server", "syslog-host")))
    key_only = data["table"] in KEY_ONLY_TABLES.get(data["platform"], ())
    _require(isinstance(attributes_data, dict) and (not attributes_data if attribute_free else
             attributes_data or key_only or data["platform"] == "fabric_engine"),
             "attribute-free operations need empty attributes" if attribute_free else
             "attributes must be a non-empty object")
    account = cisco_accounts.supports(data["platform"], data["table"]) and data["table"] in (
        cisco_accounts.USER, eos_identity.KEY)
    account_slot = cisco_accounts.secret_slot(data["platform"], data["table"], "update")
    eos_snmp = (data["platform"], data["table"]) == ("eos", eos_snmp_user.TABLE)
    is_extreme = data["platform"] in ("exos", "fabric_engine")
    attributes = {name: _attribute(name, value, secret_update=(is_extreme
                                                              or eos_snmp or account and name == account_slot + "-ref"))
                  for name, value in attributes_data.items()}
    fixed = data["fixed"]
    _require(isinstance(fixed, dict) and all(isinstance(v, str) for v in fixed.values()),
             "fixed must map attribute names to strings")
    volatile = _strings(data["volatile"], "volatile")
    overlap = (set(attributes) & set(fixed)) | (set(attributes) & set(volatile)) | (set(fixed) & set(volatile))
    _require(not overlap, "an attribute is listed twice: %s" % sorted(overlap))
    reserved = data["reserved_values"]
    _require(isinstance(reserved, dict), "reserved_values must be an object")
    for name, values in reserved.items():
        _require(name in attributes, "reserved_values names an unknown attribute: %s" % name)
        _strings(values, "reserved_values %s" % name)
    identity = data["inverse_identity_changes"]
    _require(isinstance(identity, dict) and set(identity) <= set(OPS), "inverse_identity_changes is invalid")
    for op, names in identity.items():
        _require(set(_strings(names, "inverse_identity_changes %s" % op)) <= set(volatile),
                 "an identity change must be a volatile attribute")
    _require(isinstance(data["rollback_evidence"], str) and data["rollback_evidence"],
             "rollback_evidence must describe the rollback evidence")
    undo_ops = _strings(data.get("undo_ops", []), "undo_ops")
    _require(set(undo_ops) <= set(OPS), "undo_ops must be a subset of %s" % (OPS,))
    exact = data.get("exact_versions", False)
    scoped = data.get("table_scoped_key", False)
    provisional = data.get("provisional", False)
    _require(all(isinstance(flag, bool) for flag in (exact, scoped, provisional)),
             "exact_versions, table_scoped_key and provisional must be true or false")
    from netops_admin import junos_aaa
    from netops_admin.fortinet_execution import fortiadc_snmp

    junos_target = data["platform"] == "junos" and data["table"] in junos_aaa.TARGETS
    cisco_snmp = data["platform"] in cisco_port_settings.PLATFORMS and data["table"] == cisco_snmp_profile.USER
    adc_snmp = (data["platform"], data["table"]) == ("fortiadc", fortiadc_snmp.TABLE)
    _require(data["platform"] == "fortios" or is_extreme or cisco_snmp or adc_snmp or eos_snmp or account or junos_target
             or all(item.type != SECRET_REF for item in attributes.values()),
             "secret-ref attributes require a supported vault-backed profile")
    if junos_target:
        _require({item.writes for item in attributes.values() if item.type == SECRET_REF} == {"secret"},
                 "Junos AAA targets require one secret slot")
    if cisco_snmp or adc_snmp or eos_snmp:
        slots = (eos_snmp_user.SLOTS if eos_snmp else
                 fortiadc_snmp.SLOTS if adc_snmp else cisco_snmp_profile.USER_SLOTS)
        _require({item.writes for item in attributes.values() if item.type == SECRET_REF}
                 == set(slots), "SNMPv3 users require both secret slots")
    if account:
        _require({item.writes for item in attributes.values() if item.type == SECRET_REF}
                 == {account_slot}, "local identity profiles require their dedicated credential slot")
    _require(not any(item.type == SECRET_REF for item in attributes.values())
             or not (set(volatile) | set(fixed)) & {item.writes for item in attributes.values()},
             "the device attribute of a secret-ref cannot also be fixed or volatile")
    measured = data["measured"]
    _require(isinstance(measured, bool), "measured must be true or false")
    evidence = _evidence(data, measured, versions)
    action = data.get("action")
    _require(action is None or (action in ACTIONS and data["platform"] in ACTIONS[action]),
             "action must name an operation of the platform: %s" % sorted(ACTIONS))
    create_values = data.get("create_values")
    if create_values is not None:
        _require("create" in ops and isinstance(create_values, dict) and create_values
                 and all(name in attributes and isinstance(value, str) and value
                         for name, value in create_values.items()),
                 "create_values must give strings for profile attributes of a creatable table")
    position = data.get("create_position")
    _require(position in (None, "last"), "create_position must be last")
    _require(position is None or "create" in ops, "create_position needs the create operation")
    isolated = _strings(data.get("isolated_update", []), "isolated_update")
    _require(all(name in attributes and attributes[name].update for name in isolated),
             "isolated_update names an attribute that cannot be updated")
    _require(not isolated or all(attributes[name].undo_to_default or attributes[name].default is not None
                                 for name in isolated),
             "an isolated attribute needs a default to return to")
    requires = data.get("value_requires", {})
    _require(isinstance(requires, dict) and all(
        name in attributes and isinstance(values, dict) and values and all(
            isinstance(value, str) and isinstance(needed, list) and needed
            and all(isinstance(other, str) and other in attributes and other > name for other in needed)
            for value, needed in values.items())
        for name, values in requires.items()),
        "value_requires must map a profile attribute and value to later profile attributes")
    return Profile(
        platform=data["platform"], table=data["table"], versions=versions, ops=ops,
        key_pattern=key_pattern, protected_keys=_strings(data["protected_keys"], "protected_keys"),
        attributes=attributes, fixed=dict(fixed), volatile=volatile,
        reserved_values={name: tuple(values) for name, values in reserved.items()},
        inverse_identity_changes={op: tuple(names) for op, names in identity.items()},
        rollback_evidence=data["rollback_evidence"], implicit_keys=implicit,
        undo_ops=undo_ops, exact_versions=exact, table_scoped_key=scoped,
        create_values=None if create_values is None else dict(create_values),
        create_position=position, isolated_update=isolated, provisional=provisional,
        value_requires={name: {value: tuple(needed) for value, needed in values.items()}
                        for name, values in requires.items()} or None,
        measured=measured, action=action, measured_evidence=evidence,
    )


def profile_sources():
    directory = _role_directory()
    plan = resources.files(plugin_host.xt_layer("plan")) / "profiles"
    sources = (directory, plan) if directory.is_dir() else (plan,)
    entries = [(p.name, None, None, p) for source in sources
               for p in source.iterdir() if p.name.endswith(".json")]
    return sorted([*entries, *plugin_host.profile_files()], key=lambda item: item[0])


def check_secret_profiles(profiles: dict) -> None:
    """Check secret-ref write slots against the owning platform's registry."""
    from netops_admin import junos_aaa
    from netops_admin.fortinet_execution import fortiadc_snmp

    aaa = plugin_host.xt_layer("plan.exos_aaa")
    _ft = plugin_host.exports("fortios_tables")
    RegistryError = _ft.RegistryError
    for (platform, table), profile in profiles.items():
        if platform == "fortios":
            continue
        writes = _ft._secret_writes(profile)
        if platform == "exos":
            declared = tuple(sorted(aaa.SECRET_TABLES.get(table, ())))
            if writes != declared:
                raise RegistryError("profile exos %r: its secret-ref attributes write %s, exos_aaa declares %s"
                                    % (table, ", ".join(writes) or "none", ", ".join(declared) or "none"))
            continue
        if platform in cisco_port_settings.PLATFORMS and table == cisco_snmp_profile.USER:
            if writes != tuple(sorted(cisco_snmp_profile.USER_SLOTS)):
                raise RegistryError("Cisco SNMPv3 users require both secret slots")
            continue
        if (platform, table) == ("fortiadc", fortiadc_snmp.TABLE):
            if writes != tuple(sorted(fortiadc_snmp.SLOTS)):
                raise RegistryError("FortiADC SNMPv3 users require both secret slots")
            continue
        if (platform, table) == ("eos", eos_snmp_user.TABLE):
            if writes != tuple(sorted(eos_snmp_user.SLOTS)):
                raise RegistryError("EOS SNMPv3 users require both secret slots")
            continue
        if cisco_accounts.supports(platform, table):
            slot = cisco_accounts.secret_slot(platform, table, "update")
            if writes != ((slot,) if slot else ()):
                raise RegistryError("local identity profile disagrees with its secret slots")
            continue
        if platform == "junos" and table in junos_aaa.TARGETS:
            if writes != ("secret",):
                raise RegistryError("Junos AAA targets require one secret slot")
            continue
        if writes:
            raise RegistryError("profile %s %r: a secret-ref attribute needs a registered FortiOS table"
                                % (platform, table))
    _ft.check_secret_profiles(profiles)


def _role_directory():
    return resources.files("netops_admin") / "profiles"


def _check_role_profiles(profiles):
    """Only installations shipping the role catalog must include its Cisco and Junos tables."""
    from netops_admin import cisco_routing, junos, junos_aaa

    missing = cisco_routing.profile_keys() - profiles.keys()
    if missing:
        raise ProfileError("missing scoped Cisco profiles: %s" % sorted(missing))

    for table, obj in {**junos.ADMIN_PROFILES, junos.srx.VPN: junos.srx.VPN_OBJECT}.items():
        profile = profiles.get(("junos", table))
        expected = set(obj.leaves) | ({junos_aaa.REF} if table in junos_aaa.TARGETS else set())
        if profile is None or profile.attributes.keys() != expected or profile.implicit_keys != obj.implicit:
            raise ProfileError("Junos profile %s disagrees with its configuration leaves" % table)


def load_profiles() -> dict:
    profiles = {}
    for filename, platform, table, entry in profile_sources():
        try:
            document = (plugin_host.native("profile:" + table, platform) if platform else
                        json.loads(entry.read_text(encoding="utf-8")))
            profile = parse_profile(document)
        except (ValueError, ProfileError) as exc:
            raise ProfileError("%s: %s" % (entry.name, exc)) from exc
        if profile.platform == "fortios" and profile.isolated_update:
            fortios_tables = plugin_host.exports("fortios_tables")
            try:
                fortios_tables.check_profile(profile)
            except Rejected as exc:
                raise ProfileError("%s: %s" % (entry.name, "; ".join(exc.reasons))) from None
        if profile.platform in cisco_port_settings.PLATFORMS and profile.table in cisco_port_settings.TABLES:
            _require(profile.ops == ("update",) and profile.table_scoped_key and
                     set(profile.attributes) == cisco_port_settings.attributes(profile.platform, profile.table),
                     "%s: Cisco port profile and adapter disagree" % entry.name)
        if profile.platform in cisco_port_settings.PLATFORMS and profile.table in cisco_identity.TABLES:
            _require(cisco_identity.supports(profile.platform, profile.table) and profile.table_scoped_key,
                     "%s: Cisco identity profile and adapter disagree" % entry.name)
        if profile.platform == "ruckus" and profile.table in E23_ATTRIBUTES:
            _require(profile.ops == ("update",) and profile.table_scoped_key and not profile.measured
                     and set(profile.attributes) == E23_ATTRIBUTES[profile.table],
                     "%s: Ruckus E23 profile and adapter disagree" % entry.name)
        if profile.platform == "ruckus" and profile.table in RUCKUS_PROFILE_CONTRACTS:
            ops, undo_ops, attributes = RUCKUS_PROFILE_CONTRACTS[profile.table]
            _require((profile.ops, profile.undo_ops, set(profile.attributes)) == (ops, undo_ops, attributes)
                     and profile.table_scoped_key, "%s: Ruckus profile and adapter disagree" % entry.name)
        identity = (profile.platform, profile.table)
        if identity in profiles:
            raise ProfileError("two profiles for %s %s" % identity)
        profiles[identity] = profile
    if _role_directory().is_dir():
        _check_role_profiles(profiles)
    # A mismatch between registry secret_attrs and secret-ref writes in either direction raises RegistryError.
    check_secret_profiles(profiles)
    fabric_profiles = {table: profile for (platform, table), profile in profiles.items()
                       if platform == "fabric_engine" and table != "startup-config"}
    advertised = {}
    for domain in fabric_engine_domains():
        if not domain.ADMIN_LIVE_OPERATIONS.keys() <= domain.ADMIN_PROFILES:
            raise ProfileError("Fabric Engine live operations require a registered domain profile")
        for table in domain.ADMIN_PROFILES:
            if table in advertised:
                raise ProfileError("multiple Fabric Engine domain adapters for %s" % table)
            advertised[table] = domain.ADMIN_LIVE_OPERATIONS.get(table, ())
    if set(fabric_profiles) != set(advertised) or any(
        not set(ops) <= set(fabric_profiles[table].ops) for table, ops in advertised.items()
    ):
        raise ProfileError("Fabric Engine profiles and their domain registrations disagree")
    return profiles


def fabric_engine_domains():
    """Load the registered adapters after the shared profile types are defined."""
    fabric_engine_services = plugin_host.xt_layer("plan.fabric_engine_services")
    fabric_engine_accounts = plugin_host.xt_layer("plan.fabric_engine_accounts")
    fabric_engine_fabric = plugin_host.xt_layer("plan.fabric_engine_fabric")

    fabric_engine_l2 = plugin_host.xt_layer("plan.fabric_engine_l2")
    fabric_engine_l3 = plugin_host.xt_layer("plan.fabric_engine_l3")

    yield from (fabric_engine_l2, fabric_engine_l3, fabric_engine_fabric,
                fabric_engine_services, fabric_engine_accounts)


def fabric_engine_domain(table):
    """A domain advertises its profile tables as keys in ADMIN_PROFILES."""
    matches = [domain for domain in fabric_engine_domains() if table in getattr(domain, "ADMIN_PROFILES", ())]
    if len(matches) > 1:
        raise ProfileError("multiple Fabric Engine domain adapters for %s" % table)
    return matches[0] if matches else None


def find_profile(platform: str, table: str, firmware: str) -> Profile:
    """The profile of a table. The firmware is not a gate: profile.versions lists the tested versions and
    firmware_support() reports a version outside them as untested; there is one profile per platform and table, so
    it is also the nearest profile of the OS family for any version."""
    profile = load_profiles().get((platform, table))
    if profile is None:
        raise Rejected(["no profile for %s table %r" % (platform, table)])
    return profile


PLATFORM_NAMES = {"fortios": "FortiOS", "exos": platforms.display_name("exos"), "eos": "Arista EOS",
                  "ios": "Cisco IOS", "iosxe": "Cisco IOS XE", "fortiadc": "FortiADC", "nxos": "Cisco NX-OS",
                  "junos": "Junos", "ruckus": "Ruckus Unleashed",
                  "fabric_engine": platforms.display_name("fabric_engine"),
                  "ruckus_zoneflex": "Ruckus ZoneFlex standalone", "linux": "Linux"}


@dataclass(frozen=True)
class ProfileOperation:
    """One fresh snapshot and its requested operation, never serialized into the plan."""

    profile: Profile
    operation: str
    firmware: str | None
    identity: platforms.DeviceIdentity

    def support(self, *, unmeasured_operation=False, unmeasured_change=False):
        # A field or key outside the measurement cannot inherit even operation-specific evidence.
        return firmware_support(
            self.profile, self.firmware, unmeasured_operation=unmeasured_operation or unmeasured_change,
            model=self.identity.model if self.identity.os == "exos" else None,
            operation=self.operation if unmeasured_operation and not unmeasured_change else None,
        )


def profile_operation(platform, table, firmware, operation, *, model=None):
    # Match tested.support: an unreadable observation has no version to parse.
    if not isinstance(firmware, str):
        firmware = None
    profile = find_profile(platform, table, firmware)
    os = platforms.ADMIN_PROFILES[profile.platform]
    identity = platforms.device_identity(os, firmware, model)
    return ProfileOperation(profile, operation, firmware, identity)


def firmware_support(profile: Profile, firmware, *, unmeasured_operation=False, model=None, operation=None) -> dict:
    """tested/untested/unknown of the firmware against the tested versions of the profile (netops_core.tested) and
    the builds with live Admin evidence of its table (live_admin_builds; the profile files stay unchanged because
    they are part of the enrollment binding). model, the System Type of an ExtremeXOS device, selects the
    (model, build) entries of universal hardware; the result names no model.

    It carries no message: an operation without a live measurement is untested with no tested versions,
    and docs/verified-support.md describes the measured scope. A profile with measured false counts only the builds
    of its live Admin evidence; on any other build it stays untested with no tested versions. An unmeasured
    operation that names itself (operation, such as "update") counts as tested only on the builds of its own live
    Admin evidence (live_admin_builds.operation_versions); on any other build it stays untested with no tested
    versions."""
    name = PLATFORM_NAMES[profile.platform]
    function = "the Admin profile %s %r" % (profile.platform, profile.table)
    if unmeasured_operation and operation is not None and firmware:
        live = live_admin_builds.operation_versions(profile.platform, profile.table, operation)
        support = live_admin_builds.support(name, firmware, live, model=model, function=function) if live else None
        if tested.is_tested(support):
            return support
    if not profile.measured and not unmeasured_operation and firmware:
        live = live_admin_builds.versions(profile.platform, profile.table, ())
        support = live_admin_builds.support(name, firmware, live, model=model, function=function) if live else None
        if tested.is_tested(support):
            return support
    if not profile.measured or unmeasured_operation:
        status = tested.UNTESTED if firmware else tested.UNKNOWN
        return {"status": status, "platform": PLATFORM_NAMES[profile.platform], "device_version": firmware,
                "model": None, "tested_versions": [], "message": None}
    return live_admin_builds.support(name, firmware,
                                     live_admin_builds.versions(profile.platform, profile.table, profile.versions),
                                     model=model, function=function)
