"""Typed projection of the FortiSwitch audit steps and the rule dependency contract.

Contract (the collector, the redaction tests and the checks build on it):

``project(answers, serial, known_switches=(), offline=False)`` takes the terminal transcript of
every step of :func:`fortiswitch_audit.ssh_steps` keyed by step section (or a
:class:`fortiswitch_audit.StepAnswer` for a step the session ended) and returns
``Snapshot(facts, gaps)``.

* ``facts`` maps a fact path from :data:`FACTS` to a typed value. Network information is kept as
  the device printed it (maintainer rule: no network information is sanitized): addresses, MAC
  addresses, host names, VLANs, ports and their descriptions, profile and policy names, protocol
  states, syslog targets, SNMP hosts, LLDP neighbours (system name, port ID, capabilities and the
  management addresses of ``neighbors-detail``) and custom-command bodies. Only credentials are masked, and only their value: a password (``ENC ...``
  on FortiOS 7.6, ``*`` on 8.0) is kept as presence, an SNMP community name never (``name_present``
  only); in custom-command bodies the values of secret fields are replaced by :data:`MASK`.
* ``gaps`` maps a fact path, ``<map fact>.<item>.<field>`` for a field of one item of
  :data:`MAP_FACTS`, or ``<record fact>.<field>`` for a field of :data:`RECORD_FACTS`, to a reason
  from :data:`GAP_REASONS`. A path is in ``facts`` or in ``gaps``, never in both. A failed step
  gives every dependent fact the step reason (``permission-denied``, ``command-rejected``,
  ``truncated``, ``unrecognized-output``, ``invalid-utf8`` and the session reasons ``pager``,
  ``timeout``, ``output-limit``, ``transport-error``); a step without an answer gives
  ``not-collected``, or ``offline-no-operational-state`` for the operational steps of an
  offline run. A complete managed-switch table without the requested serial gives
  ``switch-not-managed``.
* Defaults are never assumed. A field missing from a complete record is ``field-absent``. A missing
  or enabled per-switch override (SNMP community/user, switch-log, storm-control) leaves the
  effective value ``effective-value-unresolved``, also when the global table was not readable;
  the enabled branches were not verified live. The only absence read as content is the
  ``config custom-command`` block of a complete managed-switch record of the requested serial
  (``set sn`` printed): FortiOS does not print an empty one.
* HA role: ``get system status``, the own serial in ``get system ha status`` and the prompt
  must agree. On an HA secondary the configuration is evaluated, while the operational facts,
  the switch firmware and the LLDP evidence of port roles have the gap ``ha-secondary``; when the
  signals disagree, ``controller.ha_role`` and the same facts have ``ha-role-conflict``. A switch
  that the controller reports offline gives ``switch-offline``. A controller whose VDOM
  configuration is not ``disable`` has ``controller.vdom`` = ``vdom-unverified``, which blocks
  every rule.
* PoE fields of a port with ``poe-capable 0`` are omitted without a gap: the rule is then
  ``not-applicable: no-poe-hardware`` (:data:`NOT_APPLICABLE`).

:data:`RULES` lists for each of the 27 catalog rules the facts it reads, the steps behind them
(derived from :data:`FACT_SOURCES`), the management-policy keys, the port scope and the reasons
its inputs can be missing for; :func:`outcome` turns a reason into ``not-evaluated`` or
``not-applicable``. :func:`port_role` resolves the role of a port for rules with
``ports == "access"``. :func:`step_projection` is the part of a snapshot that one step
contributes; channel events hash it instead of the wire answer.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from netops_core import jsontext
from netops_core.formats import ParseError

from . import fortiswitch_audit as audit
from ..identity import fortios as l1_fortios

FORMAT = "fortiswitch-audit-v1"

STEP_REASONS = ("permission-denied", "command-rejected", "truncated", "pager", "unrecognized-output", "invalid-utf8",
                "timeout", "output-limit", "transport-error")
PROJECTION_REASONS = (
    "not-collected", "field-absent", "effective-value-unresolved", "port-role-unproven", "ha-secondary",
    "ha-role-conflict", "offline-no-operational-state", "firmware-unverified", "switch-offline", "vdom-unverified",
    "switch-not-managed",
)
GAP_REASONS = STEP_REASONS + PROJECTION_REASONS
NOT_APPLICABLE = ("no-poe-hardware",)

SEVERITIES = ("emergency", "alert", "critical", "error", "warning", "notification", "information", "debug")
SECURITY_LEVELS = ("no-auth-no-priv", "auth-no-priv", "auth-priv")
STP_FLAGS = audit.STP_FLAGS
NEIGHBORS = ("none", "controller", "managed-switch", "other")
VOICE_POLICIES = ("voice", "voice-signaling", "guest-voice", "guest-voice-signaling", "softphone-voice")
ENABLE = {"enable": True, "disable": False}
ENABLED = {"enabled": True, "disabled": False}
# Replaces the value of a secret field inside a custom-command body.
MASK = "<masked>"


def _text(pattern):
    compiled = re.compile(pattern)
    return lambda value: isinstance(value, str) and compiled.fullmatch(value) is not None


NAME = _text(r"[^\x00-\x1f\x7f]{0,79}")
TEXT = _text(r"[^\x00-\x1f\x7f]{0,1023}")
BODY = _text(r"[^\x00-\x08\x0b-\x1f\x7f]{0,4095}")
TOKEN = _text(r"[a-z0-9-]{1,32}")
TOKEN_UPPER = _text(r"[A-Z][A-Z-]{0,31}")
VERSION = _text(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")
BUILD = _text(r"[0-9]{1,6}")


def _bool(value):
    return type(value) is bool


def _one_of(*values):
    return lambda value: isinstance(value, str) and value in values


def _list(item, limit=4096):
    return lambda value: isinstance(value, list) and len(value) <= limit and all(item(entry) for entry in value)


def _record(fields, required=None):
    required = tuple(fields) if required is None else required
    return lambda value: (isinstance(value, dict) and value.keys() <= fields.keys() and set(required) <= value.keys()
                          and all(fields[key](entry) for key, entry in value.items()))


def _map(item, limit=4096):
    return lambda value: isinstance(value, dict) and len(value) <= limit and all(
        NAME(key) and key and item(entry) for key, entry in value.items())


# Port fact -> (CLI field of `config ports`, value map; None keeps a validated name).
PORT_FIELDS = {
    "status_up": ("status", {"up": True, "down": False}),
    "stp_enabled": ("stp-state", ENABLED),
    "edge_port": ("edge-port", ENABLE),
    "bpdu_guard": ("stp-bpdu-guard", ENABLED),
    "loop_guard": ("loop-guard", ENABLED),
    "storm_control_policy": ("storm-control-policy", None),
    "vlan": ("vlan", None),
    "lldp_tx": ("lldp-status", {"tx-rx": True, "tx-only": True, "rx-only": False, "disable": False}),
    "lldp_profile": ("lldp-profile", None),
    "port_security_policy": ("port-security-policy", None),
    "access_mode": ("access-mode", {mode: mode for mode in ("static", "nac", "dynamic", "normal")}),
    "dhcp_trusted": ("dhcp-snooping", {"trusted": True, "untrusted": False}),
    "ip_source_guard": ("ip-source-guard", ENABLE),
    "mac": ("mac-addr", None),
    "poe_capable": ("poe-capable", {"0": False, "1": True}),
    "poe_enabled": ("poe-status", ENABLE),
    "poe_pre_standard": ("poe-pre-standard-detection", ENABLE),
    # A network value kept as printed (an empty `''` is an empty description).
    "description": ("description", None),
}
POE_FIELDS = ("poe_enabled", "poe_pre_standard")
PORT_VALIDATORS = {
    name: (NAME if values is None else (lambda value, allowed=tuple(values.values()): value in allowed
                                         and type(value) is type(allowed[0])))
    for name, (_field, values) in PORT_FIELDS.items()
}
PORT_VALIDATORS["description"] = TEXT

HOST = _record({"id": NAME, "ip": TEXT}, ("id",))
COMMUNITY = _record({"name_present": _bool, "status": _bool, "query_v1": _bool, "query_v2c": _bool,
                     "any_host": _bool, "hosts": _list(HOST)})
USER = _record({"name": NAME, "queries": _bool, "security_level": _one_of(*SECURITY_LEVELS),
                "auth_pwd_present": _bool, "priv_pwd_present": _bool}, ("name", "queries", "security_level"))
SWITCH_RELEASE = _record({"model": _text(r"FortiSwitch-[0-9A-Za-z-]{1,40}"), "version": VERSION, "build": BUILD})
REMOTE_LOG_FIELDS = {"status": _bool, "server": TEXT, "server_present": _bool, "severity": _one_of(*SEVERITIES),
                     "port": TEXT, "facility": TEXT}
SWITCH_LOG_FIELDS = {"status": _bool, "severity": _one_of(*SEVERITIES)}
PROFILE_FIELDS = {"auto_isl": _bool, "med_voice": _bool}
NAC_FIELDS = {"open_auth": _bool}
VLAN_FIELDS = {"vlanid": lambda value: type(value) is int and 1 <= value <= 4094, "dhcp_snooping": _bool,
               "ip": TEXT}
LLDP_FIELDS = {"up": _bool, "neighbor": _one_of(*NEIGHBORS), "bridge": _bool, "system_name": TEXT, "port_id": TEXT,
               "capability": TEXT, "med_type": TEXT, "ttl": TEXT,
               "neighbor_count": lambda value: type(value) is int and value >= 2}
# One LLDP neighbour of `neighbors-detail` as printed (network values, never sanitized).
NEIGHBOR_DETAIL = _record({"chassis_id": TEXT, "port_id": TEXT, "system_name": TEXT,
                           "management_addresses": _list(TEXT, 16)}, ("chassis_id", "port_id", "management_addresses"))

FACTS = {
    "controller.model": _text(r"FortiGate-[0-9A-Za-z-]{1,40}"),
    "controller.version": VERSION,
    "controller.build": BUILD,
    "controller.ha_role": _one_of("standalone", "primary", "secondary"),
    "controller.vdom": _one_of("disabled"),
    "controller.custom_commands": _list(NAME),
    "controller.custom_command_bodies": _map(BODY),
    "switch.serial": _text(audit.SERIAL.pattern),
    "switch.firmware": SWITCH_RELEASE,
    "switch.custom_commands": _list(NAME),
    "mgmt.allowaccess": _record({"mgmt": _list(TOKEN, 64), "internal": _list(TOKEN, 64)}),
    "mgmt.access_profile": NAME,
    "aaa.switch_profile": NAME,
    "aaa.login_passwd_override": _bool,
    "aaa.login_passwd_present": _bool,
    "snmp.communities": _list(COMMUNITY),
    "snmp.users": _list(USER),
    "logging.switch_log": _record(SWITCH_LOG_FIELDS, ("status",)),
    "logging.remote_log": _map(_record(REMOTE_LOG_FIELDS, ())),
    "l2.storm_control_broadcast": _bool,
    "l2.storm_control_policies": _map(_one_of("global", "override", "disabled")),
    "lldp.profiles": _map(_record(PROFILE_FIELDS, ())),
    "nac.policies": _map(_record(NAC_FIELDS, ())),
    "fortilink.vlans": _map(_record(VLAN_FIELDS, ())),
    "ports": _map(_record(PORT_VALIDATORS, ())),
    "ops.stp_flags": _map(_list(_one_of(*STP_FLAGS), len(STP_FLAGS))),
    "ops.stp_ports": _map(_record({"role": TOKEN_UPPER, "state": TOKEN_UPPER})),
    "ops.port_link": _map(_record({"admin_up": _bool, "link_up": _bool, "mac": TEXT}, ("admin_up", "link_up"))),
    "ops.lldp": _map(_record(LLDP_FIELDS, ("up", "neighbor", "bridge"))),
    "ops.lldp_neighbors": _map(_list(NEIGHBOR_DETAIL, 64)),
}
# Facts whose items may lack single fields; such a field has the gap `<fact>.<item>.<field>`.
MAP_FACTS = {
    "ports": PORT_FIELDS, "lldp.profiles": PROFILE_FIELDS, "nac.policies": NAC_FIELDS,
    "fortilink.vlans": VLAN_FIELDS, "logging.remote_log": REMOTE_LOG_FIELDS,
}
# Record facts whose single fields may be missing; such a field has the gap `<fact>.<field>`.
RECORD_FACTS = {"logging.switch_log": SWITCH_LOG_FIELDS}

S = audit
FACT_SOURCES = {
    "controller.model": (S.STATUS,), "controller.version": (S.STATUS,), "controller.build": (S.STATUS,),
    "controller.ha_role": (S.STATUS,), "controller.vdom": (S.STATUS,),
    "controller.custom_commands": (S.CUSTOM_COMMAND,), "controller.custom_command_bodies": (S.CUSTOM_COMMAND,),
    "switch.serial": (S.MANAGED_SWITCH,), "switch.firmware": (S.D_STATUS,),
    "switch.custom_commands": (S.MANAGED_SWITCH,),
    "mgmt.allowaccess": (S.MANAGED_SWITCH, S.LOCAL_ACCESS), "mgmt.access_profile": (S.MANAGED_SWITCH,),
    "aaa.switch_profile": (S.MANAGED_SWITCH,),
    "aaa.login_passwd_override": (S.MANAGED_SWITCH, S.SWITCH_PROFILE),
    "aaa.login_passwd_present": (S.MANAGED_SWITCH, S.SWITCH_PROFILE),
    "snmp.communities": (S.MANAGED_SWITCH, S.SNMP_COMMUNITY), "snmp.users": (S.MANAGED_SWITCH, S.SNMP_USER),
    "logging.switch_log": (S.MANAGED_SWITCH, S.SWITCH_LOG), "logging.remote_log": (S.REMOTE_LOG,),
    "l2.storm_control_broadcast": (S.MANAGED_SWITCH, S.STORM_CONTROL),
    "l2.storm_control_policies": (S.STORM_CONTROL_POLICY,),
    "lldp.profiles": (S.LLDP_PROFILE,), "nac.policies": (S.DOT1X_POLICY,), "fortilink.vlans": (S.INTERFACE,),
    "ports": (S.MANAGED_SWITCH,),
    "ops.stp_flags": (S.D_STP,), "ops.stp_ports": (S.D_STP,), "ops.port_link": (S.D_PORT_STATS,),
    "ops.lldp": (S.D_LLDP,), "ops.lldp_neighbors": (S.D_LLDP_DETAIL,),
}
OPERATIONAL_FACTS = ("switch.firmware", "ops.stp_flags", "ops.stp_ports", "ops.port_link", "ops.lldp",
                     "ops.lldp_neighbors")


@dataclass(frozen=True)
class Dependency:
    """What one rule reads and what a missing input means.

    ``facts`` are fact paths; ``ports.*.<field>`` is one field of every port in scope. ``ports``
    is the port scope: ``access`` (ports whose role :func:`port_role` proves as access; other
    ports get ``port-role-unproven`` or the gap of ``ops.lldp`` one by one, the rule still runs on
    the proven ports), ``unused`` (ports listed in the ``unused_ports`` policy), ``outside-voice``
    (ports outside ``voice_ports``), ``referenced`` (ports referencing the evaluated object),
    ``all`` (every port of the switch) or ``""`` for a switch-level rule. ``reasons`` are the
    rule-specific reasons for a missing input; every rule can in addition be blocked by a step
    reason of :data:`STEP_REASONS`, ``not-collected``, ``switch-not-managed`` (rules reading the
    managed-switch record) and ``vdom-unverified``.
    """
    facts: tuple
    policy: tuple = ()
    ports: str = ""
    reasons: tuple = ()

    @property
    def sections(self):
        found = []
        for fact in (*self.facts, "controller.vdom", *(("ops.lldp",) if self.ports == "access" else ())):
            for section in FACT_SOURCES[fact.split(".*.", 1)[0]]:
                if section not in found:
                    found.append(section)
        return tuple(found)


ROLE = ("port-role-unproven",)
OPERATIONAL_GAPS = ("ha-secondary", "ha-role-conflict", "switch-offline", "offline-no-operational-state")
RULES = {"fortiswitch." + name: dependency for name, dependency in {
    "scope.custom-command": Dependency(("switch.custom_commands",)),
    "mgmt.cleartext-access": Dependency(("mgmt.allowaccess",), reasons=("field-absent", "effective-value-unresolved")),
    "aaa.local-password-unmanaged": Dependency(("aaa.login_passwd_override",),
                                               reasons=("field-absent", "effective-value-unresolved")),
    "snmp.legacy-community": Dependency(("snmp.communities",), reasons=("field-absent", "effective-value-unresolved")),
    "snmp.community-any-host": Dependency(("snmp.communities",), reasons=("field-absent", "effective-value-unresolved")),
    "snmp.v3-below-authpriv": Dependency(("snmp.users",), reasons=("field-absent", "effective-value-unresolved")),
    "logging.no-destination": Dependency(("logging.switch_log", "logging.remote_log"),
                                         reasons=("field-absent", "effective-value-unresolved")),
    "logging.severity": Dependency(("logging.switch_log", "logging.remote_log"), ("syslog_severity",),
                                   reasons=("field-absent", "effective-value-unresolved")),
    "stp.access-port-stp-off": Dependency(("ports.*.stp_enabled",), ("fortiswitch_uplink_ports",), "access",
                                          ("field-absent", *ROLE)),
    "stp.edge-without-bpdu-guard": Dependency(("ports.*.edge_port", "ports.*.bpdu_guard"),
                                              ("fortiswitch_uplink_ports",), "access", ("field-absent", *ROLE)),
    "stp.loop-guard-missing": Dependency(("ports.*.loop_guard",), ("fortiswitch_uplink_ports", "loop_guard_required"),
                                         "access", ("field-absent", *ROLE)),
    "stp.guard-triggered": Dependency(("ops.stp_flags",), reasons=OPERATIONAL_GAPS),
    "l2.storm-control-off": Dependency(
        ("ports.*.storm_control_policy", "l2.storm_control_policies", "l2.storm_control_broadcast"),
        ("fortiswitch_uplink_ports",), "access", ("field-absent", "effective-value-unresolved", *ROLE)),
    "l2.unused-port-enabled": Dependency(("ports.*.status_up",), ("unused_ports",), "unused", ("field-absent",)),
    # A port in the link table without an LLDP row has no proven neighbour state.
    "l2.idle-port-enabled": Dependency(("ops.port_link", "ops.lldp"), reasons=("field-absent", *OPERATIONAL_GAPS)),
    # A reference to an object that the complete table does not hold leaves the value unresolved.
    "l2.access-default-vlan": Dependency(("ports.*.vlan", "fortilink.vlans"), ("fortiswitch_uplink_ports",),
                                         "access", ("field-absent", "effective-value-unresolved", *ROLE)),
    "lldp.auto-isl-on-access": Dependency(("ports.*.lldp_profile", "lldp.profiles"), ("fortiswitch_uplink_ports",),
                                          "access", ("field-absent", "effective-value-unresolved", *ROLE)),
    "lldp.tx-on-access": Dependency(("ports.*.lldp_tx",), ("fortiswitch_uplink_ports", "lldp_access_tx"),
                                    "access", ("field-absent", *ROLE)),
    # A port that does not transmit LLDP (`rx-only`, `disable`) advertises no voice policy.
    "lldp.med-outside-voice-ports": Dependency(("ports.*.lldp_tx", "ports.*.lldp_profile", "lldp.profiles"),
                                               ("voice_ports",), "outside-voice",
                                               ("field-absent", "effective-value-unresolved")),
    "nac.access-port-unauthenticated": Dependency(
        ("ports.*.port_security_policy", "ports.*.access_mode"), ("fortiswitch_uplink_ports", "dot1x_required"),
        "access", ("field-absent", *ROLE)),
    "nac.open-auth": Dependency(("ports.*.port_security_policy", "nac.policies"), ports="referenced",
                                reasons=("field-absent", "effective-value-unresolved")),
    "dhcp.snooping-disabled": Dependency(("fortilink.vlans",), ("dhcp_snooping_vlans",), reasons=("field-absent",)),
    "dhcp.trusted-access-port": Dependency(("ports.*.dhcp_trusted",), ("fortiswitch_uplink_ports",), "access",
                                           ("field-absent", *ROLE)),
    "dhcp.ip-source-guard-off": Dependency(("ports.*.ip_source_guard",),
                                           ("fortiswitch_uplink_ports", "ip_source_guard_required"), "access",
                                           ("field-absent", *ROLE)),
    "poe.unused-port-powered": Dependency(("ports.*.poe_capable", "ports.*.poe_enabled"), ("unused_ports",),
                                          "unused", ("field-absent", "no-poe-hardware")),
    "poe.pre-standard-detection": Dependency(("ports.*.poe_capable", "ports.*.poe_pre_standard"), ports="all",
                                             reasons=("field-absent", "no-poe-hardware")),
    # Offline, the rule is `offline-no-operational-state` also without a declared minimum.
    "services.firmware-below-minimum": Dependency(("switch.firmware",), ("minimum_firmware",),
                                                  reasons=("firmware-unverified", *OPERATIONAL_GAPS)),
}.items()}


def outcome(reason):
    """Rule outcome for a missing input: `not-applicable` only for proven absent hardware."""
    return "not-applicable" if reason in NOT_APPLICABLE else "not-evaluated"


def _gap_scope(key):
    if key in FACTS:
        return True
    fact, _dot, field = key.rpartition(".")
    if field in RECORD_FACTS.get(fact, ()):
        return True
    for fact, fields in MAP_FACTS.items():
        if key.startswith(fact + "."):
            item, _dot, field = key[len(fact) + 1:].rpartition(".")
            return bool(item) and field in fields
    return False


@dataclass(frozen=True)
class Snapshot:
    facts: dict
    gaps: dict

    def fact(self, path):
        return self.facts.get(path)

    def gap(self, path):
        return self.gaps.get(path, "")

    def text(self):
        return json.dumps({"format": FORMAT, "facts": self.facts, "gaps": self.gaps},
                          sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"


def parse(text):
    """Import the typed, secret-free format of :meth:`Snapshot.text`."""
    try:
        document = jsontext.loads(text)
    except ValueError:
        raise ParseError("invalid FortiSwitch audit snapshot") from None
    if not (isinstance(document, dict) and set(document) == {"format", "facts", "gaps"}
            and document["format"] == FORMAT and isinstance(document["facts"], dict)
            and isinstance(document["gaps"], dict)
            and all(key in FACTS and FACTS[key](value) for key, value in document["facts"].items())
            and all(isinstance(key, str) and _gap_scope(key) and reason in GAP_REASONS
                    for key, reason in document["gaps"].items())
            and not document["facts"].keys() & document["gaps"].keys()):
        raise ParseError("invalid FortiSwitch audit snapshot")
    return Snapshot(document["facts"], document["gaps"])


class _Gap(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _value(node, name, values=None):
    attr = node.attrs.get(name)
    if attr is None:
        raise _Gap("field-absent")
    value = attr.value()
    if values is None:
        if not NAME(value):
            raise _Gap("unrecognized-output")
        return value
    if value not in values:
        raise _Gap("unrecognized-output")
    return values[value]


def _printed(node, name):
    """A network value (address, host name, port) exactly as printed."""
    attr = node.attrs.get(name)
    if attr is None:
        raise _Gap("field-absent")
    value = attr.value()
    if not TEXT(value):
        raise _Gap("unrecognized-output")
    return value


def _present(node, name):
    # A printed value of a secret field (`ENC ...`, `*`) proves presence only; it is never copied.
    attr = node.attrs.get(name)
    return attr is not None and not attr.unset and attr.value() not in ("", "''")


def _entry(node, name):
    found = node.entries.get(name)
    if found is None:
        raise _Gap("effective-value-unresolved")
    return found


def _override(switch, name):
    """Global value applies only with a printed, disabled per-switch override."""
    if switch.attrs.get(name) is None or _value(switch, name, ENABLE):
        raise _Gap("effective-value-unresolved")


def _local_override(switch, block):
    sub = switch.sub.get(block)
    if sub is None or sub.attrs.get("local-override") is None or _value(sub, "local-override", ENABLE):
        raise _Gap("effective-value-unresolved")


# FortiSwitchOS accepts any unambiguous abbreviation of a field name (`set pas` for `set password`). An
# abbreviation is resolved against the fields of the table it stands in (`set pri` is `priority` in
# `config switch stp instance`, not `priv-pwd`), so a network value is never masked as a secret.
SECRET_NAMES = ("password", "passwd", "login-passwd", "auth-pwd", "priv-pwd", "psksecret", "pre-shared-key",
                "secret", "key", "passphrase", "secondary-secret", "tertiary-secret", "secondary-key",
                "tertiary-key", "private-key", "authentication-key", "md5-key", "key-string", "mka-cak",
                "auth-string", "ldap-password", "auth-password-area", "auth-password-domain", "auth-password-hello")
OSPF_INTERFACE_FIELDS = (
    "authentication", "authentication-key", "cost", "dead-interval", "hello-interval", "md5-key",
    "mtu", "mtu-ignore", "network-type", "passive", "priority", "retransmit-interval", "transmit-delay", "ttl",
)
# Keep resolving abbreviations in fragments that omit the enclosing config block as before.
FALLBACK_TABLE_FIELDS = {
    ("system", "admin"): (
        "accprofile", "accprofile-override", "allow-remove-admin-session", "comments", "force-password-change",
        "gui-detail-panel-location", "password", "peer-auth", "peer-group", "remote-auth", "remote-group", "schedule",
        "ssh-public-key1", "ssh-public-key2", "ssh-public-key3", "wildcard", "wildcard-fallback",
        *(f"{prefix}trusthost{n}" for prefix in ("", "ip6-") for n in range(1, 11)),
    ),
    ("system", "dns"): (
        "cache-notfound-responses", "dns-cache-limit", "dns-cache-ttl", "domain", "ip6-primary", "ip6-secondary",
        "primary", "protocol", "secondary", "server-ca-cert", "source-ip",
    ),
    ("system", "snmp", "community"): ("events", "name", "query-v1-port", "query-v1-status", "query-v2c-port",
                                      "query-v2c-status", "status", "trap-v1-lport", "trap-v1-rport",
                                      "trap-v1-status", "trap-v2c-lport", "trap-v2c-rport", "trap-v2c-status"),
    ("system", "snmp", "community", "hosts"): ("ip", "source-ip"),
    ("system", "snmp", "user"): ("auth-proto", "auth-pwd", "events", "notify-hosts", "priv-proto", "priv-pwd",
                                 "queries", "query-port", "security-level", "status"),
    ("switch", "stp", "instance"): ("priority", "vlan-range"),
    ("switch", "stp", "instance", "stp-port"): ("cost", "priority"),
}
# Known FortiSwitchOS tables and subtables, indexed by the full path of their config words.
TABLE_FIELDS = {
    **FALLBACK_TABLE_FIELDS,
    ("system", "admin", "gui-mfa-tokens"): ("description", "domain", "token"),
    ("system", "certificate", "local"): ("certificate", "comments", "csr", "password", "private-key", "scep-url"),
    ("system", "ntp", "ntpserver"): ("authentication", "key", "key-id", "ntpv3", "server"),
    ("user", "ldap"): (
        "ca-cert", "cnid", "dn", "group-member-check", "member-attr", "password", "password-expiry-warning",
        "password-renewal", "port", "secondary-server", "secure", "server", "server-identity-check",
        "tertiary-server", "type", "username",
    ),
    ("user", "local"): ("ldap-server", "passwd", "radius-server", "status", "tacacs+-server", "type"),
    ("user", "peer"): ("ca", "cn", "cn-type", "ldap-mode", "ldap-password", "ldap-server", "ldap-username",
                       "mandatory-ca-verify", "passwd", "subject", "two-factor"),
    ("user", "radius"): (
        "acct-fast-framedip-detect", "acct-interim-interval", "addr-mode", "all-usergroup", "auth-type",
        "frame-mtu-size", "link-monitor", "link-monitor-interval", "nas-ip", "nas-ip6", "radius-coa", "radius-port",
        "radsec-cert-cn-dns", "radsec-cert-validate", "radsec-client-cert", "radsec-connect-timeout",
        "radsec-dtls-min-ver", "radsec-idle-timeout", "radsec-oper-mode", "radsec-port", "radsec-server-ca-cert",
        "radsec-tls-min-ver", "secondary-secret", "secondary-server", "secret", "server", "service-type",
        "source-ip", "source-ip6", "tertiary-secret", "tertiary-server", "transport-type",
    ),
    ("user", "radius", "acct-server"): ("port", "secret", "server", "status"),
    ("user", "tacacs+"): ("authen-type", "authorization", "key", "port", "secondary-key", "secondary-server",
                          "server", "source-ip", "tertiary-key", "tertiary-server"),
    ("router", "isis"): (
        "auth-keychain-area", "auth-keychain-domain", "auth-mode-area", "auth-mode-domain", "auth-password-area",
        "auth-password-domain", "auth-sendonly-area", "auth-sendonly-domain", "default-information-level",
        "default-information-level6", "default-information-metric", "default-information-metric6",
        "default-information-originate", "default-information-originate6", "ignore-attached-bit", "is-type",
        "log-neighbour-changes", "lsp-gen-interval-l1", "lsp-gen-interval-l2", "lsp-refresh-interval",
        "max-lsp-lifetime", "metric-style", "overload-bit", "redistribute-l1", "redistribute-l1-list",
        "redistribute6-l1", "redistribute6-l1-list", "router-id", "spf-interval-exp-l1", "spf-interval-exp-l2",
    ),
    ("router", "isis", "interface"): (
        "auth-keychain-hello", "auth-mode-hello", "auth-password-hello", "bfd", "bfd6", "circuit-type",
        "csnp-interval-l1", "csnp-interval-l2", "hello-interval-l1", "hello-interval-l2", "hello-multiplier-l1",
        "hello-multiplier-l2", "hello-padding", "metric-l1", "metric-l2", "passive", "priority-l1", "priority-l2",
        "status", "status6", "wide-metric-l1", "wide-metric-l2",
    ),
    ("router", "key-chain", "key"): ("accept-lifetime", "key-string", "send-lifetime"),
    ("router", "ospf", "interface"): OSPF_INTERFACE_FIELDS,
    ("router", "ospf", "interface", "md5-keys"): ("key",),
    ("router", "ospf", "vrf", "interface"): OSPF_INTERFACE_FIELDS,
    ("router", "ospf", "vrf", "interface", "md5-keys"): ("key",),
    ("router", "rip", "interface"): ("auth-keychain", "auth-mode", "auth-string", "receive-version", "send-version",
                                      "split-horizon", "split-horizon-status"),
    ("switch", "macsec", "profile", "mka-psk"): ("crypto-alg", "mka-cak", "mka-ckn", "status"),
}
TABLE_SECRETS = {("system", "snmp", "community"): frozenset({"name"})}
ENC_VALUE = re.compile(r"\bENC[ \t]+\S+")
LINE_BREAK = re.compile(r"(%0[aAdD]|\r?\n)")
QUOTED_VALUE_END = {quote: re.compile(rf"(?:[^{quote}\\]|\\.)*{quote}") for quote in ('"', "'")}


def _named_secret(field):
    return field.lower() in SECRET_NAMES


def _table_secret(path, field):
    return _named_secret(field) or field in TABLE_SECRETS.get(path, ())


# NTP and OSPF also use `authentication` for the mode or enable flag in other config blocks.
FALLBACK_NON_SECRETS = frozenset(
    field for path, fields in FALLBACK_TABLE_FIELDS.items() for field in fields if not _table_secret(path, field)
) | {"authentication"}


def _abbreviates(token, name):
    """True if `token` is `name` or an abbreviation of it (a non-empty prefix, as the CLI accepts)."""
    return bool(token) and name.startswith(token.lower())


def _table(context):
    """The known table the `config` context stands in (its words may be abbreviated), or None."""
    words = tuple(word.lower() for path in context for word in path)
    for path in TABLE_FIELDS:
        if len(path) == len(words) and all(_abbreviates(word, full) for word, full in zip(words, path)):
            return path
    return None


def _secret_field(token, context):
    """True for a field whose value is a credential.

    Inside a known table the token is resolved against the fields of that table: the exact field or
    the only field it abbreviates decides; an ambiguous token (rejected by the CLI) is masked if one
    of its candidates is a secret. Outside a known table (or for a token that names no field of it)
    the token is masked if it is named like a secret, or if it abbreviates a secret name and no
    non-secret field of a fallback table. A bare first segment such as `secondary` can be a field
    in its own right and does not count as an abbreviation of `secondary-secret`. The name of an
    SNMP community (`name`, `na`, `n`) is masked in a table with a word abbreviating `community`.
    """
    if _named_secret(token):
        return True
    path = _table(context)
    exact = token.lower()
    if path is not None:
        fields = TABLE_FIELDS[path]
        candidates = (exact,) if exact in fields else tuple(f for f in fields if _abbreviates(token, f))
        if candidates:
            return any(_table_secret(path, field) for field in candidates)
    if any(_abbreviates(token, name) and exact != name.partition("-")[0] for name in SECRET_NAMES) and not any(
            _abbreviates(token, name) for name in FALLBACK_NON_SECRETS):
        return True
    return _abbreviates(token, "name") and any(
        _abbreviates(word, "community") for path in context for word in path)


def masked_command(command):
    """A custom-command body with the values of secret fields replaced by :data:`MASK`.

    The body is FortiSwitchOS CLI with URL-encoded line ends. Network values stay as written;
    only ``ENC`` values, fields named like secrets and SNMP community names are masked. The CLI
    accepts unambiguous abbreviations of commands, table names and field names (``conf sys snmp
    comm``, ``set na``), so each of them is matched as a prefix of the full word; a field
    abbreviation is resolved in its table (``set pri`` in ``config switch stp instance`` is
    ``priority`` and stays), see :func:`_secret_field`.
    """
    parts, context = [], []
    # A quoted value such as a PEM key can contain encoded line breaks.
    secret_value_end = None
    for part in LINE_BREAK.split(command):
        if secret_value_end is not None:
            if not LINE_BREAK.fullmatch(part) and secret_value_end.match(part):
                secret_value_end = None
            continue
        if LINE_BREAK.fullmatch(part):
            parts.append(part)
            continue
        words = part.split()
        verb = words[0].lower() if words else ""
        if verb and "config".startswith(verb):
            context.append(tuple(words[1:]))
        elif len(verb) >= 2 and "end".startswith(verb) and context:
            context.pop()
        elif verb in ("set", "unset", "append", "select") and len(words) > 2 and _secret_field(words[1], context):
            end_field = part.index(words[1], part.index(words[0]) + len(words[0])) + len(words[1])
            value = part[end_field:].lstrip()
            quote_end = QUOTED_VALUE_END.get(value[:1])
            if quote_end is not None and not quote_end.match(value, 1):
                secret_value_end = quote_end
            part = part[:end_field] + " " + MASK
        parts.append(ENC_VALUE.sub("ENC " + MASK, part))
    return "".join(parts)


class _Projection:
    def __init__(self, answers, serial, known_switches, offline):
        self.serial = serial
        self.known_switches = frozenset(known_switches)
        self.facts, self.gaps = {}, {}
        self.steps = {}
        status = answers.get(audit.STATUS)
        if status is not None:
            self.steps[audit.STATUS] = self._classify(audit.STATUS, status, None)
        first = self.steps.get(audit.STATUS)
        self.release = audit.release(first.body) if first is not None and first.complete else None
        for step in audit.ssh_steps(serial)[1:]:
            if step.section in answers:
                self.steps[step.section] = self._classify(step.section, answers[step.section], self.release)
        self.missing = {}
        for step in audit.ssh_steps(serial):
            if step.section not in self.steps:
                self.missing[step.section] = ("offline-no-operational-state"
                                              if offline and step.section in audit.OPERATIONAL else "not-collected")

    def _classify(self, section, answer, release):
        if isinstance(answer, audit.StepAnswer):
            return answer
        return audit.classify(section, answer, serial=self.serial, controller_release=release)

    def step(self, section):
        """The complete answer of a step, or the gap reason of the step."""
        if section in self.missing:
            raise _Gap(self.missing[section])
        answer = self.steps[section]
        if not answer.complete:
            raise _Gap(answer.visibility.reason)
        return answer

    def put(self, path, build):
        try:
            self.facts[path] = build()
        except _Gap as gap:
            self.gaps[path] = gap.reason

    def items(self, path, nodes, fields, build_item):
        """A map fact whose single missing fields are gaps of the item."""
        result = {}
        for name, node in _named(nodes).items():
            result[name] = self.record(f"{path}.{name}", build_item(node))
        return result

    def record(self, path, built):
        """A record whose single missing fields are gaps `<path>.<field>`."""
        record = {}
        for key, value in built.items():
            if isinstance(value, _Gap):
                self.gaps[f"{path}.{key}"] = value.reason
            elif value is not None:
                record[key] = value
        return record

    def switch(self):
        answer = self.step(audit.MANAGED_SWITCH)
        if answer.empty:
            raise _Gap("switch-not-managed")
        return answer.tree.entries[self.serial]

    def table(self, section):
        return self.step(section).tree


def _named(nodes):
    if not all(name and NAME(name) for name in nodes):
        raise _Gap("unrecognized-output")
    return nodes


def _field(build):
    try:
        return build()
    except _Gap as gap:
        return gap


HA_MODE = re.compile(r"^Current HA mode: (standalone|a-[ap], (?:primary|secondary))[ \t]*$", re.M)


def _ha(p):
    """HA role evidence: (role from `get system status` or None, all roles any signal names).

    Signals: the HA mode line of the status, the line of the own serial in the HA status
    (`Primary: <serial>, ...` / `Secondary: <serial>, ...`) and the role in the prompts.
    """
    roles, mode = set(), None
    try:
        status = p.step(audit.STATUS).body
    except _Gap:
        status = ""
    match = HA_MODE.search(status)
    if match is not None:
        mode = match[1].rpartition(" ")[2]
        roles.add(mode)
    own = re.search(r"^Serial-Number: (\S+)[ \t]*$", status, re.M)
    try:
        ha = p.step(audit.HA_STATUS).body
    except _Gap:
        ha = ""
    if own is not None:
        for role, serial in re.findall(r"^(Primary|Secondary): (\S+), HA operating index = [0-9]+[ \t]*$", ha, re.M):
            if serial == own[1]:
                roles.add(role.lower())
    roles.update(answer.role.lower() for answer in p.steps.values() if answer.role)
    return mode, roles


def _controller(p):
    def status():
        return p.step(audit.STATUS).body

    def release(index):
        if p.release is None:
            p.step(audit.STATUS)
            raise _Gap("unrecognized-output")
        return p.release[index]

    for index, name in enumerate(("model", "version", "build")):
        p.put(f"controller.{name}", lambda index=index: release(index))

    def role():
        status()
        mode, roles = _ha(p)
        if mode is None:
            raise _Gap("unrecognized-output")
        if roles != {mode}:
            raise _Gap("ha-role-conflict")
        return mode

    def vdom():
        match = re.search(r"^Virtual domain configuration: (\S+)[ \t]*$", status(), re.M)
        if match is None or match[1] != "disable":
            raise _Gap("vdom-unverified")
        return "disabled"

    def bodies():
        table = p.table(audit.CUSTOM_COMMAND)
        result = {}
        for name, entry in _named(table.entries).items():
            attr = entry.attrs.get("command")
            if attr is None:
                raise _Gap("field-absent")
            result[name] = masked_command(attr.value())
            if not BODY(result[name]):
                raise _Gap("unrecognized-output")
        return result

    p.put("controller.ha_role", role)
    p.put("controller.vdom", vdom)
    p.put("controller.custom_commands", lambda: sorted(_named(p.table(audit.CUSTOM_COMMAND).entries)))
    p.put("controller.custom_command_bodies", bodies)


def _names(p):
    """Names by which LLDP neighbours identify the controller (host name, serial, HA members)."""
    names = set()
    for section, pattern in ((audit.STATUS, r"^(?:Hostname|Serial-Number): (\S+)[ \t]*$"),
                             (audit.HA_STATUS, r"^[ \t]*(\S+?)(?:\(updated [^)]*\):.*|, (\S+), HA cluster index = [0-9]+)$")):
        try:
            body = p.step(section).body
        except _Gap:
            continue
        for match in re.finditer(pattern, body, re.M):
            names.update(group for group in match.groups() if group)
    return names


def _configuration(p):
    def serial():
        switch = p.switch()
        _value(switch, "sn")
        return p.serial

    def proven_switch():
        # FortiOS prints no `config custom-command` block for a switch without assignments, so its
        # absence is an empty table only inside a complete record that prints the requested serial.
        switch = p.switch()
        _value(switch, "sn")
        return switch

    p.put("switch.serial", serial)
    p.put("switch.custom_commands", lambda: sorted(
        _value(entry, "command-name")
        for entry in getattr(proven_switch().sub.get("custom-command"), "entries", {}).values()))

    def allowaccess():
        profile = _entry(p.table(audit.LOCAL_ACCESS), _value(p.switch(), "access-profile"))
        return {"mgmt": list(_tokens(profile, "mgmt-allowaccess")),
                "internal": list(_tokens(profile, "internal-allowaccess"))}

    def switch_profile():
        name = _value(p.switch(), "switch-profile")
        return _entry(p.table(audit.SWITCH_PROFILE), name)

    p.put("mgmt.allowaccess", allowaccess)
    p.put("mgmt.access_profile", lambda: _value(p.switch(), "access-profile"))
    p.put("aaa.switch_profile", lambda: _value(p.switch(), "switch-profile"))
    p.put("aaa.login_passwd_override", lambda: _value(switch_profile(), "login-passwd-override", ENABLE))
    p.put("aaa.login_passwd_present", lambda: _present(switch_profile(), "login-passwd"))

    # The per-switch override is resolved before the global table: a missing or enabled override
    # leaves the value unresolved whatever happened to the global step.
    def communities():
        _override(p.switch(), "override-snmp-community")
        result = []
        for entry in p.table(audit.SNMP_COMMUNITY).entries.values():
            hosts = []
            for key, host in _named(getattr(entry.sub.get("hosts"), "entries", {})).items():
                item = {"id": key}
                if host.attrs.get("ip") is not None:
                    item["ip"] = _printed(host, "ip")
                hosts.append(item)
            result.append({
                "name_present": _present(entry, "name"),
                "status": _value(entry, "status", ENABLE),
                "query_v1": _value(entry, "query-v1-status", ENABLE),
                "query_v2c": _value(entry, "query-v2c-status", ENABLE),
                # A host without `ip` is not a wildcard; only a printed 0.0.0.0/0 is.
                "any_host": any(host.values("ip") == ("0.0.0.0", "0.0.0.0")
                                for host in getattr(entry.sub.get("hosts"), "entries", {}).values()),
                "hosts": hosts,
            })
        return result

    def users():
        _override(p.switch(), "override-snmp-user")
        return [{"name": name,
                 "queries": _value(entry, "queries", ENABLE),
                 "security_level": _value(entry, "security-level", dict(zip(SECURITY_LEVELS, SECURITY_LEVELS))),
                 "auth_pwd_present": _present(entry, "auth-pwd"),
                 "priv_pwd_present": _present(entry, "priv-pwd")}
                for name, entry in _named(p.table(audit.SNMP_USER).entries).items()]

    def switch_log():
        _local_override(p.switch(), "switch-log")
        table = p.table(audit.SWITCH_LOG)
        status = _value(table, "status", ENABLE)
        # Severity matters only for an enabled target; a disabled one need not print it.
        severity = _field(lambda: _value(table, "severity", dict(zip(SEVERITIES, SEVERITIES))))
        if not status and isinstance(severity, _Gap) and severity.reason == "field-absent":
            severity = None
        return p.record("logging.switch_log", {"status": status, "severity": severity})

    def remote_log(node):
        status = _field(lambda: _value(node, "status", ENABLE))
        record = {"status": status}
        for key, field in (("server", "server"), ("port", "port"), ("facility", "facility")):
            record[key] = _field(lambda field=field: _printed(node, field))
        record["server_present"] = (record["server"] if isinstance(record["server"], _Gap)
                                    else _present(node, "server"))
        record["severity"] = _field(lambda: _value(node, "severity", dict(zip(SEVERITIES, SEVERITIES))))
        # A disabled remote-log prints only `set status disable`; nothing else is missing then. An
        # enabled one must print its server and severity; port and facility are kept when printed.
        optional = ("port", "facility") if status is True else ("server", "server_present", "severity", "port",
                                                                 "facility")
        for key in optional:
            if isinstance(record[key], _Gap) and record[key].reason == "field-absent":
                record[key] = None
        return record

    def broadcast():
        _local_override(p.switch(), "storm-control")
        return _value(p.table(audit.STORM_CONTROL), "broadcast", ENABLE)

    def lldp_profile(node):
        def med_voice():
            tlvs = node.attrs.get("med-tlvs")
            if tlvs is None:
                raise _Gap("field-absent")
            if "network-policy" not in tlvs.values:
                return False
            policies = getattr(node.sub.get("med-network-policy"), "entries", None)
            if policies is None:
                raise _Gap("field-absent")
            return any(_value(policies[name], "status", ENABLE) for name in VOICE_POLICIES if name in policies)
        return {"auto_isl": _field(lambda: _value(node, "auto-isl", ENABLE)), "med_voice": _field(med_voice)}

    def vlans():
        table = p.table(audit.INTERFACE)
        fortilink = {name for name, node in table.entries.items() if node.value("fortilink") == "enable"}
        members = {name: node for name, node in table.entries.items() if node.value("interface") in fortilink}
        return p.items("fortilink.vlans", members, VLAN_FIELDS, lambda node: {
            "vlanid": _field(lambda: _vlanid(node)),
            "dhcp_snooping": _field(lambda: _value(node, "switch-controller-dhcp-snooping", ENABLE)),
            "ip": _field(lambda: _printed(node, "ip")),
        })

    p.put("snmp.communities", communities)
    p.put("snmp.users", users)
    p.put("logging.switch_log", switch_log)
    p.put("logging.remote_log", lambda: p.items("logging.remote_log", p.table(audit.REMOTE_LOG).entries,
                                                REMOTE_LOG_FIELDS, remote_log))
    p.put("l2.storm_control_broadcast", broadcast)
    p.put("l2.storm_control_policies", lambda: {
        name: _value(node, "storm-control-mode", {"global": "global", "override": "override", "disabled": "disabled"})
        for name, node in _named(p.table(audit.STORM_CONTROL_POLICY).entries).items()})
    p.put("lldp.profiles", lambda: p.items("lldp.profiles", p.table(audit.LLDP_PROFILE).entries,
                                           PROFILE_FIELDS, lldp_profile))
    p.put("nac.policies", lambda: p.items("nac.policies", p.table(audit.DOT1X_POLICY).entries, NAC_FIELDS,
                                          lambda node: {"open_auth": _field(lambda: _value(node, "open-auth", ENABLE))}))
    p.put("fortilink.vlans", vlans)
    p.put("ports", lambda: p.items("ports", _ports(p.switch()), PORT_FIELDS, _port))


def _tokens(node, name):
    attr = node.attrs.get(name)
    if attr is None:
        raise _Gap("field-absent")
    if not all(TOKEN(token) for token in attr.values):
        raise _Gap("unrecognized-output")
    return attr.values


def _vlanid(node):
    value = _value(node, "vlanid")
    if not re.fullmatch(r"[1-9][0-9]{0,3}", value) or int(value) > 4094:
        raise _Gap("unrecognized-output")
    return int(value)


def _ports(switch):
    ports = switch.sub.get("ports")
    if ports is None:
        raise _Gap("field-absent")
    return ports.entries


def _port(node):
    record = {name: _field(lambda field=field, values=values: _value(node, field, values))
              for name, (field, values) in PORT_FIELDS.items()}
    record["description"] = _field(lambda: _printed(node, "description"))
    if record["poe_capable"] is False:
        # Without PoE hardware the PoE fields are not printed; the rule is not applicable.
        for name in POE_FIELDS:
            if isinstance(record[name], _Gap) and record[name].reason == "field-absent":
                record[name] = None
    return record


def _lldp(rows, controller, switches):
    result = {}
    for port, neighbors in rows.items():
        kinds = [("none" if row["device"] == "-" else "controller" if row["device"] in controller
                  else "managed-switch" if row["device"] in switches else "other") for row in neighbors]
        # Only the exact capability `BR` (bridge and router, as FortiGate and FortiSwitch advertise
        # it) is a candidate for an uplink; `BRWS` of an access point is not.
        linked = [index for index, kind in enumerate(kinds)
                  if kind in ("controller", "managed-switch") and neighbors[index]["capability"] == "BR"]
        # Several neighbours on one port (a host with virtual machines, a hub): one `BR` neighbour that is the
        # controller or a managed switch keeps the uplink evidence of the port (port_role never takes such a port
        # for an access port); otherwise the port has other devices. The record keeps the deciding row as printed
        # and the number of neighbours.
        index = linked[0] if linked else next(
            (i for i, kind in enumerate(kinds) if kind in ("controller", "managed-switch")), 0)
        row = neighbors[index]
        record = {"up": row["up"], "neighbor": kinds[index], "bridge": bool(linked) or row["capability"] == "BR"}
        for key, name in (("system_name", "device"), ("port_id", "port_id"), ("capability", "capability"),
                          ("med_type", "med"), ("ttl", "ttl")):
            if row[name] != "-":
                record[key] = row[name]
        if len(neighbors) > 1:
            record["neighbor_count"] = len(neighbors)
        result[port] = record
    return result


def _neighbors(neighbors):
    """Name, port ID, chassis ID and management addresses of the neighbours of each local port."""
    _named(neighbors)
    if not all(NEIGHBOR_DETAIL(record) for records in neighbors.values() for record in records):
        raise _Gap("unrecognized-output")
    return neighbors


def _operational(p):
    mode, roles = _ha(p)
    blocked = "ha-role-conflict" if len(roles) > 1 else "ha-secondary" if roles == {"secondary"} else ""

    def read(section):
        if blocked:
            raise _Gap(blocked)
        table = p.step(section).tree
        if table["offline"]:
            raise _Gap("switch-offline")
        return table

    def firmware():
        found = read(audit.D_STATUS)["release"]
        if found is None:
            # A framed answer without the version line (header only) proves no build.
            raise _Gap("firmware-unverified")
        return dict(zip(("model", "version", "build"), found))

    controller = _names(p)
    p.put("switch.firmware", firmware)
    p.put("ops.stp_flags", lambda: {port: row["flags"] for port, row in read(audit.D_STP)["ports"].items()})
    p.put("ops.stp_ports", lambda: {port: {"role": row["role"], "state": row["state"]}
                                    for port, row in read(audit.D_STP)["ports"].items()})
    p.put("ops.port_link", lambda: read(audit.D_PORT_STATS)["ports"])
    p.put("ops.lldp", lambda: _lldp(read(audit.D_LLDP)["rows"], controller, p.known_switches))
    p.put("ops.lldp_neighbors", lambda: _neighbors(read(audit.D_LLDP_DETAIL)["neighbors"]))


def project(answers, serial, *, known_switches=(), offline=False):
    """Project the step transcripts of one switch into a typed snapshot with masked secrets."""
    projection = _Projection(answers, serial, known_switches, offline)
    _controller(projection)
    _configuration(projection)
    _operational(projection)
    return Snapshot(projection.facts, projection.gaps)


def _configuration_answers(tree, serial):
    """Complete step answers of the show sections that a FortiGate configuration file holds."""
    answers = {}
    for section in audit.SHOW_SECTIONS:
        node = tree.section(section)
        if node is None:
            continue
        if section == audit.MANAGED_SWITCH:
            entry = node.entries.get(serial)
            if entry is not None and entry.value("sn", serial) != serial:
                answers[section] = audit.StepAnswer(section, audit.TRUNCATED)
                continue
            # The record of the requested switch only, as `show ... managed-switch <sn>` prints it.
            node = l1_fortios.Node(node.path, node.line, entries={} if entry is None else {serial: entry})
        empty = not (node.attrs or node.entries or node.sub)
        answers[section] = audit.StepAnswer(section, audit.COMPLETE, empty=empty, tree=node)
    return answers


def offline(text, serial):
    """Project the FortiGate configuration file of a FortiLink controller for one switch (``run``).

    The input is the controller's ``show full-configuration`` (or a backup with the same text). The
    configuration steps are answered from its tables; the operational steps have the gap
    ``offline-no-operational-state`` and the HA role ``not-collected``. The VDOM state is proven
    only by the ``#config-version`` header with ``vdom=0`` and a tree without ``config vdom`` and
    ``config global``; otherwise every rule is blocked by ``vdom-unverified``. The other switches of
    the managed-switch table are the known switches.
    """
    if not isinstance(serial, str) or audit.SERIAL.fullmatch(serial) is None:
        raise ParseError("invalid FortiSwitch serial number")
    try:
        tree = l1_fortios.parse(text)
    except l1_fortios.ParseError as error:
        raise ParseError("invalid FortiGate configuration: %s" % error) from None
    if not tree.sub:
        raise ParseError("invalid FortiGate configuration: no configuration table")
    table = tree.section(audit.MANAGED_SWITCH)
    known = () if table is None else tuple(sorted(name for name in table.entries if name != serial))
    projection = _Projection(_configuration_answers(tree, serial), serial, known, True)
    _controller(projection)
    _configuration(projection)
    _operational(projection)
    facts, gaps = projection.facts, projection.gaps
    header = next((l1_fortios.CONFIG_HEADER.match(line.strip()) for line in text.splitlines()
                   if line.strip().startswith("#config-version=")), None)
    for name in ("model", "version", "build", "ha_role", "vdom"):
        facts.pop(f"controller.{name}", None)
        gaps[f"controller.{name}"] = "not-collected"
    if header is not None:
        # The header names the build; its model token (FGT60F) is not the model name of `get system status`.
        facts["controller.version"], facts["controller.build"] = header["version"], header["build"]
        del gaps["controller.version"], gaps["controller.build"]
    if header is not None and header["vdom"] == "0" and tree.section("vdom") is None and tree.section("global") is None:
        facts["controller.vdom"] = "disabled"
        del gaps["controller.vdom"]
    else:
        gaps["controller.vdom"] = "vdom-unverified"
    return Snapshot(facts, gaps)


def steps(answers, serial):
    """Completeness class of every collected step (for section visibility)."""
    return _Projection(answers, serial, (), False).steps


def _base(key):
    if key in FACTS:
        return key
    return max((fact for fact in FACTS if key.startswith(fact + ".")), key=len)


def step_projection(snapshot, section):
    """The facts and gaps of a snapshot that depend on one step (the evidence of its channel event)."""
    def depends(key):
        return section in FACT_SOURCES[_base(key)]
    return Snapshot({key: value for key, value in snapshot.facts.items() if depends(key)},
                    {key: reason for key, reason in snapshot.gaps.items() if depends(key)})


def port_role(snapshot, port, uplink_ports=None):
    """`uplink`, `access`, or the gap reason that leaves the role of the port unproven.

    ``uplink_ports`` is the policy's complete list of uplink/ISL ports, or None when the policy
    does not declare one. LLDP proves an uplink only by a `BR` neighbour that is the controller
    or a known managed switch; neither `BR` alone nor a missing neighbour proves an access port.
    """
    lldp = snapshot.fact("ops.lldp")
    row = (lldp or {}).get(port)
    linked = row is not None and row["bridge"] and row["neighbor"] in ("controller", "managed-switch")
    if uplink_ports is not None:
        if port in uplink_ports:
            return "uplink"
        return "port-role-unproven" if linked else "access"
    if linked:
        return "uplink"
    return snapshot.gap("ops.lldp") if lldp is None and snapshot.gap("ops.lldp") else "port-role-unproven"
