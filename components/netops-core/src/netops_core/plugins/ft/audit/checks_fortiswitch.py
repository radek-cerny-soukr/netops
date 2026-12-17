"""FortiSwitch checks over the typed projection of :mod:`l1_fortiswitch`.

Every check reads only facts of :data:`l1_fortiswitch.FACTS` from a :class:`l1_fortiswitch.Snapshot`
and the FortiSwitch ``audit_intent`` keys of :mod:`management`. A missing input is never read as
a default: the rule is ``not-evaluated`` with the gap reason of the contract. Per-port rules fail
on every finding of a proven port; without a finding, a port whose input or role is unproven
leaves the rule ``not-evaluated`` with the first gap in port order. A rule whose intent key is not
declared is ``not-applicable`` (the Ruckus precedent), never a mandatory gap; a rule over PoE
fields of a switch without PoE hardware is ``not-applicable: no-poe-hardware``.

Evidence carries the network values of the projection unchanged (port descriptions, profile and
policy names, SNMP hosts, syslog servers, interface addresses, custom-command bodies with masked
credential values); credentials never reach it, because the projection holds none.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import fortiswitch_audit as audit
from . import l1_fortiswitch as l1
from .l1_fortiswitch import _Gap

NOT_APPLICABLE = "not-applicable"
NO_POE = "not-applicable: no-poe-hardware"
NOT_COLLECTED = "not-collected"
UNRESOLVED = "effective-value-unresolved"
FIELD_ABSENT = "field-absent"
GUARD_FLAGS = ("BG", "LP", "RG")
# Policy levels (management.SYSLOG_LEVELS) and the FortiOS tokens of switch-log/remote-log share one order.
SYSLOG = dict(zip(("emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"), l1.SEVERITIES))


class _Result:
    """Findings and gap reasons of one rule; `applicable` holds a not-applicable reason; `poe` is set
    once a port in scope has PoE hardware."""

    def __init__(self):
        self.hits, self.gaps, self.applicable, self.poe = [], [], "", False

    def gap(self, reason):
        self.gaps.append(reason)

    def hit(self, section, key, **evidence):
        self.hits.append({"object_key": key, "section": section, "line": 0, "evidence": evidence})


def _fact(tree, path):
    if path in tree.facts:
        return tree.facts[path]
    raise _Gap(tree.gap(path) or NOT_COLLECTED)


def _field(tree, fact, item, record, name):
    """One field of an item of a map fact, or the gap of that field."""
    if name in record:
        return record[name]
    raise _Gap(tree.gap(f"{fact}.{item}.{name}") or FIELD_ABSENT)


def _port_order(port):
    number = re.search(r"[0-9]+$", port)
    return (port[:number.start()] if number else port, int(number[0]) if number else 0, port)


def _serial_evidence(tree):
    serial = tree.facts.get("switch.serial")
    return {} if serial is None else {"serial": serial}


def _port_evidence(tree, serial, port):
    """Serial, port and the port description as printed (when the record has a non-empty one)."""
    evidence = {"port": port} if serial is None else {"serial": serial, "port": port}
    description = (tree.facts.get("ports") or {}).get(port, {}).get("description")
    if description:
        evidence["description"] = description
    return evidence


def _optional(tree, path):
    """A fact used only as evidence; a gap leaves it out of the evidence, never blocks the rule."""
    return tree.facts.get(path)


def _declared_ports(intent, field, serial):
    """Ports of `serial` in a `SERIAL:portN` list of the intent, or None when the key is not declared."""
    if field not in intent:
        return None
    return {entry.partition(":")[2] for entry in intent[field] if entry.partition(":")[0] == serial}


def _role(tree, intent, serial, port):
    declared = intent.get("fortiswitch_uplink_ports", {}).get(serial)
    if declared is None:
        return l1.port_role(tree, port)
    if declared.get("complete", False):
        return l1.port_role(tree, port, declared["ports"])
    return "uplink" if port in declared["ports"] else l1.port_role(tree, port)


def _check(name, assess, applies=None):
    from netops_core.rules import EVALUATED, NOT_EVALUATED, Check

    def run(tree, context):
        result = _Result()
        intent = context.intent or {}
        if tree.facts.get("controller.vdom") != "disabled":
            result.gap(tree.gap("controller.vdom") or NOT_COLLECTED)
            return result
        try:
            assess(tree, intent, result)
        except _Gap as gap:
            result.gap(gap.reason)
        return result

    def status(tree, context):
        result = run(tree, context)
        if result.applicable:
            return NOT_EVALUATED, result.applicable
        if result.hits or not result.gaps:
            return EVALUATED, ""
        return NOT_EVALUATED, result.gaps[0]

    def hits(tree, context):
        result = run(tree, context)
        return () if result.applicable else result.hits

    # An offline snapshot without a fact never proves that the rule passed.
    return Check("fsw_" + name, hits, audit_context=True, status=status,
                 offline_scope=lambda _tree: True, applies=applies)


def _port_rule(name, judge, *, scope="access", applies=None, poe=False):
    """A rule over the ports in `scope`: `access` (proven access ports), `all`, or the intent list of
    that name; `judge` adds findings or raises `_Gap` per port. A `poe` rule whose ports in scope all
    lack PoE hardware is not applicable."""
    def assess(tree, intent, result):
        if applies is not None and not applies(intent):
            result.applicable = NOT_APPLICABLE
            return
        ports = _fact(tree, "ports")
        serial = _fact(tree, "switch.serial")
        if scope in ("access", "all"):
            selected = sorted(ports, key=_port_order)
        else:
            selected = _declared_ports(intent, scope, serial)
            if not selected:
                result.applicable = NOT_APPLICABLE
                return
            selected = sorted(selected, key=_port_order)
        for port in selected:
            if scope == "access":
                role = _role(tree, intent, serial, port)
                if role == "uplink":
                    continue
                if role != "access":
                    result.gap(role)
                    continue
            if port not in ports:
                result.gap(FIELD_ABSENT)
                continue
            value = lambda field, port=port: _field(tree, "ports", port, ports[port], field)
            try:
                judge(tree, port, value, result, _port_evidence(tree, serial, port))
            except _Gap as gap:
                result.gap(gap.reason)
        if poe and not result.hits and not result.gaps and not result.poe:
            # `poe-capable 0` on every port in scope: the switch has no PoE hardware.
            result.applicable = NO_POE
    if applies is None and scope not in ("access", "all"):
        applies = _declared(scope)
    # An Auditor run reports a rule its intent does not request as not evaluated (policy-not-configured).
    return _check(name, assess, applies)


MS = audit.MANAGED_SWITCH


def _key(port, *rest):
    return "/".join(("port", port, *rest))


def _stp_off(_tree, port, value, result, evidence):
    if value("stp_enabled") is False:
        result.hit(MS, _key(port), **evidence, value="disabled")


def _edge_without_bpdu_guard(_tree, port, value, result, evidence):
    if value("edge_port") is True and value("bpdu_guard") is False:
        result.hit(MS, _key(port), **evidence, edge_port="enable", bpdu_guard="disabled")


def _loop_guard(_tree, port, value, result, evidence):
    if value("loop_guard") is False:
        result.hit(MS, _key(port), **evidence, value="disabled")


def _referenced(tree, fact, name):
    """The item a port references; an unknown reference leaves the effective value open."""
    items = _fact(tree, fact)
    if name not in items:
        raise _Gap(UNRESOLVED)
    return items[name]


def _storm_control(tree, port, value, result, evidence):
    policy = value("storm_control_policy")
    mode = _referenced(tree, "l2.storm_control_policies", policy)
    if mode != "global":
        # Only the global branch was verified live; override and disabled policies are not evaluated.
        raise _Gap(UNRESOLVED)
    if _fact(tree, "l2.storm_control_broadcast") is False:
        result.hit(MS, _key(port), **evidence, policy=policy, mode="global", value="disable")


def _default_vlan(tree, port, value, result, evidence):
    vlan = value("vlan")
    vlanid = _field(tree, "fortilink.vlans", vlan, _referenced(tree, "fortilink.vlans", vlan), "vlanid")
    if vlanid == 1:
        result.hit(MS, _key(port), **evidence, value=vlan, vlan_id=1)


def _profile_field(tree, value, field):
    profile = value("lldp_profile")
    return profile, _field(tree, "lldp.profiles", profile, _referenced(tree, "lldp.profiles", profile), field)


def _auto_isl(tree, port, value, result, evidence):
    profile, auto_isl = _profile_field(tree, value, "auto_isl")
    if auto_isl:
        result.hit(MS, _key(port), **evidence, profile=profile, value="enable")


def _lldp_tx(_tree, port, value, result, evidence):
    if value("lldp_tx"):
        result.hit(MS, _key(port), **evidence, value="transmit")


def _unauthenticated(_tree, port, value, result, evidence):
    # `static`, `dynamic` and `normal` ports without a security policy admit unauthenticated hosts.
    if value("port_security_policy") == "" and value("access_mode") != "nac":
        result.hit(MS, _key(port), **evidence, access_mode=value("access_mode"))


def _trusted(_tree, port, value, result, evidence):
    if value("dhcp_trusted"):
        result.hit(MS, _key(port), **evidence, value="trusted")


def _source_guard(_tree, port, value, result, evidence):
    if value("ip_source_guard") is False:
        result.hit(MS, _key(port), **evidence, value="disable")


def _unused_up(_tree, port, value, result, evidence):
    if value("status_up"):
        result.hit(MS, _key(port), **evidence, value="up")


def _poe(field, hit_value):
    def judge(_tree, port, value, result, evidence):
        if value("poe_capable") is False:
            return
        result.poe = True
        if value(field):
            result.hit(MS, _key(port), **evidence, value=hit_value)
    return judge


def _flag(name):
    return lambda intent: intent.get(name, False) is True


def _declared(name):
    return lambda intent: name in intent


def _custom_command(tree, _intent, result):
    bodies = _optional(tree, "controller.custom_command_bodies") or {}
    for command in _fact(tree, "switch.custom_commands"):
        # The body as the controller holds it, credential values masked by the projection.
        body = {"body": bodies[command]} if command in bodies else {}
        result.hit(MS, "custom-command/" + command, **_serial_evidence(tree), command=command, **body)


def _profile(tree, path):
    name = _optional(tree, path)
    return {} if name is None else {"profile": name}


def _cleartext(tree, _intent, result):
    allowed = _fact(tree, "mgmt.allowaccess")
    for scope, attribute in (("mgmt", "mgmt-allowaccess"), ("internal", "internal-allowaccess")):
        for protocol in ("http", "telnet"):
            if protocol in allowed[scope]:
                result.hit(audit.LOCAL_ACCESS, f"local-access/{attribute}/{protocol}", **_serial_evidence(tree),
                           **_profile(tree, "mgmt.access_profile"), attribute=attribute, value=protocol)


def _local_password(tree, _intent, result):
    if _fact(tree, "aaa.login_passwd_override") is False:
        result.hit(audit.SWITCH_PROFILE, "switch-profile/login-passwd-override", **_serial_evidence(tree),
                   **_profile(tree, "aaa.switch_profile"), value="disable")


def _communities(test):
    def assess(tree, _intent, result):
        for entry, community in enumerate(_fact(tree, "snmp.communities"), start=1):
            if community["status"]:
                evidence = test(community)
                if evidence:
                    # SNMP hosts are network values; the community name is a credential and is never present.
                    hosts = ",".join("%s:%s" % (host["id"], host.get("ip", "")) for host in community["hosts"])
                    result.hit(audit.SNMP_COMMUNITY, f"snmp-community/{entry}", **_serial_evidence(tree),
                               source=audit.SNMP_COMMUNITY, entry=entry, hosts=hosts, **evidence)
    return assess


def _legacy(community):
    versions = [name for name, key in (("v1", "query_v1"), ("v2c", "query_v2c")) if community[key]]
    return {"version": ",".join(versions)} if versions else None


def _any_host(community):
    # A wildcard host of a community whose v1 and v2c queries are disabled only receives traps.
    if community["any_host"] and (community["query_v1"] or community["query_v2c"]):
        return {"host": "0.0.0.0 0.0.0.0"}
    return None


def _v3(tree, _intent, result):
    for user in _fact(tree, "snmp.users"):
        if user["queries"] and user["security_level"] != "auth-priv":
            result.hit(audit.SNMP_USER, "snmp-user/" + user["name"], **_serial_evidence(tree),
                       source=audit.SNMP_USER, user=user["name"], value=user["security_level"])


def _remote_destinations(tree):
    """(name, active) of each remote-log entry; `active` is None while a field is unproven."""
    for name, entry in sorted(_fact(tree, "logging.remote_log").items()):
        try:
            active = _field(tree, "logging.remote_log", name, entry, "status") and _field(
                tree, "logging.remote_log", name, entry, "server_present")
        except _Gap as gap:
            yield name, None, gap.reason
            continue
        yield name, active, ""


def _no_destination(tree, _intent, result):
    try:
        remote = list(_remote_destinations(tree))
    except _Gap as gap:
        remote = [(None, None, gap.reason)]
    if any(active for _name, active, _reason in remote):
        return
    switch_log = _fact(tree, "logging.switch_log")
    if switch_log["status"]:
        return
    for _name, active, reason in remote:
        if active is None:
            raise _Gap(reason)
    result.hit(audit.SWITCH_LOG, "logging", **_serial_evidence(tree), source=audit.SWITCH_LOG,
               switch_log="disable", remote_log="none")


def _severity(tree, intent, result):
    if "syslog_severity" not in intent:
        result.applicable = NOT_APPLICABLE
        return
    policy = intent["syslog_severity"]
    limit = l1.SEVERITIES.index(SYSLOG[policy])
    destinations = []
    try:
        switch_log = _fact(tree, "logging.switch_log")
        if switch_log["status"]:
            if "severity" not in switch_log:
                # An enabled switch-log without a printed severity: the gap of that field.
                raise _Gap(tree.gap("logging.switch_log.severity") or FIELD_ABSENT)
            destinations.append(("switch-log", audit.SWITCH_LOG, switch_log["severity"], {}))
    except _Gap as gap:
        result.gap(gap.reason)
    try:
        for name, active, reason in _remote_destinations(tree):
            if active is None:
                result.gap(reason)
            elif active:
                entry = tree.facts["logging.remote_log"][name]
                try:
                    destinations.append((name, audit.REMOTE_LOG,
                                         _field(tree, "logging.remote_log", name, entry, "severity"),
                                         {"server": entry["server"]} if "server" in entry else {}))
                except _Gap as gap:
                    result.gap(gap.reason)
    except _Gap as gap:
        result.gap(gap.reason)
    for destination, source, severity, target in destinations:
        # A lower index drops more messages: the destination is stricter than the policy.
        if l1.SEVERITIES.index(severity) < limit:
            result.hit(source, "logging/" + destination, **_serial_evidence(tree), destination=destination,
                       source=source, value=severity, policy=policy, **target)


def _guard_triggered(tree, _intent, result):
    flags = _fact(tree, "ops.stp_flags")
    for port in sorted(flags, key=_port_order):
        for flag in GUARD_FLAGS:
            if flag in flags[port]:
                result.hit(audit.D_STP, _key(port, flag), **_port_evidence(tree, tree.facts.get("switch.serial"), port),
                           flag=flag)


def _idle_port(tree, _intent, result):
    links = _fact(tree, "ops.port_link")
    # A missing LLDP answer is not an empty one: both outputs must be complete.
    lldp = _fact(tree, "ops.lldp")
    for port in sorted(links, key=_port_order):
        link = links[port]
        if not link["admin_up"] or link["link_up"]:
            continue
        if port not in lldp:
            result.gap(FIELD_ABSENT)
        elif lldp[port]["neighbor"] == "none":
            result.hit(audit.D_PORT_STATS, _key(port), **_port_evidence(tree, tree.facts.get("switch.serial"), port),
                       admin="up", link="down")


def _med_outside_voice(tree, intent, result):
    if "voice_ports" not in intent:
        result.applicable = NOT_APPLICABLE
        return
    ports = _fact(tree, "ports")
    serial = _fact(tree, "switch.serial")
    voice = _declared_ports(intent, "voice_ports", serial)
    for port in sorted(set(ports) - voice, key=_port_order):
        value = lambda field, port=port: _field(tree, "ports", port, ports[port], field)
        try:
            if not value("lldp_tx"):
                # `rx-only` or `disable`: the port sends no LLDPDU, so it advertises no voice policy.
                continue
            profile, med_voice = _profile_field(tree, value, "med_voice")
        except _Gap as gap:
            result.gap(gap.reason)
            continue
        if med_voice:
            result.hit(MS, _key(port), **_port_evidence(tree, serial, port), profile=profile, med_policy="enable")


def _open_auth(tree, _intent, result):
    ports = _fact(tree, "ports")
    serial = _fact(tree, "switch.serial")
    for port in sorted(ports, key=_port_order):
        try:
            policy = _field(tree, "ports", port, ports[port], "port_security_policy")
            if policy == "":
                continue
            entry = _referenced(tree, "nac.policies", policy)
            if _field(tree, "nac.policies", policy, entry, "open_auth"):
                result.hit(audit.DOT1X_POLICY, _key(port), **_port_evidence(tree, serial, port), policy=policy,
                           value="enable")
        except _Gap as gap:
            result.gap(gap.reason)


def _snooping(tree, intent, result):
    if "dhcp_snooping_vlans" not in intent:
        result.applicable = NOT_APPLICABLE
        return
    vlans = _fact(tree, "fortilink.vlans")
    ids, unknown = {}, ""
    for name, entry in sorted(vlans.items()):
        try:
            ids.setdefault(_field(tree, "fortilink.vlans", name, entry, "vlanid"), []).append(name)
        except _Gap as gap:
            unknown = unknown or gap.reason
    for vlan in sorted(intent["dhcp_snooping_vlans"]):
        if vlan not in ids:
            # A declared VLAN that no FortiLink interface carries proves nothing about snooping.
            result.gap(unknown or FIELD_ABSENT)
            continue
        for name in ids[vlan]:
            try:
                enabled = _field(tree, "fortilink.vlans", name, vlans[name], "dhcp_snooping")
            except _Gap as gap:
                result.gap(gap.reason)
                continue
            if not enabled:
                address = {"ip": vlans[name]["ip"]} if "ip" in vlans[name] else {}
                result.hit(audit.INTERFACE, "vlan/" + name, interface=name, vlan_id=vlan, value="disable", **address)


def _firmware(tree, intent, result):
    minimum = intent.get("minimum_firmware")
    if tree.gap("switch.firmware") == "offline-no-operational-state":
        # An offline run never proves the firmware, whatever the policy declares.
        raise _Gap("offline-no-operational-state")
    if minimum is None:
        result.applicable = NOT_APPLICABLE
        return
    firmware = _fact(tree, "switch.firmware")
    required = minimum.get(firmware["model"])
    if required is None:
        result.applicable = NOT_APPLICABLE
        return
    installed = (*map(int, firmware["version"].split(".")), int(firmware["build"]))
    if installed < (*map(int, required["version"].split(".")), required["build"]):
        result.hit(audit.D_STATUS, "firmware", **_serial_evidence(tree), model=firmware["model"],
                   version=firmware["version"], build=int(firmware["build"]),
                   minimum="%s build %d" % (required["version"], required["build"]))


def contribution():
    """Build the catalog and checks when the host assembles its rule engine."""
    from netops_core.rules import Catalog

    catalog = Catalog(Path(__file__).with_name("catalog") / "fortiswitch.json")
    return catalog, (
        _port_rule("access_port_stp_off", _stp_off),
        _port_rule("edge_without_bpdu_guard", _edge_without_bpdu_guard),
        _port_rule("loop_guard_missing", _loop_guard, applies=_flag("loop_guard_required")),
        _port_rule("storm_control_off", _storm_control),
        _port_rule("access_default_vlan", _default_vlan),
        _port_rule("auto_isl_on_access", _auto_isl),
        # Evaluated only with an explicit `lldp_access_tx: false`.
        _port_rule("lldp_tx_on_access", _lldp_tx, applies=lambda intent: intent.get("lldp_access_tx") is False),
        _port_rule("access_port_unauthenticated", _unauthenticated, applies=_flag("dot1x_required")),
        _port_rule("dhcp_trusted_access_port", _trusted),
        _port_rule("ip_source_guard_off", _source_guard, applies=_flag("ip_source_guard_required")),
        _port_rule("unused_port_enabled", _unused_up, scope="unused_ports"),
        _port_rule("poe_unused_port_powered", _poe("poe_enabled", "enable"), scope="unused_ports", poe=True),
        _port_rule("poe_pre_standard_detection", _poe("poe_pre_standard", "enable"), scope="all", poe=True),
        _check("custom_command", _custom_command),
        _check("cleartext_access", _cleartext),
        _check("local_password_unmanaged", _local_password),
        _check("snmp_legacy_community", _communities(_legacy)),
        _check("snmp_community_any_host", _communities(_any_host)),
        _check("snmp_v3_below_authpriv", _v3),
        _check("logging_no_destination", _no_destination),
        _check("logging_severity", _severity, _declared("syslog_severity")),
        _check("stp_guard_triggered", _guard_triggered),
        _check("idle_port_enabled", _idle_port),
        _check("lldp_med_outside_voice_ports", _med_outside_voice, _declared("voice_ports")),
        _check("open_auth", _open_auth),
        _check("dhcp_snooping_disabled", _snooping, _declared("dhcp_snooping_vlans")),
        _check("firmware_below_minimum", _firmware),
    )
