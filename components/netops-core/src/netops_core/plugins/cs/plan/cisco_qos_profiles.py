"""Cisco MQC ingress policing and port attachments."""
import re

import netops_core.plugins.cs.plan.cisco_routing as routing

POLICY = "qos-policy"
ATTACH = "qos-interface"
QUEUE = "qos-queue-policy"
QUEUE_ATTACH = "qos-queue-interface"
TABLES = {**dict.fromkeys((POLICY, ATTACH), routing.PLATFORMS),
          QUEUE: ("nxos",), QUEUE_ATTACH: ("nxos",)}
RATE = r"[1-9][0-9]{0,8}"


class NxosPolicer(routing.Row):
    def shown_line(self, command):
        return command.replace(" bps conform ", " bps bc 200 ms conform ", 1)

    def same_line(self, configured, rendered):
        return configured in (rendered, self.shown_line(rendered))


def _policy(platform, name, queue=False):
    if name.lower().startswith(("default", "system-", "copp-")):
        raise routing.refuse("built-in or system QoS policy names are protected", "port_protected")
    if queue:
        return "policy-map type queuing " + name
    return ("policy-map type qos " if platform == "nxos" else "policy-map ") + name


def _binding(platform, queue=False):
    if queue:
        return "service-policy type queuing output"
    return "service-policy type qos input" if platform == "nxos" else "service-policy input"


def scope(platform, snapshot, table, key):
    nx = platform == "nxos"
    if table in (ATTACH, QUEUE_ATTACH):
        context = ("interface " + key,)
        stem = _binding(platform, table == QUEUE_ATTACH)
        binding = routing.row(context, stem, "policy", routing.NAME, remove="no {line}")
        return routing.Scope((binding,), (), interfaces=(key,))
    root = (_policy(platform, key, table == QUEUE),)
    if table == QUEUE:
        rows = tuple(routing.row((*root, "class type queuing " + queue), "bandwidth remaining percent",
                                 attr, r"[1-9][0-9]?", remove="no bandwidth remaining percent")
                     for attr, queue in (("queue-1", "c-out-q1"), ("default-queue", "c-out-q-default")))
        return routing.Scope(rows, (("show policy-map type queuing", r"policy.map"),), root, "no " + root[0])
    context = (*root, "class class-default")
    if nx:
        # NX-OS serializes the default burst even when the command left it implicit.
        rate = NxosPolicer(context, r"police cir",
                           rf"police cir ({RATE}) bps(?: bc 200 ms)? conform transmit violate drop",
                           "police cir {rate} bps conform transmit violate drop", ("rate",),
                           "no police", replaces=True)
    else:
        # IOS XE can render two spaces before exceed-action in running-config.
        rate = routing.Row(context, "police", rf"police ({RATE}) conform-action transmit +exceed-action drop",
                           "police {rate} conform-action transmit exceed-action drop", ("rate",),
                           "no police", replaces=True)
    return routing.Scope((rate,), (("show policy-map" + (" type qos" if nx else ""),
                                   r"\A\s*\Z|policy.map|policy maps"),), root, "no " + root[0])


def affected(platform, snapshot, table, key, before, after):
    return set()


def validate(platform, snapshot, table, key, before, after):
    from ..adapter import cisco_forwarding_guard as guard

    if table in (ATTACH, QUEUE_ATTACH):
        guard.config_port(platform, snapshot, key)
        for state in (before, after):
            if state is None:
                continue
            policy = state["policy"]
            policy_table = QUEUE if table == QUEUE_ATTACH else POLICY
            definition = scope(platform, snapshot, policy_table, policy).state(routing.paths(snapshot))
            if definition is None:
                raise routing.refuse("the QoS policy does not exist")
            _validate_settings(policy_table, definition)
        return
    for state in (before, after):
        if state is not None:
            _validate_settings(table, state)
    named = re.compile(r"service-policy(?: type \S+)?(?: (?:input|output))? " + re.escape(key) + r"(?:\s|$)", re.I)
    if any(named.match(path[-1]) for path in routing.paths(snapshot)):
        raise routing.refuse("detach the QoS policy from every consumer before editing it", "port_in_use")


def _validate_settings(table, state):
    if table == POLICY and "rate" not in state:
        raise routing.refuse("the QoS policy requires an explicit policing rate")
    if table == QUEUE and (set(state) != {"queue-1", "default-queue"}
                          or sum(map(int, state.values())) != 100):
        raise routing.refuse("both queue bandwidth shares are required and must sum to 100")


def live(access, platform, snapshot, plan, management):
    from ..adapter import cisco_forwarding_guard as guard

    if plan["table"] in (ATTACH, QUEUE_ATTACH):
        key = plan["key"]
        routed = any(line.startswith(("no switchport", "ip address ", "ipv6 address "))
                     for line in snapshot.interface_lines(key))
        guard.port(access, platform, snapshot, key, management, routed=routed, isolated_routed=True)


def observe(access, platform, snapshot, plan, current):
    if current is None:
        return
    table, key = plan["table"], plan["key"]
    if table in (POLICY, QUEUE):
        selector = " type queuing" if table == QUEUE else " type qos" if platform == "nxos" else ""
        name = rf"(?<![A-Za-z0-9_-]){re.escape(key)}(?![A-Za-z0-9_-])"
        routing.read_operational(access.check_query_status, "show policy-map" + selector + " " + key,
                                 name)
        return
    command = "show policy-map interface " + key
    if platform == "nxos":
        command += " " + ("output type queuing" if plan["table"] == QUEUE_ATTACH else "input type qos")
    policy = re.escape(current["policy"])
    direction = "output" if plan["table"] == QUEUE_ATTACH else "input"
    routing.read_operational(access.check_query_status, command,
                             r"^\s*Service-policy\s*(?:\(\w+\)\s*)?" + direction + r"\s*:\s*" + policy + r"\s*$")
