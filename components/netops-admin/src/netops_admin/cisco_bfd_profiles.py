"""Explicit BFD timers and per-interface IPv4 OSPF activation."""
import re

from netops_admin import cisco_routing as routing

TIMERS = "bfd-timers"
OSPF = "bfd-ospf"
TABLES = dict.fromkeys((TIMERS, OSPF), routing.PLATFORMS)
READ = ("show bfd neighbors", r"\b(?:ouraddr|neigh(?:bor|addr)|session|intf|interface)\b")


def scope(platform, snapshot, table, key):
    context = ("interface " + key,)
    reads = ((READ[0], READ[1] + r"|\A\s*\Z") if platform == "nxos" else READ,)
    if table == TIMERS:
        timers = routing.Row(context, r"bfd interval",
                             r"bfd interval ([0-9]+) min_rx ([0-9]+) multiplier ([0-9]+)",
                             "bfd interval {tx} min_rx {rx} multiplier {multiplier}",
                             ("tx", "rx", "multiplier"), "no bfd interval", replaces=True)
        return routing.Scope((timers,), reads, interfaces=(key,),
                             extra_claims=((context, r"(?:no )?bfd template"),),
                             feature="bfd" if platform == "nxos" else "")
    return routing.Scope((routing.flag(context, "ip ospf bfd", "enabled"),), reads,
                         interfaces=(key,), feature="bfd" if platform == "nxos" else "",
                         extra_claims=((context, r"no ip ospf bfd"),))


def affected(platform, snapshot, table, key, before, after):
    return set()


def validate(platform, snapshot, table, key, before, after):
    from netops_admin import cisco_forwarding_guard as guard

    guard.config_port(platform, snapshot, key, routed=True)
    lines = routing.default_interface(snapshot, key)
    if table == TIMERS:
        if platform == "nxos" and any(state == {"tx": "50", "rx": "50", "multiplier": "3"}
                                      for state in (before, after)):
            raise routing.refuse("NX-OS suppresses default BFD timers. Delete the override to restore inherited timers.")
        return
    stem = "ip router ospf" if platform == "nxos" else "ip ospf"
    attached = [line for line in lines if re.fullmatch(stem + r" [A-Za-z0-9_-]+ area [0-9.]+", line)]
    if len(attached) != 1:
        raise routing.refuse("attach IPv4 OSPF explicitly to this interface before enabling BFD")
    process = "router ospf " + attached[0].split()[-3]
    blocks = [block for block in snapshot.blocks if block.header == process]
    if len(blocks) != 1 or any(re.match(r"\s*bfd\b", line) for line in blocks[0].children):
        raise routing.refuse("the OSPF process is missing or already sets its BFD policy")


def live(access, platform, snapshot, plan, management):
    from netops_admin import cisco_forwarding_guard as guard

    guard.port(access, platform, snapshot, plan["key"], management, routed=True, isolated_routed=True)
