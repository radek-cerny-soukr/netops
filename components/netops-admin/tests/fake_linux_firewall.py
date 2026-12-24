"""Firewall commands of the simulated host (fake_linux): nft and the nftables service."""

from __future__ import annotations

import json
from pathlib import Path

from fake_linux import FIXTURES, load_state, save_state


# firewalld.service that is not installed (systemd 255 and 257, measured); Debian 12 and Ubuntu 22.04 answer
# is-active with 3 and is-enabled with 1 and no output
NO_FIREWALLD = {"is-active": [4, "inactive\n"], "is-enabled": [4, "not-found\n"], "show": [0, "not-found\n"]}
FIREWALLD = {("is-active", "firewalld.service"): "is-active", ("is-enabled", "firewalld.service"): "is-enabled",
             ("show", "-p", "LoadState", "--value", "firewalld.service"): "show"}


def exec_start(*commands):
    """ExecStart as systemctl show prints it (Debian 13 and Fedora 45, measured)."""
    times = "start_time=[Tue 2026-12-22 21:23:02 UTC] ; stop_time=[Tue 2026-12-22 21:23:02 UTC]"
    return "".join("{ path=%s ; argv[]=%s ; ignore_errors=no ; %s ; pid=757 ; code=exited ; status=0 }\n"
                   % (command.split()[0], command, times) for command in commands)


def include(host, path, prefix=""):
    """Write a main nftables file as the systems ship it, with the include of the NetOps rules."""
    path = host.path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'flush ruleset\n{prefix}include "{host.root}/etc/nftables.d/*.nft"\n')


def setup(host):
    include(host, "/etc/nftables.conf")


def systemctl(root, account, args):
    state = load_state(root)
    if tuple(args) in FIREWALLD:
        rc, out = {**NO_FIREWALLD, **state.get("firewalld", {})}[FIREWALLD[tuple(args)]]
        return rc, out, ""
    if args == ["is-enabled", "nftables.service"]:
        return (1, "disabled\n", "") if state.get("nft_boot_unverified") else (0, "enabled\n", "")
    if args == ["show", "-p", "ExecStart", "--value", "nftables.service"]:
        return 0, state.get("nft_exec", exec_start("/usr/sbin/nft -f /etc/nftables.conf")), ""
    return None


def nft(root, account, args):
    state = load_state(root)
    if account == "check" and state.get("nft"):
        if state.get("nft_check_failed") or state.get("nft_check_missing_rule") in state["nft"]:
            return 1, "", "denied"
    return _tool(root, args)


def _tool(root, args):
    from netops_core.plugins.lx.plan import linux_firewall as firewall

    state = load_state(root)
    args = list(args)
    if args == ["-j", "list", "table", "inet", "netops"]:
        rules = state.get("nft", {})
        # what another program put into the table: raw objects of the listing
        extra = state.get("nft_extra", [])
        if not rules and not extra:
            return 1, "", (FIXTURES / "nft-list-absent.txt").read_text()
        template = json.loads((FIXTURES / "nft-list-netops.json").read_text())["nftables"]
        rows = template[:3]
        for seq, (key, values) in enumerate(sorted(rules.items()), start=2):
            family = "ip6" if ":" in values["source"] else "ip"
            expr = []
            for field, attr in (("saddr", "source"), ("daddr", "destination")):
                addr, length = values[attr].split("/")
                expr.append(match(family, field, {"prefix": {"addr": addr, "len": int(length)}}))
            expr.extend([match(values["protocol"], "dport", values["port"]), {values["verdict"]: None}])
            rows.append({"rule": {"family": "inet", "table": "netops", "chain": "input", "handle": seq,
                                  "comment": key, "expr": expr}})
        return 0, json.dumps({"nftables": rows + extra}) + "\n", ""
    prefix = b"add table inet netops\ndelete table inet netops\n"
    if args[0] not in ("-c", "-n") or args[1:2] != ["-f"]:
        return None
    data = Path(args[2]).read_bytes()
    assert data.startswith(prefix)
    rules = firewall.parse_file(data[len(prefix):] or None)
    state.setdefault("nft_batches", []).append(args[0])
    save_state(root, state)
    if args[0] == "-c":
        return (1 if state.get("nft_invalid") else 0), "", ""
    # the batch replaces the whole table inet netops and no other one
    state.update(nft=rules, nft_extra=[])
    save_state(root, state)
    return 0, "", ""


def match(protocol, field, right):
    return {"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": field}}, "right": right}}


COMMANDS = {"nft": nft, "systemctl": systemctl}
PROGRAMS = ("nft",)
PATHS = {"/usr/sbin/nft": "nft"}


def handle(root, account, program, args):
    """The answer (exit status, stdout, stderr) of a command of this family, None for any other command."""
    command = COMMANDS.get(program)
    return None if command is None else command(root, account, args)
