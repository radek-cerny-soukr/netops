"""Arista EOS in the SSH collection of the Auditor: the steps and what their answers prove.

The shared order of a collection is in `collect_exec`; `platform` is the catalogue key."""
from __future__ import annotations

import json
import re

from netops_core.domain_schema import SSHStep
from netops_core.platforms import device_identity

RUNNING = "show running-config"
SNMP_USERS = SSHStep("show snmp user", section="snmp users")

SSH_STEPS = {
    "arista-eos": (SSHStep(RUNNING, snapshot=True), SNMP_USERS,
                   SSHStep("show users detail | json", section="session role")),
}
EOS_HEADER = re.compile(r"! Command: show running-config(?: at line 1)?")
EOS_DEVICE = re.compile(r"! device: \S+ \(.*\bEOS-[0-9]+\.[0-9]+\.[0-9]+.*\)")


def frame(platform, data, tree):
    data = data.removeprefix("> show running-config\n")
    return bool(data and EOS_HEADER.fullmatch(data.splitlines()[0].rstrip()) and data.rstrip().endswith("\nend"))


def auxiliary(step, tree, answers):
    return any(item.mode == "set" and item.tokens[1:2] in (("user",), ("group",))
               for item in tree.matching("snmp-server"))


def session_full(answer, login):
    try:
        sessions = json.loads(answer)
    except (ValueError, RecursionError):
        return False
    vtys = sessions.get("vtys") if isinstance(sessions, dict) else None
    if not isinstance(vtys, dict) or not all(isinstance(row, dict) for row in vtys.values()):
        return False
    matching = [row for row in vtys.values() if row.get("username") == login]
    if len(matching) != 1:
        return False
    row = matching[0]
    return (row.get("service") == "sshd" and row.get("state") == "established"
            and row.get("role") == "network-admin")


def verified(platform, tree, text):
    head = text.lstrip("\n \t").removeprefix("> show running-config\n").splitlines()[1:2]
    return bool(head) and EOS_DEVICE.fullmatch(head[0].rstrip()) is not None


def identity(spec, text):
    header = text.lstrip("\n \t").removeprefix("> show running-config\n").splitlines()[1:2]
    if header and EOS_DEVICE.fullmatch(header[0].rstrip()):
        found = re.fullmatch(r"! device: \S+ \(([A-Za-z0-9._-]+), EOS-([0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9]*)(?:-.*)?\)", header[0].rstrip())
        if found:
            return device_identity(spec.os, found[2], found[1])
    return device_identity(spec.os)
