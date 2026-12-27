"""The rsyslog drop-in: remote syslog hosts."""

from __future__ import annotations

import re
import shlex

from . import common
from .common import HEADER, SYSLOG, _ipv4_address, _protected, empty_entries as empty_model, refuse  # noqa: F401

PROTOCOLS = ("udp", "tcp")
# with the full path: an account without administration directories in its PATH does not find rsyslogd (Debian)
RSYSLOGD = "/usr/sbin/rsyslogd"
DEFAULT_CONFIG = "/etc/rsyslog.conf"
RELOAD = (RSYSLOGD + " -N1", "systemctl restart rsyslog")
SUPPORTED = {key: {SYSLOG: ("create", "delete")} for key in (
    ("ubuntu", "26.04", "netplan"), ("ubuntu", "24.04", "netplan"), ("ubuntu", "22.04", "netplan"),
    ("debian", "13", "netplan"), ("debian", "13", "networkd"), ("debian", "13", "ifupdown"),
    ("debian", "12", "networkd"),
    ("fedora", "45", "networkmanager"), ("fedora", "44", "networkmanager"),
    ("raspberry-pi-os", "13", "networkmanager"),
    ("proxmox-ve", "9", "ifupdown2"))}


def reload(config):
    """The check of the whole configuration and the restart, for the main file the service loads (its option -f)."""
    if config == DEFAULT_CONFIG:
        return RELOAD
    return ("%s -N1 -f %s" % (RSYSLOGD, shlex.quote(config)), *RELOAD[1:])


def render(model) -> bytes:
    lines = [syslog_line(item) for item in model]
    return (HEADER["rsyslog"] + "\n" + "\n".join(lines) + "\n").encode("ascii")


def parse_model(rest):
    """The model of the text after the header; any error of the content is the caller's foreign edit."""
    model = []
    for line in rest.splitlines():
        found = re.fullmatch(r'\*\.\* action\(type="omfwd" target="([0-9.]+)" port="([0-9]{1,5})" '
                             r'protocol="(udp|tcp)"\)', line)
        if found is None:
            raise ValueError
        model.append({"target": found.group(1), "port": int(found.group(2)), "protocol": found.group(3)})
    return model


def parse_key(table, key):
    return {"target": _ipv4_address(key, "the syslog host")}


def require_active(services):
    if services.get("rsyslog") != "active":
        raise refuse("linux_family_unsupported",
                     "syslog changes need an active rsyslog; Admin does not install packages")


def syslog_changes(changes):
    unknown = set(changes) - {"port", "protocol"}
    if unknown:
        raise refuse("linux_request_invalid", "syslog-host takes only port and protocol")
    port = changes.get("port", 514)
    protocol = changes.get("protocol", "udp")
    if isinstance(port, str) and port.isdecimal():
        # Accept leading zeros without converting an unbounded string to an integer.
        digits, port = port, 0
        for digit in digits:
            port = port * 10 + int(digit)
            if port > 65535:
                break
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise refuse("linux_request_invalid", "port must be an integer 1..65535")
    if protocol not in PROTOCOLS:
        raise refuse("linux_request_invalid", "protocol must be udp or tcp")
    return {"port": port, "protocol": protocol}


def _syslog(device, facts, model, op, key, parsed, changes, interfaces, servers, clients, checks):
    target = str(parsed["target"])
    _protected(device, SYSLOG, key)
    owned = [item for item in model if item["target"] == target]
    impact = False
    if op == "create":
        values = syslog_changes(changes)
        if owned:
            raise refuse("linux_object_exists", "syslog host %s is already configured" % target)
        model.append({"target": target, **values})
        inverse = {}
    else:
        if changes:
            raise refuse("linux_request_invalid", "delete takes no changes")
        if not owned:
            raise refuse("linux_not_owned", "syslog host %s was not added by NetOps Admin" % target)
        model.remove(owned[0])
        values = {"port": owned[0]["port"], "protocol": owned[0]["protocol"]}
        inverse = dict(values)
        impact = not model
    checks.append("rsyslog active; a non-empty replacement drop-in is validated with rsyslogd -N1 before installation")
    present = {"kind": "syslog", "target": target, **values}
    return ({**present, "present": op == "create"}, {**present, "present": op != "create"}, inverse, impact)


def change(device, request, before) -> common.Change:
    """The change of the drop-in from its content before (None: absent)."""
    if request.op not in ("create", "delete"):
        raise refuse("linux_request_invalid", "Linux %s has no operation %s" % (SYSLOG, request.op))
    model = common.parse_own("rsyslog", before)
    parsed = parse_key(SYSLOG, request.key)
    checks = ["own drop-in %s: %s" % (
        common.RSYSLOG_FILE, "absent" if before is None else "sha256 " + common.sha256(before))]
    expect, restore, inverse, impact = _syslog(device, None, model, request.op, request.key, parsed,
                                               dict(request.changes), (), (), (), checks)
    if impact and request.endpoint_impact != request.key:
        raise refuse("endpoint_impact_required", "removing %s %s affects its users; endpoint_impact must name it"
                     % (SYSLOG, request.key))
    return common.Change("rsyslog", common.RSYSLOG_FILE, before, common.render("rsyslog", model), expect, restore,
                         {"table": SYSLOG, "op": common.INVERSE[request.op], "key": request.key, "changes": inverse},
                         checks, RELOAD, impact)


def observed(expect, reads) -> bool:
    # the forwarding line must be part of the configuration rsyslogd loads at its start (rsyslogd -N1 -o: the
    # drop-in is included), and the service restarted with it must be active
    if reads.get("rsyslog") != "active":
        return False
    loaded = reads.get("rsyslog_loaded")
    found = loaded is not None and syslog_line(expect) in loaded
    if not expect["present"]:
        return syslog_line(expect) not in (loaded or ())
    return found


def syslog_line(item) -> str:
    return '*.* action(type="omfwd" target="%s" port="%d" protocol="%s")' % (item["target"], item["port"],
                                                                         item["protocol"])
