"""NTP servers in the own file of the running time service: the systemd-timesyncd drop-in or the chrony file."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .common import (HEADER, INVERSE, NTP, TIMESYNCD_FILE, Change, _ipv4_address,  # noqa: F401
                     empty_entries as empty_model, parse_own, refuse, render as render_own, sha256)

# The owned file may contain 64-character labels accepted in 1.0.28.
LEGACY_HOSTNAME = re.compile(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*")
RELOAD = ("systemctl restart systemd-timesyncd",)
TIMESYNCD, CHRONY = "timesyncd", "chrony"
_TIMESYNCD = ("create@timesyncd", "delete@timesyncd")
_CHRONY = ("create@chrony", "delete@chrony")
SUPPORTED = {
    ("ubuntu", "26.04", "netplan"): {NTP: _TIMESYNCD + _CHRONY},
    ("ubuntu", "24.04", "netplan"): {NTP: _TIMESYNCD + _CHRONY},
    ("ubuntu", "22.04", "netplan"): {NTP: _TIMESYNCD},
    ("debian", "13", "netplan"): {NTP: _TIMESYNCD + _CHRONY},
    ("debian", "13", "networkd"): {NTP: _TIMESYNCD},
    ("debian", "13", "ifupdown"): {NTP: _TIMESYNCD},
    ("debian", "12", "networkd"): {NTP: _TIMESYNCD},
    ("fedora", "45", "networkmanager"): {NTP: _CHRONY},
    ("fedora", "44", "networkmanager"): {NTP: _CHRONY},
    ("raspberry-pi-os", "13", "networkmanager"): {NTP: _TIMESYNCD},
    ("proxmox-ve", "9", "ifupdown2"): {NTP: _CHRONY},
}


@dataclass(frozen=True)
class Chrony:
    """Where chrony of a system has its main configuration and the directory it loads *.conf files from (confdir)."""
    config: str
    directory: str
    unit: str

    @property
    def path(self):
        return self.directory + "/90-netops.conf"


CHRONY_FEDORA = Chrony("/etc/chrony.conf", "/etc/chrony.d", "chronyd.service")
CHRONY_DEBIAN = Chrony("/etc/chrony/chrony.conf", "/etc/chrony/conf.d", "chrony.service")


def chrony_layout(system):
    return CHRONY_FEDORA if system.name == "fedora" else CHRONY_DEBIAN


def variant(services) -> str | None:
    """The one time service that runs; None when both or none do, or when the state of one is not known."""
    states = (services.get("systemd-timesyncd"), services.get("chrony"))
    if not all(state in ("active", "inactive", "failed") for state in states) or states.count("active") != 1:
        return None
    return TIMESYNCD if states[0] == "active" else CHRONY


def render(model) -> bytes:
    return (HEADER["timesyncd"] + "\n[Time]\nNTP=" + " ".join(model) + "\n").encode("ascii")


def parse_model(rest):
    """The model of the text after the header; any error of the content is the caller's foreign edit."""
    found = re.fullmatch(r"\[Time\]\nNTP=([^\n]+)\n", rest)
    if found is None:
        raise ValueError
    return found.group(1).split(" ")


def render_chrony(servers) -> bytes | None:
    """The content of the own chrony file; without a server the file does not exist."""
    if not servers:
        return None
    return "".join(line + "\n" for line in (HEADER["timesyncd"], *(
        "server %s iburst" % server for server in servers))).encode("ascii")


def parse_chrony(data: bytes | None) -> list:
    """The servers of the own chrony file; content that render_chrony would not write exactly is a foreign edit."""
    if data is None:
        return []
    servers = re.findall(r"(?m)^server ([A-Za-z0-9.-]+) iburst$", data.decode("ascii", "replace"))
    if render_chrony(servers) != data:
        raise refuse("linux_dropin_foreign", "the NetOps chrony file was changed outside NetOps Admin")
    return servers


@dataclass(frozen=True)
class RestoreServer:
    """The inverse of an approved deletion, supplied only by the journal adapter."""
    request: object


def parse_key(table, key, *, legacy=False):
    if not LEGACY_HOSTNAME.fullmatch(key) or (not legacy and any(len(label) > 63 for label in key.split("."))):
        raise refuse("linux_request_invalid", "ntp-server key is an IPv4 address or a host name")
    if re.fullmatch(r"[0-9.]+", key):
        _ipv4_address(key, "the NTP server")
    return {"server": key}


def _edit(device, model, op, server, changes, servers) -> tuple[str, bool]:
    """Return the spelling to use for undo and whether removal leaves the host without a server.
    Compare DNS names without regard to case while keeping the original text in the file."""
    if changes:
        raise refuse("linux_request_invalid", "ntp-server takes no changes")
    name = server.lower()
    protected = getattr(device, "protected", None)
    if isinstance(protected, dict) and any(item.lower() == name for item in protected.get(NTP, ())):
        raise refuse("linux_protected", "the inventory protects %s" % server)
    owned = [item for item in model if item.lower() == name]
    configured = {item.lower() for item in servers}
    if op == "create":
        if owned or name in configured:
            raise refuse("linux_object_exists", "NTP server %s is already configured" % server)
        model.append(server)
        return server, False
    if not owned:
        raise refuse("linux_not_owned", "NTP server %s was not added by NetOps Admin" % server)
    if len(owned) > 1:
        raise refuse("linux_request_invalid", "multiple NetOps NTP entries match %s" % server)
    model.remove(owned[0])
    return owned[0], not (configured - {name})


def change(device, request, before, servers, chrony=None) -> Change:
    """The change of the own file of the running time service. before is its content (None when it does not exist),
    servers are the configured servers that service reads, chrony its layout (None: systemd-timesyncd)."""
    restoring = isinstance(request, RestoreServer)
    if restoring:
        request = request.request
    op, key = request.op, request.key
    if op not in INVERSE:
        raise refuse("linux_request_invalid", "Linux %s has no operation %s" % (NTP, op))
    model = parse_own("timesyncd", before) if chrony is None else parse_chrony(before)
    server = parse_key(NTP, key, legacy=op == "delete" or restoring)["server"]
    server, impact = _edit(device, model, op, server, request.changes, servers)
    if impact and request.endpoint_impact != key:
        raise refuse("endpoint_impact_required",
                     "removing %s %s affects its users; endpoint_impact must name it" % (NTP, key))
    present = {"kind": "ntp", "server": server}
    if chrony is None:
        family, path, after = "timesyncd", TIMESYNCD_FILE, render_own("timesyncd", model)
        reload, restore_reload = RELOAD, ()  # the transaction has the reload of its return
        checks = ["systemd-timesyncd active, chrony not active"]
    else:
        family, path, after = "chrony", chrony.path, render_chrony(model)
        reload = restore_reload = ("systemctl restart " + chrony.unit,)
        present.update(service=CHRONY, unit=chrony.unit)
        checks = ["%s active, systemd-timesyncd not active" % chrony.unit,
                  "%s loads %s (confdir)" % (chrony.config, chrony.directory)]
    checks.append("own drop-in %s: %s" % (path, "absent" if before is None else "sha256 " + sha256(before)))
    return Change(family, path, before, after, {**present, "present": op == "create"},
                  {**present, "present": op != "create"}, {"table": NTP, "op": INVERSE[op], "key": server, "changes": {}},
                  checks, reload, impact, restore_reload=restore_reload)


def observed(expect, reads) -> bool:
    name = expect["server"].lower()
    return any(item.lower() == name for item in reads["ntp_servers"]) == expect["present"]
