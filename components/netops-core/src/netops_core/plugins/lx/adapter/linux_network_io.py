"""Read-only preflights for native Linux networking backends."""

from __future__ import annotations

import ipaddress
import re
import shlex

from . import reads as protocol
from ..plan import linux_network_files as files
from ..plan.common import refuse

NETWORKCTL = protocol.NETWORKCTL
IFQUERY = "sudo -n ifquery -a -o json"
IFQUERY_CHECK = "sudo -n ifquery -a -c"
# ifupdown2 installs its tools in /usr/sbin, which is outside the PATH of an account on Debian and Proxmox VE (Proxmox
# VE 9.3.1 on Debian 13.8, measured: PATH=/usr/local/bin:/usr/bin:/bin:/usr/games, a bare ifquery exits 127); the
# scripts that run without sudo name it with its path (sudo and the safeguard service search /usr/sbin)
IFQUERY_TOOL = "/usr/sbin/ifquery"
# The warnings the syntax check of ifupdown2 reports for the installed configuration (the baseline of the check before
# the reload, see linux_network.ifupdown_syntax): as root like the reload (sudo searches /usr/sbin)
IFUPDOWN_BASELINE = 'o=$(ifreload -a -s 2>&1); rc=$?; printf "%s\\n" "$o"; exit "$rc"'
SOCKETS = "ss -Htn state established"
# Only interface and include directives leave the host; hooks and other attributes stay in the files.
INTERFACES = (
    "for f in /etc/network/interfaces /etc/network/interfaces.d/*; do "
    '[ -f "$f" ] || continue; '
    'if [ "$f" = /etc/network/interfaces ]; then echo main; else echo included; fi; '
    'grep -E "^[[:space:]]*(iface|auto|allow-[^[:space:]]+|source|source-directory)[[:space:]]" "$f"; '
    'rc=$?; [ "$rc" -le 1 ] || exit "$rc"; '
    'if grep -Eq "<%|\\$[{]|\\\\$" "$f"; then exit 4; fi; done; exit 0')
IFUPDOWN_CONFIG = (
    'f=/etc/network/ifupdown2/ifupdown2.conf; [ ! -e "$f" ] && exit 0; '
    'test -r "$f" || exit 4; '
    'grep -E "^[[:space:]]*default_interfaces_configfile[[:space:]]*=" "$f"; '
    'rc=$?; [ "$rc" -le 1 ]')
PROVE_INCLUDE = (
    'd=$(mktemp -d) || exit 10; trap \'rm -rf -- "$d"\' EXIT; mkdir -- "$d/interfaces.d" || exit 11; '
    'case "$1" in '
    'source-directory) printf "source-directory %s/interfaces.d\\n" "$d";; '
    'glob) printf "source %s/interfaces.d/*\\n" "$d";; '
    'file) printf "source %s/interfaces.d/netops\\n" "$d";; '
    '*) exit 12;; esac > "$d/interfaces"; '
    'printf "auto netops-proof\\niface netops-proof inet manual\\n" > "$d/interfaces.d/netops"; '
    'result=$(' + IFQUERY_TOOL + ' -i "$d/interfaces" netops-proof 2>/dev/null) || exit 13; '
    'printf "%s\\n" "$result" | grep -Eq "^iface netops-proof([[:space:]]|$)"')
NETPLAN_PRESENT = (
    'for f in /etc/netplan/*.yaml /run/netplan/*.yaml /lib/netplan/*.yaml; do '
    '[ ! -e "$f" ] || exit 4; done; exit 0')
PVE_INPUTS = (
    'test ! -e /etc/network/interfaces.new && test ! -e /etc/network/interfaces.new.tmp || exit 4; '
    'if [ ! -r /etc/pve/corosync.conf ]; then '
    '  [ ! -e /etc/pve/corosync.conf ] && [ ! -e /etc/corosync/corosync.conf ] && '
    '  ! systemctl is-active --quiet corosync || exit 5; '
    'else grep -E "^[[:space:]]*ring[0-9]+_addr[[:space:]]*:" /etc/pve/corosync.conf || exit 5; fi')
MATCH = (
    'test -f "$1" || exit 4; '
    '''awk '/^ *\\[/ { match_section = ($0 ~ /^[[:space:]]*\\[Match\\][[:space:]]*$/) } '''
    '''match_section && /^[[:space:]]*Name[[:space:]]*=/ { print }' "$1" || exit 4; '''
    'base=${1##*/}; for dir in /etc/systemd/network /run/systemd/network /usr/lib/systemd/network; do '
    '  for d in "$dir/$base.d" "$dir/"*.network.d "$dir/network.d"; do '
    '    for f in "$d/"*.conf; do [ -f "$f" ] || continue; '
    '      if grep -Eq "^[[:space:]]*\\[Match\\]" "$f"; then '
    '        [ "$d" != "$dir/$base.d" ] && [ "$d" != "$dir/network.d" ] && '
    '        case "${d##*/}" in *-*.network.d) exit 5;; *) :;; esac || exit 5; '
    '      fi; done; done; done')
# The files of systemd-networkd and when it last loaded them: the realtime of the last state change of its unit
# (a start, or a reload: networkd is Type=notify-reload and reports RELOADING=1 for networkctl reload too, so the unit
# changes its state at the end of every reload, measured live on Debian 13.7), and the status change time (ctime) of
# each file: unlike the modification time it cannot be set back, so a copy that keeps an older modification time
# (cp -p, mv, an extracted archive) still counts as changed (names and times only; each directory is printed by its
# literal name, the label).
NETWORKD_FILES = (
    'busctl get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/systemd_2dnetworkd_2eservice '
    'org.freedesktop.systemd1.Unit StateChangeTimestamp || exit 4; '
    'h() { for f in "$1"/* "$1"/*/*; do [ -f "$f" ] || continue; m=$(stat -c %.6Z -- "$f") || exit 5; '
    'printf "%s /%s/%s\\n" "$m" "$2" "${f#"$1"/}"; done; }; '
    + "".join('h %s %s; ' % (directory, directory.lstrip("/"))
              for directory in ("/etc/systemd/network", "/run/systemd/network", "/usr/lib/systemd/network",
                                "/lib/systemd/network")) + 'exit 0')
NETWORKD_LOADED = re.compile(r"t ([1-9][0-9]*)")
NETWORKD_MTIME = re.compile(r"([0-9]+)(?:\.([0-9]{1,9}))? (/.+)")
NATIVE_READ = (
    'p=$1; while [ -n "$p" ]; do [ ! -L "$p" ] || exit 4; p=${p%/*}; done; '
    'test -e "$1" || exit 3; test -f "$1" || exit 4; base64 -w0 -- "$1"')
VALIDATE_IFUPDOWN = (
    'd=$(mktemp -d) || exit 10; trap \'rm -rf -- "$d"\' EXIT; '
    'printf %s "$1" | base64 -d > "$d/netops" || exit 11; '
    'shift; ' + IFQUERY_TOOL + ' -i "$d/netops" -o json "$@" >/dev/null 2>&1')


def _interfaces(writer, backend):
    output = protocol._read(writer, protocol._sudo(INTERFACES, "netops-ifupdown-inputs"), "ifupdown directives")[1]
    names, sources, main = set(), [], False
    for line in output.splitlines():
        if line in {"main", "included"}:
            main = line == "main"
            continue
        words = line.split("#", 1)[0].split()
        if len(words) < 2:
            raise refuse("linux_read_incomplete", "an ifupdown directive is incomplete")
        if words[0] in ("source", "source-directory"):
            if not main or not files.source_line(line):
                raise refuse("linux_mixed_ownership", "the ifupdown include tree cannot be proven")
            sources.append("source-directory" if words[0] == "source-directory"
                           else "glob" if words[1].endswith("/*") else "file")
        else:
            interfaces = words[1:2] if words[0] == "iface" else words[1:]
            if not all(files.IFNAME.fullmatch(name) for name in interfaces):
                raise refuse("linux_mixed_ownership", "an ifupdown interface name or pattern cannot be determined")
            names.update(interfaces)
    if backend == files.IFUPDOWN2:
        if len(sources) != 1:
            raise refuse("linux_ifupdown_source", "the ifupdown2 configuration must include its NetOps file exactly once")
        setting = protocol._read(writer, protocol._sudo(IFUPDOWN_CONFIG, "netops-ifupdown-config"),
                                 "ifupdown2 source configuration")[1].splitlines()
        if (len(setting) > 1 or any(line.partition("=")[2].strip() != "/etc/network/interfaces" for line in setting)
                or writer.run(protocol._sh(PROVE_INCLUDE, "netops-ifupdown-include", sources[0]))[0]):
            raise refuse("linux_ifupdown_source", "ifupdown2 does not parse the declared NetOps file include")
    return frozenset(names)


def _syntax_warnings(writer):
    """The warning lines of the ifupdown2 syntax check of the installed configuration (Proxmox VE: bridge-fd 0 of
    vmbr0); an error refuses, the reload of the change would stop on it."""
    rc, output = protocol._read(writer, protocol._sudo(IFUPDOWN_BASELINE, "netops-ifupdown-syntax"),
                                "ifupdown2 syntax check", allow=(0, 1))
    lines = [line for line in output.splitlines() if line.strip()]
    if not rc:
        return ()
    if not lines or not all(line.startswith("warning: ") for line in lines):
        raise refuse("linux_ifupdown_invalid", "the syntax check of the installed ifupdown2 configuration fails")
    return tuple(sorted(set(lines)))


# Admin opens one SSH connection per command: the endpoints of a session and its socket are read in the same exec of
# each account (a later ss runs in another connection with another client port, measured live on Debian 13.7)
SESSION_SOCKETS = protocol.SESSION + "; " + SOCKETS


def _networkd_input(path):
    """A file networkctl reload reads: a .network or .netdev file, or a drop-in of one (not a udev .link file)."""
    parent, _, name = path.rpartition("/")
    if parent in files.NETWORKD_DIRECTORIES:
        return name.endswith((".network", ".netdev"))
    directory, _, folder = parent.rpartition("/")
    return (directory in files.NETWORKD_DIRECTORIES and name.endswith(".conf")
            and (folder.endswith((".network.d", ".netdev.d")) or folder in ("network.d", "netdev.d")))


def networkd_pending(writer, rows):
    """Foreign systemd-networkd files a networkctl reload would activate (3.5, like linux_netplan_pending): a
    .network or .netdev file or drop-in changed (ctime) after networkd last loaded its files, and a file networkd
    uses for a link (NetworkFile, NetworkFileDropins) that is gone. The NetOps files are bound to the journal
    instead. systemd 252 (Debian 12) has no key NetworkFileDropins: a removed drop-in that is still loaded cannot be
    told there. An empty list of a newer systemd is an answer."""
    rc, out = protocol._read(writer, protocol._sudo(NETWORKD_FILES, "netops-networkd-files"),
                             "systemd-networkd files", allow=(0, 4, 5))
    lines = out.splitlines()
    loaded = NETWORKD_LOADED.fullmatch(lines[0].strip()) if rc == 0 and lines else None
    if loaded is None:
        raise refuse("linux_read_incomplete", "the systemd-networkd load time or file list is incomplete")
    since = int(loaded.group(1))
    present, pending = set(), []
    for line in lines[1:]:
        found = NETWORKD_MTIME.fullmatch(line)
        if found is None:
            raise refuse("linux_read_incomplete", "the systemd-networkd file list is incomplete")
        path = files.usr_path(found.group(3))
        present.add(path)
        changed = int(found.group(1)) * 1000000 + int((found.group(2) or "0").ljust(6, "0")[:6])
        if _networkd_input(path) and not files.OWN_NETWORKD_FILE.fullmatch(path) and changed > since:
            pending.append("%s changed" % path)
    for name, row in sorted(rows.items()):
        used = [row.get("NetworkFile"), *(row.get("NetworkFileDropins") or ())]
        for path in (files.usr_path(item) for item in used if isinstance(item, str) and item):
            if path not in present and not files.OWN_NETWORKD_FILE.fullmatch(path):
                pending.append("%s removed" % path)
    return sorted(set(pending))


def _session_routes(writer, checker):
    connections = []
    for shell in (writer, checker):
        text = protocol._read(shell, SESSION_SOCKETS, "SSH session and its socket")[1]
        first, _, sockets = text.partition("\n")
        parts = first.split()
        try:
            if len(parts) != 4 or any(not 0 < int(parts[i]) < 65536 for i in (1, 3)):
                raise ValueError
            client, server = (str(ipaddress.ip_address(parts[i])) for i in (0, 2))
        except ValueError:
            raise refuse("linux_management_unknown", "the management session endpoints cannot be read") from None
        connections.append((client, server, parts[1], parts[3], sockets))
    sessions, routes, devices = [], {}, set()
    for client, server, client_port, server_port, sockets in connections:
        if not files.socket_matches(sockets, client, server, client_port, server_port):
            raise refuse("linux_management_unknown", "the management session was not found in established sockets")
        sessions.append((client, server))
        for command in (f"ip -j route get {client}", f"ip -j route get {client} from {server}"):
            route = protocol._json(writer, command, "route to the management client")
            if (not isinstance(route, list) or len(route) != 1 or not isinstance(route[0], dict)
                    or not isinstance(route[0].get("dev"), str) or not files.IFNAME.fullmatch(route[0]["dev"])):
                raise refuse("linux_management_unknown", "the management routing interface cannot be determined")
            routes[client] = route[0]
            devices.add(route[0]["dev"])
    return tuple(sessions), routes, devices


def _corosync(writer, addresses):
    rc, output = protocol._read(writer, protocol._sudo(PVE_INPUTS, "netops-pve-inputs"), "Proxmox protections",
                                allow=(0, 4, 5))
    if rc == 4:
        raise refuse("linux_pve_protection", "Proxmox has a pending interfaces configuration")
    if rc == 5:
        raise refuse("linux_pve_protection", "corosync link addresses cannot be read")
    interfaces = set()
    for line in output.splitlines():
        match = re.fullmatch(r"\s*ring[0-9]+_addr\s*:\s*([A-Za-z0-9:_.-]+)\s*", line)
        if not match:
            raise refuse("linux_pve_protection", "a corosync link address cannot be parsed")
        host = match[1]
        try:
            peers = {ipaddress.ip_address(host)}
        except ValueError:
            answer = protocol._read(writer, "getent ahosts -- " + shlex.quote(host), "corosync host")[1]
            try:
                peers = {ipaddress.ip_address(row.split()[0]) for row in answer.splitlines()}
            except (ValueError, IndexError):
                peers = set()
        if not peers:
            raise refuse("linux_pve_protection", "a corosync peer address cannot be resolved")
        for peer in peers:
            local = {row["ifname"] for row in addresses
                     if any(item.get("local") == str(peer) for item in row.get("addr_info", ()))}
            if local:
                interfaces.update(local)
            else:
                route = protocol.route_get(writer, str(peer))
                if not route.get("dev") or route.get("dev") == "lo":
                    raise refuse("linux_pve_protection", "a corosync routing interface cannot be determined")
                interfaces.add(route["dev"])
    return interfaces


def facts(writer, checker, release, services, backend):
    if services.get("NetworkManager") not in {"inactive", "failed", "unknown"}:
        raise refuse("linux_mixed_ownership", "NetworkManager may also manage the requested interface")
    active = services.get("systemd-networkd") == "active"
    if backend == files.NETWORKD and not active:
        raise refuse("linux_family_unsupported", "systemd-networkd is not active")
    if protocol._read(writer, protocol._sudo(NETPLAN_PRESENT, "netops-netplan-presence"), "netplan ownership",
                      allow=(0, 4))[0]:
        raise refuse("linux_mixed_ownership", "netplan configuration is also present")
    nd = files.networkd_rows(protocol._json(writer, NETWORKCTL, "networkctl list")) if active else {}
    if backend == files.NETWORKD:
        # networkctl reload is global: foreign edits that are not loaded yet would take effect with the change and
        # survive its return
        pending = networkd_pending(writer, nd)
        if pending:
            raise refuse("linux_networkd_pending", "the systemd-networkd files have changes that are not loaded (%s); "
                         'load them with "networkctl reload" (systemd before 253: restart systemd-networkd) or revert '
                         "them first" % "; ".join(pending))
    names = _interfaces(writer, backend)
    configured = {}
    if backend == files.IFUPDOWN2:
        configured = files.ifquery_rows(protocol._json(writer, IFQUERY, "ifquery"))
        if not configured or not configured.keys() <= names:
            raise refuse("linux_ifupdown_source", "ifquery does not match the configured interfaces source")
        if (set(configured) & {name for name, row in nd.items() if row["AdministrativeState"] != "unmanaged"}):
            raise refuse("linux_mixed_ownership", "networkd and ifupdown2 both own configured interfaces")
        protocol._read(writer, IFQUERY_CHECK, "ifupdown2 running configuration")
        warnings = _syntax_warnings(writer)
    else:
        warnings = ()
    sessions, management, management_devices = _session_routes(writer, checker)
    links = protocol._json(writer, protocol.LINKS, "links")
    addresses = protocol._json(writer, protocol.ADDRESSES, "addresses")
    routes = protocol._json(writer, protocol.ROUTES, "routes")
    all_routes = sum(protocol.all_routes(writer), [])
    if (not isinstance(links, list) or not links or
            not all(isinstance(row, dict) and isinstance(row.get("ifname"), str) for row in links) or
            not isinstance(addresses, list) or
            not all(isinstance(row, dict) and isinstance(row.get("ifname"), str)
                    and isinstance(row.get("addr_info"), list)
                    and all(isinstance(item, dict) and item.get("local") and
                            isinstance(item.get("prefixlen"), int) for item in row["addr_info"]) for row in addresses)
            or not isinstance(routes, list) or not all(isinstance(row, dict) for row in routes)):
        raise refuse("linux_read_incomplete", "the kernel link, address or route snapshot is incomplete")
    if not management_devices <= {row["ifname"] for row in links} or not {
            server for _, server in sessions} <= {item["local"] for row in addresses for item in row["addr_info"]}:
        raise refuse("linux_management_unknown", "the management addresses or interfaces are missing from the kernel snapshot")
    return protocol.model.Facts(
        release, sessions, management, {}, links, addresses, routes, services, names, {}, protocol.guards(writer),
        staged=protocol.staged(writer), extra={"networkd": nd, "ifquery": configured, "all_routes": all_routes,
                                               "management_devices": management_devices,
                                               "ifupdown_warnings": warnings,
                                               "corosync": _corosync(writer, addresses) if backend == files.IFUPDOWN2 else set()})


def match_base(writer, path, name):
    rc, out = protocol._read(writer, protocol._sudo(MATCH, "netops-network-match", path),
                             "networkd match conditions", allow=(0, 4, 5))
    if rc or not files.literal_match(out, name):
        raise refuse("linux_mixed_ownership", "networkd needs a unique literal interface match in its base file")


def validate(writer, change):
    if change.family == files.IFUPDOWN2 and change.after is not None:
        names = re.findall(rb"^iface ([A-Za-z0-9_.-]+)$", change.after, re.MULTILINE)
        rc, _, _ = writer.run(protocol._sh(VALIDATE_IFUPDOWN, "netops-ifupdown-validate", protocol._b64(change.after),
                                           *(name.decode("ascii") for name in names)))
        if rc:
            raise refuse("linux_ifupdown_invalid", "the new ifupdown2 drop-in does not parse")


def _complete(valid):
    if not valid:
        raise refuse("linux_read_incomplete", "the readback of the kernel state is incomplete")


def valid_readback(checker, expect, reads):
    """Whether the readback shows the interface of the change and its owner; an incomplete read is refused."""
    kind = expect["kind"]
    if kind == "address":
        data = reads["addresses"]
        _complete(isinstance(data, list) and all(
            isinstance(row, dict) and isinstance(row.get("ifname"), str) and isinstance(row.get("addr_info"), list)
            and all(isinstance(item, dict) and item.get("local") and isinstance(item.get("prefixlen"), int)
                    for item in row["addr_info"]) for row in data))
        return any(row["ifname"] == expect["interface"] for row in data)
    if kind == "vlan":
        if expect.get("network_file") and expect["present"]:
            owners = files.networkd_rows(protocol._json(checker, NETWORKCTL, "networkctl list"))
            if owners.get(expect["name"], {}).get("NetworkFile") != expect["network_file"]:
                return False
        data = reads["links"]
        _complete(isinstance(data, list) and all(isinstance(row, dict) and isinstance(row.get("ifname"), str)
                                                 for row in data))
        return any(row["ifname"] == expect["link"] for row in data)
    data = reads["routes"]
    _complete(isinstance(data, list) and all(isinstance(row, dict) and isinstance(row.get("dst"), str) for row in data))
    return True
