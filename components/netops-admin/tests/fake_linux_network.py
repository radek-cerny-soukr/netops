"""Network commands of the simulated host (fake_linux): netplan, systemd-networkd, ifupdown2, the kernel and sockets."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from fake_linux import CHECK_CLIENT, FIXTURES, SERVER, WRITE_CLIENT, device_path, load_state, save_state

ADMIN_FILE = "etc/netplan/00-installer-config.yaml"
ADMIN_NETPLAN = {"network": {"version": 2, "ethernets": {
    "eth0": {"addresses": ["203.0.113.9/24"], "routes": [{"to": "default", "via": "203.0.113.1"}]},
    "eth1": {"addresses": ["192.0.2.10/24"]},
    "eth2": {"addresses": ["198.51.100.10/24"]},
}}}
MACS = {"eth0": "00:00:5e:00:53:03", "eth1": "00:00:5e:00:53:01", "eth2": "00:00:5e:00:53:02"}
DEFINITION_KEYS = ("addresses", "routes", "link", "id", "dhcp4", "match", "set-name", "access-points", "mtu")


def setup(host):
    admin = host.root / ADMIN_FILE
    admin.write_text("# administrator file (JSON flow form)\n" + json.dumps(ADMIN_NETPLAN) + "\n")
    admin.chmod(0o600)


def native(host, family):
    """Turn a new host into Debian with networkd or into Proxmox VE with ifupdown2."""
    host.path(ADMIN_FILE).unlink()
    if family == "networkd":
        # files netplan generated are gone with its configuration
        for path in host.path("/run/systemd/network").glob("10-netplan-*"):
            path.unlink()
        directory = host.path("/etc/systemd/network")
        directory.mkdir(parents=True)
        for name in ("eth0", "eth1", "eth2"):
            (directory / f"20_{name}.network").write_text(f"[Match]\nName={name}\n[Network]\n")
    else:
        directory = host.path("/etc/network/interfaces.d")
        directory.mkdir(parents=True)
        directory.parent.joinpath("interfaces").write_text(
            "auto lo\niface lo inet loopback\nauto eth0 eth1 eth2\n"
            "iface eth0 inet static\niface eth1 inet static\niface eth2 inet static\n"
            "source /etc/network/interfaces.d/*\n")
        # only a host with ifupdown2 has its tools
        host.install_stubs(SBIN)
    proxmox = family == "ifupdown2"
    host.path("/etc/os-release").write_text('ID=debian\nVERSION_ID="13"\n')
    # Debian names its point release only here (Debian 13.7 and the Debian 13.8 of Proxmox VE 9.3.1, measured)
    host.path("/etc/debian_version").write_text("13.8\n" if proxmox else "13.7\n")
    host.update(native=family, pve="yes" if proxmox else "no", routes6=[],
                pve_manager=[0, "installed 9.3.1"] if proxmox else [1, ""],
                services={**host.state["services"], "systemd-networkd": "inactive" if proxmox else "active",
                          "networking": "active" if proxmox else "inactive"})
    native_reload(host.root, family)


def measured(system, name):
    """A file of fixtures/linux_admin/systems: the output of a measured system (PROVENANCE.md there)."""
    return (FIXTURES / "systems" / system / name).read_text()


def _debian(host, system):
    host.path("/etc/os-release").write_text(measured(system, "os-release"))
    host.path("/etc/debian_version").write_text(measured(system, "debian_version"))
    # the rows of networkctl and netplan status have the keys of this system
    host.update(measured=system)


def debian_netplan(host):
    """Turn a new host into Debian 13.8 with netplan and systemd-networkd."""
    _debian(host, "debian-13.8")


def debian_12(host):
    """Turn a new host into Debian 12.15 with its own systemd-networkd files (systemd 252)."""
    native(host, "networkd")
    _debian(host, "debian-12.15")


def debian_ifupdown(host):
    """Turn a new host into Debian 13 with the classic ifupdown."""
    native(host, "ifupdown2")
    for name in SBIN:
        (host.root / "stub-sbin" / name).unlink()
    host.path("/etc/debian_version").write_text("13.7\n")
    host.update(native="ifupdown", pve="no", pve_manager=[1, ""])


# --- netplan and the kernel ----------------------------------------------------------------------------------------

class NetplanError(Exception):
    pass


def netplan_files(base):
    """The netplan files of a root in netplan's order: a name in /run hides /etc, which hides /lib."""
    found = {}
    for directory in ("lib/netplan", "etc/netplan", "run/netplan"):
        for path in sorted((Path(base) / directory).glob("*.yaml")):
            found[path.name] = path
    return [found[name] for name in sorted(found)]


def _error(path, text, needle, message):
    """netplan's error: the location, the message, the source line and a caret (format of netplan 1.1.2)."""
    lines = text.split("\n")
    number = next((index for index, line in enumerate(lines) if needle in line), 0)
    column = max(lines[number].find(needle), 0)
    return "%s:%d:%d: Error in network definition: %s\n%s\n%s^" % (path, number + 1, column + 1, message,
                                                                    lines[number], " " * column)


def _document(path):
    text = path.read_text()
    body = "\n".join(line for line in text.split("\n") if not line.startswith("#"))
    try:
        return text, json.loads(body)
    except ValueError:
        raise NetplanError("%s:1:1: Invalid YAML: could not parse the file\n%s\n^" % (path, text.split("\n")[0])) \
            from None


def merged(base):
    config = {}
    documents = []
    for path in netplan_files(base):
        text, document = _document(path)
        documents.append((path, text, document))
        network = document["network"]
        for section in ("ethernets", "vlans", "wifis"):
            for definition, values in network.get(section, {}).items():
                for key, value in values.items():
                    if key not in DEFINITION_KEYS:
                        raise NetplanError(_error(path, text, '"%s"' % key, "unknown key '%s'" % key))
                    if key == "addresses":
                        for item in value:
                            if "/" not in item:
                                raise NetplanError(_error(path, text, item, "address '%s' is missing /prefixlength"
                                                          % item))
                entry = config.setdefault(section, {}).setdefault(definition, {})
                for key, value in values.items():
                    if key == "addresses":
                        entry.setdefault("addresses", [])
                        entry["addresses"].extend(item for item in value if item not in entry["addresses"])
                    elif key == "routes":
                        entry.setdefault("routes", []).extend(value)
                    else:
                        entry[key] = value
    defined = set(config.get("ethernets", {})) | set(config.get("vlans", {}))
    for path, text, document in documents:
        for definition, values in document["network"].get("vlans", {}).items():
            if values.get("link") not in defined:
                raise NetplanError(_error(path, text, values.get("link") or definition,
                                          "%s: interface '%s' is not defined" % (definition, values.get("link"))))
    return config


def generate_backend(base, config):
    """netplan generate: one systemd-networkd file per definition in <root>/run/systemd/network (10-netplan-ID.network,
    and 10-netplan-ID.netdev for a VLAN, the names netplan 1.1.2 writes); the content is derived from the merged
    definition, so an edit of any key (also one status --diff-only does not compare, such as mtu) changes it."""
    directory = Path(base) / "run/systemd/network"
    directory.mkdir(parents=True, exist_ok=True)
    for path in directory.glob("10-netplan-*"):
        path.unlink()
    for section in ("ethernets", "vlans", "wifis"):
        for definition, values in sorted(config.get(section, {}).items()):
            body = json.dumps({"section": section, "id": definition, **values}, sort_keys=True) + "\n"
            (directory / ("10-netplan-%s.network" % definition)).write_text(body)
            if section == "vlans":
                (directory / ("10-netplan-%s.netdev" % definition)).write_text(
                    "[NetDev]\nName=%s\nKind=vlan\n\n[VLAN]\nId=%s\n" % (definition, values.get("id")))


def apply_config(root):
    state = load_state(root)
    config = merged(root)
    generate_backend(root, config)
    state["applied"] = config
    state["foreign_removed"] = []
    for name, values in config.get("vlans", {}).items():
        state["kernel_vlans"].setdefault(name, {"link": values["link"], "id": values["id"]})
    save_state(root, state)
    update_cut(root)


def update_cut(root):
    state = load_state(root)
    _links, addresses, _routes = kernel(root)
    state["cut"] = any(str(item) in state["breaks"] for items in addresses.values() for item in items)
    save_state(root, state)


def netplan_calls(host):
    """Every start of netplan on the host, by the name it was called with."""
    path = host.root / "netplan-calls"
    return path.read_text().splitlines() if path.exists() else []


def netplan(root, account, argv, program="netplan"):
    with (Path(root) / "netplan-calls").open("a") as calls:
        calls.write(" ".join((program, *argv)) + "\n")
    state = load_state(root)
    if program == "netplan" and (state.get("native") or state.get("measured")):
        # Debian and Proxmox VE keep netplan in /usr/sbin, outside the PATH of an account (measured: exit status 127).
        # sudo and systemd search /usr/sbin; the simulated host refuses the bare name there too, so that no command
        # depends on whose PATH it runs with
        return 127, "", "sh: 1: netplan: not found\n"
    if argv[:1] == ["generate"]:
        base = argv[2] if argv[1:2] == ["--root-dir"] else root
        try:
            generate_backend(base, merged(base))
        except NetplanError as exc:
            return 1, "", str(exc) + "\n"
        if base != root:
            # an unprivileged generate cannot reload systemd (measured on netplan 1.1.2): exit status 0
            return 0, "", ("Failed to send reload request: Permission denied\nReload daemon failed: Access denied\n"
                           "Command '['systemctl', 'daemon-reload', '--no-ask-password']' returned non-zero exit "
                           "status 1.\n")
        return 0, "", ""
    if argv == ["apply"]:
        state = load_state(root)
        if state["hang_apply"]:
            # a reload that hangs (a stuck networkd or udev) until it is killed; BusyBox timeout of the test image
            # kills only its child shell, so a stub left running gives up later without touching the host
            state["hang_apply"] -= 1
            save_state(root, state)
            (Path(root) / "apply-started").write_text("1")
            # the hanging stub keeps no descriptor of its callers (no pipe waits for it to end) and the test's teardown
            # stops it (FakeLinux.stop_hung)
            with (Path(root) / "hung-stubs").open("a") as pids:
                pids.write("%d\n" % os.getpid())
            null = os.open(os.devnull, os.O_RDWR)
            for descriptor in (0, 1, 2):
                os.dup2(null, descriptor)
            time.sleep(60)
            return 1, "", ""
        if state["slow_apply"]:
            (Path(root) / "apply-started").write_text("1")
            # the reload runs until a step waits for the safeguard lock it holds (flock leaves lock-waited), at most
            # slow_apply seconds
            deadline = time.monotonic() + state["slow_apply"]
            while not (Path(root) / "lock-waited").exists() and time.monotonic() < deadline:
                time.sleep(0.01)
        try:
            apply_config(root)
        except NetplanError as exc:
            return 1, "", str(exc) + "\n"
        return 0, "", ""
    if argv == ["status", "--all", "--format", "json"]:
        return 0, json.dumps(render_status(root)) + "\n", ""
    if argv == ["status", "--diff-only", "--format", "json"]:
        try:
            return 0, json.dumps(render_diff(root)) + "\n", ""
        except NetplanError as exc:
            return 1, "", str(exc) + "\n"
    return None


def native_models(root, family):
    from netops_core.plugins.lx.plan import linux_network_files

    directory = Path(root)
    if family == "networkd":
        paths = sorted(directory.glob("etc/systemd/network/*.network.d/50-netops-*.conf"))
    else:
        paths = [directory / linux_network_files.INTERFACES_FILE.lstrip("/")]
    models = []
    markers = tuple(value.encode("ascii") for value in (linux_network_files.HEADER, linux_network_files.METADATA))
    for path in paths:
        if path.is_file():
            # The managers ignore comments. The planner still checks the original file byte for byte.
            data = b"".join(line for line in path.read_bytes().splitlines(keepends=True)
                            if not line.lstrip().startswith(b"#") or line.startswith(markers))
            models.append(linux_network_files.parse(family, data))
    return models


def native_reload(root, family):
    from netops_core.plugins.lx.plan import linux_network_files

    state = load_state(root)
    config = json.loads(json.dumps(ADMIN_NETPLAN["network"]))
    vlans = config.setdefault("vlans", {})
    if family == "networkd":
        # Discarded netdev files do not remove an existing networkd VLAN from the kernel.
        vlans.update({name: {"link": entry["link"], "id": entry["id"]}
                      for name, entry in (state.get("applied") or {}).get("vlans", {}).items()})
    models = native_models(root, family)
    for model in models:
        for name in model.get("vlan", {}):
            parent, _, number = name.rpartition(".")
            if family == "networkd" and not all((Path(root) / path.lstrip("/")).exists()
                                               for path in linux_network_files.vlan_files(name)):
                continue
            vlans[name] = {"link": parent, "id": int(number)}
    for model in models:
        for key in model.get("ip-address", {}):
            name, _, address = key.partition(":")
            entry = vlans.get(name, config["ethernets"].get(name, {}))
            entry.setdefault("addresses", []).append(address)
        for key, route in model.get("static-route", {}).items():
            name = route["interface"]
            entry = vlans.get(name, config["ethernets"].get(name, {}))
            entry.setdefault("routes", []).append({"to": key, "via": route["via"]})
    state["applied"] = config
    if family == "networkd":
        state["kernel_vlans"].update(vlans)
        # networkd loaded its files now (the real clock of the files' modification times)
        state["networkd_loaded_usec"] = int(time.time() * 1e6)
    else:
        state["kernel_vlans"] = vlans
    state["restarts"].append(family)
    save_state(root, state)


def networkctl(root, account, args):
    from netops_core.plugins.lx.plan import linux_network_files

    if args not in (["list", "--json=short"], ["reload"]) and not (args[:1] == ["reconfigure"] and len(args) == 2):
        return None
    state = load_state(root)
    system = state.get("measured")
    if state["services"]["systemd-networkd"] != "active":
        # systemd 252 to 259, measured: networkctl fails while networkd does not run
        return 1, "", "systemd-networkd is not running, output might be incomplete.\n"
    if args[:1] == ["list"]:
        rows = json.loads((FIXTURES / "networkctl-list.json").read_text())["Interfaces"]
        if system:
            rows = json.loads(measured(system, "networkctl-list"))["Interfaces"]
            # the simulated interfaces have the keys the measured data interface has on this system
            template = {key: value for key, value in next(row for row in rows if row["Name"] == "data0").items()
                        if key != "Kind"}
            rows = [row for row in rows if row["Name"] == "lo"]
        links = render_links(root)
        active = {link["ifname"] for link in links}
        facts = {row["Name"]: row for row in rows if row["Name"] in active}
        for row in links:
            iface = row["ifname"]
            if not state.get("native"):
                owner = f"/run/systemd/network/10-netplan-{iface}.network"
            elif "." in iface:
                owner = linux_network_files.network_file(iface, "network")
            else:
                owner = f"/etc/systemd/network/20_{iface}.network"
            entry = facts.setdefault(iface, {**(template if system else {}), "Name": iface, "Index": row["ifindex"]})
            entry["AdministrativeState"] = "unmanaged"
            entry.pop("NetworkFile", None)
            if (Path(root) / owner.lstrip("/")).is_file():
                entry.update(AdministrativeState="configured", NetworkFile=owner)
                text = "".join(path.read_text() for path in (Path(root) / owner.lstrip("/")).parent.glob(
                    Path(owner).name + "*") if path.is_file())
                text += "".join(path.read_text() for path in (Path(root) / (owner.lstrip("/") + ".d")).glob("*.conf"))
                if "." in iface and "Address=" not in text and "IPv6AcceptRA=no" not in text:
                    # a link without a static address waits for an IPv6 router advertisement that the lab never
                    # sends (Debian 13.7, systemd 257, measured: a NetOps VLAN stayed "configuring")
                    entry["AdministrativeState"] = "configuring"
            if "NetworkFileDropins" in entry:
                entry["NetworkFileDropins"] = [
                    "%s.d/%s" % (owner, path.name)
                    for path in sorted((Path(root) / (owner.lstrip("/") + ".d")).glob("*.conf"))]
        facts.update(state.get("networkd_override", {}))
        return 0, json.dumps({"Interfaces": list(facts.values())}), ""
    if args == ["reload"]:
        native_reload(root, "networkd")
        if system == "debian-12.15":
            # systemd 252, measured: only a start of networkd moves its load time, a reload does not
            save_state(root, {**load_state(root), "networkd_loaded_usec": state["networkd_loaded_usec"]})
    return 0, "", ""


def ifquery(root, account, args):
    from netops_core.plugins.lx.plan import linux_network_files

    state = load_state(root)
    if "-i" in args:
        candidate = Path(args[args.index("-i") + 1]).read_text()
        if args[-1] == "netops-proof":
            if candidate.startswith("source "):
                return 0, "iface netops-proof inet manual\n", ""
            return 1, "", ""
        return int(bool(state.get("invalid_candidate"))), "[]", ""
    if args == ["-a", "-c"]:
        return state.get("ifquery_rc", 0), (FIXTURES / "ifquery-check.txt").read_text(), ""
    if args != ["-a", "-o", "json"]:
        return None
    rows = [row for row in json.loads((FIXTURES / "ifquery.json").read_text())
            if row["name"] in ("lo", "eth1") and row.get("addr_method")]
    for iface in ("eth0", "eth2"):
        rows.append({"name": iface, "auto": True, "addr_method": "static", "config": {}})
    models = native_models(root, "ifupdown2")
    if models:
        model, = models
        for iface in model.get("vlan", {}):
            rows.append({"name": iface, "auto": True, "config": {"vlan-id": iface.partition(".")[2]}})
        for to, values in model.get("static-route", {}).items():
            rows.append({"name": values["interface"], "auto": True, "config": {
                "post-up": linux_network_files.ifupdown_route_hook(to, values)}})
    return 0, json.dumps(rows + state.get("extra_ifquery", [])), ""


def ifreload(root, account, args):
    if args == ["-a", "-s"]:
        # syntax_err: the messages of the check (ifupdown2 3.3.0 logs them to stderr and exits 1 for a warning too)
        # syntax_new: further messages while the NetOps drop-in exists (a candidate that adds a warning or an error)
        state = load_state(root)
        new = state.get("syntax_new", "") if native_models(root, "ifupdown2") else ""
        return (1 if new else state.get("syntax_rc", 0)), "", state.get("syntax_err", "") + new
    if args[:2] != ["-a", "-X"]:
        return None
    native_reload(root, "ifupdown2")
    return 0, "", ""


def ss(root, account, args):
    """The established sockets: only the SSH connection of this exec is open (one connection per command)."""
    if args != ["-Htn", "state", "established"]:
        return None
    missing = load_state(root).get("missing_sockets", [])
    client = CHECK_CLIENT if account == "check" else WRITE_CLIENT
    port = os.environ.get("NETOPS_FAKE_PORT", "50000")
    return 0, "" if client in missing else f"0 0 {SERVER}:22 {client}:{port}\n", ""


def kernel(root):
    """The interfaces, IPv4 addresses and routes of the kernel: links of the hardware and the VLANs created (an apply
    never deletes a VLAN), addresses and routes networkd configured from the applied netplan state."""
    import ipaddress

    state = load_state(root)
    config = state["applied"]
    links = [{"name": name, "kind": "dummy", "mac": MACS[name]} for name in ("eth0", "eth1", "eth2")]
    for name, values in sorted(state["kernel_vlans"].items()):
        links.append({"name": name, "kind": "vlan", "mac": MACS.get(values["link"]), "link": values["link"],
                      "id": values["id"]})
    present = {link["name"] for link in links}
    addresses, routes = {}, []
    for section in ("ethernets", "vlans"):
        for name, values in config.get(section, {}).items():
            if name not in present:
                continue
            for text in values.get("addresses", ()):
                if [name, text] in state["foreign_removed"] or text in state["ignore"]:
                    continue
                addresses.setdefault(name, []).append(ipaddress.ip_interface(text))
            for route in values.get("routes", ()):
                if route["to"] in state["ignore"]:
                    continue
                routes.append({"dst": route["to"], "gateway": route["via"], "dev": name})
    return links, addresses, routes


def ip(root, account, argv):
    state = load_state(root)
    if argv[1:] == ["-j", "route", "show", "table", "all"]:
        if state.get("nm"):
            from fake_networkmanager import route_rows
            return 0, json.dumps(route_rows(root, argv[0])), ""
        # routes4: rows beside the main table, which name their table; routes6: every IPv6 row
        rows = state.get("routes6", []) if argv[0] == "-6" else [*render_routes(root), *state.get("routes4", ())]
        return 0, json.dumps(rows), ""
    if account == "check" and argv == ["-j", "-d", "link", "show"] and state.get("nm_fail_check_when_vlan"):
        if state["kernel_vlans"]:
            return 0, "[]", ""
    if argv == ["-j", "-d", "link", "show"]:
        return 0, json.dumps(render_links(root)) + "\n", ""
    if argv == ["-j", "addr", "show"]:
        return 0, json.dumps(render_addresses(root)) + "\n", ""
    if argv == ["-j", "route", "show"]:
        return 0, json.dumps(render_routes(root)) + "\n", ""
    if argv == ["-6", "-j", "route", "show"]:
        return 0, json.dumps([row for row in state.get("routes6", []) if "table" not in row]), ""
    if argv[:4] == ["-d", "-o", "link", "show"]:
        name = argv[-1]
        entry = load_state(root)["kernel_vlans"].get(name)
        if entry is None:
            return 1, "", ""
        return 0, f"8: {name}@{entry['link']}: flags vlan protocol 802.1Q id {entry['id']} <REORDER_HDR>\n", ""
    if argv[:3] in (["-4", "address", "del"], ["-4", "route", "del"]):
        assert account == "admin"
        return 0, "", ""
    if argv[:3] == ["-j", "route", "get"]:
        return 0, json.dumps([route_get(root, argv[3])]) + "\n", ""
    if argv[:3] == ["link", "show", "dev"]:
        if argv[3] in [link["name"] for link in kernel(root)[0]]:
            return 0, "%s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n" % argv[3], ""
        return 1, "", "Device \"%s\" does not exist.\n" % argv[3]
    if argv[:3] == ["link", "delete", "dev"]:
        assert account == "admin"
        state = load_state(root)
        if argv[3] not in state["kernel_vlans"]:
            return 1, "", "Cannot find device \"%s\"\n" % argv[3]
        if state.get("nm"):
            from fake_networkmanager import delete_link, waited
            waited(root, "delete " + argv[3])
            delete_link(root, state, argv[3])
        else:
            state["kernel_vlans"].pop(argv[3])
            save_state(root, state)
        return 0, "", ""
    return None


def render_addresses(root):
    links, addresses, _routes = kernel(root)
    result = [{"ifindex": 1, "ifname": "lo", "flags": ["LOOPBACK"], "mtu": 65536, "qdisc": "noop", "operstate": "DOWN",
               "group": "default", "txqlen": 1000, "link_type": "loopback", "address": "00:00:00:00:00:00",
               "broadcast": "00:00:00:00:00:00", "addr_info": []}]
    for index, link in enumerate(links, start=2):
        item = {"ifindex": index, **({"link": link["link"]} if link["kind"] == "vlan" else {}),
                "ifname": link["name"], "flags": ["BROADCAST", "NOARP", "UP", "LOWER_UP"], "mtu": 1500,
                "qdisc": "noqueue", "operstate": "UNKNOWN", "group": "default", "txqlen": 1000, "link_type": "ether",
                "address": link["mac"], "broadcast": "ff:ff:ff:ff:ff:ff", "addr_info": []}
        for number, address in enumerate(addresses.get(link["name"], ())):
            item["addr_info"].append({"family": "inet", "local": str(address.ip), "prefixlen": address.network.prefixlen,
                                      "scope": "global", **({"secondary": True} if number else {}),
                                      "label": link["name"], "valid_life_time": 4294967295,
                                      "preferred_life_time": 4294967295})
        # addresses6: further IPv6 addresses of an interface, such as one from a router advertisement
        item["addr_info"] += [{"family": "inet6", "local": address, "prefixlen": 64, "scope": "global", "dynamic": True,
                               "mngtmpaddr": True, "valid_life_time": 86400, "preferred_life_time": 14400}
                              for address in load_state(root).get("addresses6", {}).get(link["name"], ())]
        if load_state(root).get("nm") and link["kind"] == "vlan":
            result.append(item)
            continue
        item["addr_info"].append({"family": "inet6", "local": "2001:db8::5eff:fe10:%x" % index, "prefixlen": 64,
                                  "scope": "link", "valid_life_time": 4294967295, "preferred_life_time": 4294967295})
        result.append(item)
    return result


def render_links(root):
    links, _addresses, _routes = kernel(root)
    # link_masters: a port of a bridge or bond (ip -d link names its master)
    masters = load_state(root).get("link_masters", {})
    result = [{"ifindex": 1, "ifname": "lo", "flags": ["LOOPBACK"], "mtu": 65536, "qdisc": "noop", "operstate": "DOWN",
               "linkmode": "DEFAULT", "group": "default", "txqlen": 1000, "link_type": "loopback",
               "address": "00:00:00:00:00:00", "broadcast": "00:00:00:00:00:00", "promiscuity": 0, "allmulti": 0,
               "min_mtu": 0, "max_mtu": 0, "inet6_addr_gen_mode": "eui64", "num_tx_queues": 1, "num_rx_queues": 1,
               "gso_max_size": 65536, "gso_max_segs": 65535, "tso_max_size": 524280, "tso_max_segs": 65535,
               "gro_max_size": 65536}]
    for index, link in enumerate(links, start=2):
        info = ({"info_kind": "vlan", "info_data": {"protocol": "802.1Q", "id": link["id"], "flags": ["REORDER_HDR"]}}
                if link["kind"] == "vlan" else {"info_kind": "dummy"})
        result.append({"ifindex": index, **({"link": link["link"]} if link["kind"] == "vlan" else {}),
                       **({"master": masters[link["name"]]} if link["name"] in masters else {}),
                       "ifname": link["name"], "flags": ["BROADCAST", "NOARP", "UP", "LOWER_UP"], "mtu": 1500,
                       "qdisc": "noqueue", "operstate": "UNKNOWN", "linkmode": "DEFAULT", "group": "default",
                       "txqlen": 1000, "link_type": "ether", "address": link["mac"],
                       "broadcast": "ff:ff:ff:ff:ff:ff", "promiscuity": 0, "allmulti": 0, "min_mtu": 0,
                       "max_mtu": 65535 if link["kind"] == "vlan" else 0, "linkinfo": info,
                       "inet6_addr_gen_mode": "eui64", "num_tx_queues": 1, "num_rx_queues": 1, "gso_max_size": 65536,
                       "gso_max_segs": 65535, "tso_max_size": 65536, "tso_max_segs": 65535, "gro_max_size": 65536})
    # link_rows: other fields of a link, or a further link such as the veth port of a container
    for name, fields in load_state(root).get("link_rows", {}).items():
        row = next((row for row in result if row["ifname"] == name), None)
        if row is None:
            result.append({**fields, "ifname": name})
        else:
            row.update(fields)
    return result


def render_routes(root):
    import ipaddress

    _links, addresses, routes = kernel(root)
    result = []
    for route in routes:
        if route["dst"] == "default":
            result.append({"dst": "default", "gateway": route["gateway"], "dev": route["dev"], "protocol": "static",
                           "metric": 100, "flags": []})
    for name, items in sorted(addresses.items()):
        for item in items:
            result.append({"dst": str(item.network), "dev": name, "protocol": "kernel", "scope": "link",
                           "prefsrc": str(item.ip), "flags": []})
    for route in routes:
        if route["dst"] != "default":
            network = ipaddress.ip_network(route["dst"])
            dst = str(network.network_address) if network.prefixlen == 32 else str(network)
            result.append({"dst": dst, "gateway": route["gateway"], "dev": route["dev"], "protocol": "static",
                           "flags": []})
    return result


def route_get(root, destination):
    import ipaddress

    _links, addresses, routes = kernel(root)
    target = ipaddress.ip_address(destination)
    best = None
    for name, items in addresses.items():
        for item in items:
            if target in item.network and (best is None or item.network.prefixlen > best[0]):
                best = (item.network.prefixlen, {"dst": destination, "dev": name, "prefsrc": str(item.ip)})
    for route in routes:
        network = ipaddress.ip_network("0.0.0.0/0" if route["dst"] == "default" else route["dst"])
        if target in network and (best is None or network.prefixlen > best[0]):
            source = addresses.get(route["dev"], [None])[0]
            best = (network.prefixlen, {"dst": destination, "gateway": route["gateway"], "dev": route["dev"],
                                        "prefsrc": str(source.ip) if source else None})
    return {**best[1], "flags": [], "uid": 1001, "cache": []}


def render_status(root):
    state = load_state(root)
    links, addresses, _routes = kernel(root)
    config = state["applied"]
    defined = set(config.get("ethernets", {})) | set(config.get("vlans", {}))
    status = json.loads((FIXTURES / "netplan-status.json").read_text())
    template = {}
    if state.get("measured"):
        status = json.loads(measured(state["measured"], "netplan-status.json"))
        template = status["enp1s0"]
    result = {"netplan-global-state": status["netplan-global-state"], "lo": status["lo"]}
    for index, link in enumerate(links, start=2):
        backend = state["backend"].get(link["name"], "networkd") if link["name"] in defined else None
        result[link["name"]] = {
            **{key: value for key, value in template.items() if key not in ("backend", "id")},
            "index": index, "adminstate": "UP", "operstate": "UP",
            "type": "vlan" if link["kind"] == "vlan" else "ethernet",
            **({"backend": backend, "id": state["netplan_ids"].get(link["name"], link["name"])} if backend else {}),
            "macaddress": link["mac"],
            "addresses": [{str(item.ip): {"prefix": item.network.prefixlen}} for item in addresses.get(link["name"], ())],
            "routes": []}
    if "docker0" in status:
        result["docker0"] = status["docker0"]
    return result


def render_diff(root):
    """netplan status --diff-only --format json (keys of netplan 1.1.2, fixtures/linux_admin/netplan-status-diff.json):
    the files against the kernel; IPv4 only, as the simulated host has no IPv6 configuration."""
    files = merged(root)
    links, addresses, routes = kernel(root)
    index = {link["name"]: number for number, link in enumerate(links, start=2)}
    result = {"interfaces": {}, "missing_interfaces_system": {},
              "missing_interfaces_netplan": {"lo": {"type": "loopback", "index": 1},
                                             "docker0": {"type": "bridge", "index": len(links) + 2}}}
    for section, kind in (("ethernets", "ethernet"), ("vlans", "vlan")):
        for name, values in sorted(files.get(section, {}).items()):
            if name not in index:
                result["missing_interfaces_system"][name] = {"type": kind}
                continue
            live = [str(item) for item in addresses.get(name, ())]
            wanted = values.get("addresses", [])
            live_routes = [(route["dst"], route["gateway"]) for route in routes if route["dev"] == name]
            wanted_routes = [(route["to"], route["via"]) for route in values.get("routes", ())]
            system, netplan_state = {}, {}
            if [item for item in wanted if item not in live]:
                system["missing_addresses"] = [item for item in wanted if item not in live]
            if [item for item in wanted_routes if item not in live_routes]:
                system["missing_routes"] = [_diff_route(*item) for item in wanted_routes if item not in live_routes]
            if [item for item in live if item not in wanted]:
                netplan_state["missing_addresses"] = [item for item in live if item not in wanted]
            if [item for item in live_routes if item not in wanted_routes]:
                netplan_state["missing_routes"] = [_diff_route(*item) for item in live_routes
                                                   if item not in wanted_routes]
            if system or netplan_state:
                result["interfaces"][name] = {"index": index[name], "name": name, "id": name, "system_state": system,
                                              "netplan_state": netplan_state}
    defined = set(files.get("ethernets", {})) | set(files.get("vlans", {}))
    for link in links:
        if link["name"] not in defined:
            result["missing_interfaces_netplan"][link["name"]] = {"type": link["kind"], "index": index[link["name"]]}
    return result


def _diff_route(to, via):
    return {"family": 2, "to": "0.0.0.0/0" if to == "default" else to, "via": via, "from": "", "metric": 4294967295,
            "table": 254, "type": "unicast"}


def nmcli(root, account, args):
    from fake_networkmanager import nmcli as nm_tool
    return nm_tool(root, account, args)


def restorecon(root, account, args):
    from fake_networkmanager import restorecon as label
    return label(root, account, args)


def busctl(root, account, args):
    """busctl get-property of the StateChangeTimestamp of systemd-networkd.service: the realtime (microseconds) of
    its last start or reload (Type=notify-reload, RELOADING=1 also for networkctl reload); systemd 252 (Type=notify)
    keeps the time of the last start."""
    if args != ["get-property", "org.freedesktop.systemd1",
                "/org/freedesktop/systemd1/unit/systemd_2dnetworkd_2eservice", "org.freedesktop.systemd1.Unit",
                "StateChangeTimestamp"]:
        return None
    return 0, "t %d\n" % load_state(root).get("networkd_loaded_usec", 0), ""


# the read of the netplan files: its find reports the type of a name without following a link
NETPLAN_FIND = ["-mindepth", "1", "-maxdepth", "1", "-name", "*.yaml", "!", "-name", ".*", "-printf", "%y %p\\n"]


def find(root, account, args):
    """GNU find of the netplan files (the test image has BusyBox find without -printf); None for any other find.
    netplan_find_fails: it stops with an error after the names of this directory."""
    if args[1:] != NETPLAN_FIND or not args[0].endswith("/"):
        return None
    rows = []
    with os.scandir(args[0]) as entries:
        for entry in sorted(entries, key=lambda item: item.name):
            if entry.name.endswith(".yaml") and not entry.name.startswith("."):
                kind = ("l" if entry.is_symlink() else "d" if entry.is_dir() else "f" if entry.is_file() else "p")
                rows.append("%s %s%s\n" % (kind, device_path(root, args[0]), entry.name))
    failed = load_state(root).get("netplan_find_fails") == device_path(root, args[0]).rstrip("/")
    return int(failed), "".join(rows), "find: Input/output error\n" if failed else ""


def dpkg_query(root, account, args):
    """The installed NetworkManager package (nm_package: exit status and output); None for any other package."""
    if args != ["-W", "-f=${db:Status-Status} ${Version}", "network-manager"]:
        return None
    rc, out = load_state(root).get("nm_package", [1, ""])
    return rc, out, "" if rc == 0 else "dpkg-query: no packages found matching network-manager\n"


def dpkg(root, account, args):
    """dpkg --compare-versions A ge B for versions without an epoch and without ~."""
    if args[:1] != ["--compare-versions"] or len(args) != 4 or args[2] != "ge":
        return None

    def key(version):
        # the upstream version and the revision: text and numbers in turn, a letter sorts before any other character
        return [[([(not char.isalpha(), char) for char in text], int(number or 0))
                 for text, number in re.findall(r"([^0-9]*)([0-9]*)", part)] for part in version.rsplit("-", 1)]
    return int(key(args[1]) < key(args[3])), "", ""


def sleep(root, account, args):
    from fake_networkmanager import sleep as wait
    return wait(root, account, args)


COMMANDS = {"netplan": netplan, "networkctl": networkctl, "ifquery": ifquery, "ifreload": ifreload, "ss": ss, "ip": ip,
            "nmcli": nmcli, "busctl": busctl, "restorecon": restorecon,
            "find": find, "dpkg-query": dpkg_query, "dpkg": dpkg, "sleep": sleep,
            "netplan-sbin": lambda root, account, args: netplan(root, account, args, "/usr/sbin/netplan")}
# ifupdown2 installs its tools in /usr/sbin, outside the PATH of an account (Proxmox VE 9.3.1 on Debian 13.8, measured:
# PATH=/usr/local/bin:/usr/bin:/bin:/usr/games); sudo (secure_path) and systemd services find them: their stubs are
# in stub-sbin, named /usr/sbin/<tool> in a command, and only sudo and a started service search it
SBIN = ("ifquery", "ifreload")
# find and dpkg-query have the stubs of fake_linux; dpkg and the simulated sleep only a host that installs them
PROGRAMS = tuple(name for name in COMMANDS if name not in (*SBIN, "find", "dpkg-query", "dpkg", "sleep"))
# a command that names netplan with its path calls another stub than the bare name; the SELinux file is found under the
# root by the variable every command of the host has
PATHS = {"/usr/sbin/netplan": "netplan-sbin", "/usr/sbin/restorecon": "restorecon",
         "/sys/fs/selinux/enforce": '"$NETOPS_FAKE_ROOT"/sys/fs/selinux/enforce'}


def handle(root, account, program, args):
    """The answer (exit status, stdout, stderr) of a command of this family, None for any other command."""
    command = COMMANDS.get(program)
    return None if command is None else command(root, account, args)
