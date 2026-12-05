"""NetworkManager behavior for fake_linux, using the Fedora 43 capture's formats."""

import configparser
import io
import json
from pathlib import Path

from fake_linux import ADMIN_FILE, ADMIN_NETPLAN, FIXTURES, FakeLinux, load_state, render_routes, save_state
from netops_admin import linux_networkmanager as nm

CAPTURE = FIXTURES / "networkmanager"
PATH = Path(nm.DIRECTORY.lstrip("/"))
PARENT_UUID = "b631d7c4-f629-4170-862b-af09a525fc02"
FOREIGN = next(line for line in (CAPTURE / "connections.txt").read_text().splitlines() if line.startswith("Wired"))


class FakeNetworkManager(FakeLinux):
    def __init__(self, root):
        super().__init__(root)
        self.path(ADMIN_FILE).unlink()
        self.path("/etc/os-release").write_text('NAME="Fedora Linux"\nID=fedora\nVERSION_ID=43\n')
        (self.root / PATH).mkdir(parents=True)
        for directory in ("sys/class/net", "proc/net/vlan"):
            (self.root / directory).mkdir(parents=True)
        services = dict(self.state["services"], **{"systemd-networkd": "inactive", "NetworkManager": "active",
                                                   "systemd-timesyncd": "inactive"})
        self.update(nm=True, services=services, nm_loaded={}, nm_extra_connections="", nm_vlan_details={},
                    nm_ipv4_extra=[], nm_ipv6_extra=[], nm_reload_fails=False, check_sudo="nm")


def _config(data):
    config = configparser.ConfigParser(interpolation=None)
    config.read_string(data)
    return config


def _render(name, uid, parent, tag, method="disabled", addresses="", routes=""):
    config = _config((CAPTURE / "vlan.nmconnection").read_text())
    config["connection"].update(id="netops-" + name, uuid=uid, **{"interface-name": name})
    config["vlan"].update(parent=parent, id=tag)
    config["ipv4"] = {}
    for number, item in enumerate(filter(None, addresses.split(",")), 1):
        config["ipv4"]["address%d" % number] = item
    config["ipv4"]["method"] = method
    for number, item in enumerate(filter(None, routes.split(",")), 1):
        config["ipv4"]["route%d" % number] = item.replace(" ", ",")
    out = io.StringIO()
    config.write(out, space_around_delimiters=False)
    return out.getvalue().rstrip() + "\n"


def _vlan(root, state, data):
    config = _config(data)
    name = config["connection"]["interface-name"]
    vlan = config["vlan"]
    ipv4 = config["ipv4"]
    state["applied"].setdefault("vlans", {})[name] = {
        "link": vlan["parent"], "id": int(vlan["id"]),
        "addresses": [value for key, value in ipv4.items() if key.startswith("address")],
        "routes": [dict(zip(("to", "via"), value.split(","))) for key, value in ipv4.items() if key.startswith("route")],
    }
    state["kernel_vlans"][name] = {"link": vlan["parent"], "id": int(vlan["id"])}
    (root / "sys/class/net" / name).touch()
    (root / "proc/net/vlan" / name).write_text(f"{name}  VID: {vlan['id']}\t REORDER_HDR: 1\nDevice: {vlan['parent']}\n")


def _load(root, state):
    state["nm_loaded"] = {str(path.relative_to(root)): path.read_text()
                          for path in (root / PATH).glob("netops-*.nmconnection")}


def boot(root, state):
    state["applied"] = ADMIN_NETPLAN["network"].copy()
    state["kernel_vlans"] = {}
    _load(root, state)
    for directory in ("sys/class/net", "proc/net/vlan"):
        for path in (root / directory).iterdir():
            path.unlink()
    for data in state["nm_loaded"].values():
        _vlan(root, state, data)
    save_state(root, state)


def route_rows(root, version):
    state = load_state(root)
    if version == "-4":
        return [*render_routes(root), *state["nm_ipv4_extra"]]
    fixture = json.loads((CAPTURE / "ipv6-routes.json").read_text())
    vlan_rows = [{**fixture[-1], "dev": name} for name in state["applied"].get("vlans", ())]
    return [fixture[0], *vlan_rows, *state["nm_ipv6_extra"]]


def nmcli(root, account, args):
    state = load_state(root)
    if args == ["-t", "-f", "DEVICE,STATE,CONNECTION", "device"]:
        if "nm_devices_output" in state:
            return 0, state["nm_devices_output"], ""
        rows = ["lo:connected (externally):lo", r"eth1:connected:Wired\: lab\\demo",
                "eth0:connected:management", "eth2:connected:spare"]
        rows += [f"{name}:connected:netops-{name}" for name in state["applied"].get("vlans", ())]
        return 0, "\n".join(rows) + "\n", ""
    if args == ["-t", "-f", "NAME,UUID,TYPE,DEVICE,FILENAME", "connection", "show"]:
        rows = [FOREIGN.replace("ethernet::", "ethernet:eth1:"),
                f"spare:{PARENT_UUID}:dummy:eth2:/etc/NetworkManager/system-connections/spare.nmconnection"]
        for path, data in state["nm_loaded"].items():
            conn = _config(data)["connection"]
            name = conn["interface-name"]
            active = name if name in state["applied"].get("vlans", {}) else ""
            rows.append(f'{conn["id"]}:{conn["uuid"]}:vlan:{active}:/{path}')
        return 0, "\n".join(rows) + "\n" + state["nm_extra_connections"], ""
    if args[:5] == ["-g", "connection.interface-name,vlan.parent,vlan.id", "connection", "show", "uuid"]:
        uid = args[5]
        if uid in state["nm_vlan_details"]:
            return 0, state["nm_vlan_details"][uid], ""
        for data in state["nm_loaded"].values():
            config = _config(data)
            if config["connection"]["uuid"] == uid:
                return 0, "{}\n{}\n{}\n".format(config["connection"]["interface-name"],
                                                  config["vlan"]["parent"], config["vlan"]["id"]), ""
        return 10, "", "unknown connection"
    if args[:3] == ["--offline", "connection", "add"]:
        options = dict(zip(args[3::2], args[4::2]))
        return 0, _render(options["ifname"], options["connection.uuid"], options["vlan.parent"], options["vlan.id"]), ""
    if args[:3] == ["--offline", "connection", "modify"]:
        import sys
        config = _config(sys.stdin.read())
        conn, vlan = config["connection"], config["vlan"]
        options = dict(zip(args[3::2], args[4::2]))
        return 0, _render(conn["interface-name"], conn["uuid"], vlan["parent"], vlan["id"],
                          options["ipv4.method"], options["ipv4.addresses"], options["ipv4.routes"]), ""
    if args == ["--wait", "10", "connection", "reload"]:
        if state["nm_reload_fails"]:
            state["nm_reload_fails"] = False
            save_state(root, state)
            return 1, "", "reload failed"
        _load(root, state)
        save_state(root, state)
        return 0, "", ""
    if args[:5] == ["--wait", "10", "connection", "up", "uuid"]:
        for data in state["nm_loaded"].values():
            if _config(data)["connection"]["uuid"] == args[5]:
                _vlan(root, state, data)
                save_state(root, state)
                return 0, "", ""
        return 10, "", "unknown connection"
    raise AssertionError(args)


def delete_link(root, state, name):
    state["applied"]["vlans"].pop(name)
    state["kernel_vlans"].pop(name)
    for directory in ("sys/class/net", "proc/net/vlan"):
        (root / directory / name).unlink()
    save_state(root, state)
