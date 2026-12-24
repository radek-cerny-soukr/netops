"""The network tables on every supported system: Debian with netplan or networkd and Fedora with NetworkManager.

The simulated hosts answer in the forms measured on these systems (fixtures/linux_admin/systems, PROVENANCE.md there).
A simulated Debian has netplan only as /usr/sbin/netplan: the bare name exits with 127, also inside a script.
"""

from __future__ import annotations

import json
import re

import pytest

import fake_linux_network as hosts
from fake_linux import FakeLinux, Killed, copy_tree
from fake_networkmanager import FakeNetworkManager, fedora
from netops_admin import access, enrollment, execute, plugin_host
from netops_admin.errors import Rejected
from test_linux_admin import DEVICE, NETPLAN, approved, clean, device_writes, make_runtime, request, undo_change

common = plugin_host.lx_layer("plan.common")
linux_network = plugin_host.lx_layer("plan.linux_network")
linux_network_files = plugin_host.lx_layer("plan.linux_network_files")
linux_network_io = plugin_host.lx_layer("adapter.linux_network_io")
lx_reads = plugin_host.lx_layer("adapter.reads")
lx_transaction = plugin_host.lx_layer("adapter.transaction")
netplan = plugin_host.lx_layer("plan.netplan")
nm = plugin_host.lx_layer("plan.linux_networkmanager")
support = plugin_host.lx_layer("plan.support")
system = plugin_host.lx_layer("identity.system")

# name: (host, setup, firmware, network manager)
SYSTEMS = {
    "debian-13-netplan": (FakeLinux, hosts.debian_netplan, "debian 13.8", "netplan"),
    "debian-12-networkd": (FakeLinux, hosts.debian_12, "debian 12.15", "networkd"),
    "fedora-44": (FakeNetworkManager, lambda host: fedora(host, "44"), "fedora 44", "networkmanager"),
    "fedora-45": (FakeNetworkManager, lambda host: fedora(host, "45"), "fedora 45", "networkmanager"),
}
OTHERS = {
    "debian-13-networkd": (FakeLinux, lambda host: host.native("networkd"), "debian 13.7", "networkd"),
    "debian-13-ifupdown": (FakeLinux, hosts.debian_ifupdown, "debian 13.7", "ifupdown"),
    "proxmox": (FakeLinux, lambda host: host.native("ifupdown2"), "proxmox-ve 9.3.1", "ifupdown2"),
    "ubuntu-22.04": (FakeLinux, lambda host: jammy(host), "ubuntu 22.04.5", "netplan"),
}
VLAN = "eth2.30"
ROUTE = "203.0.113.192/27"
# a netplan command that is not named with its path (the word after a path of a file is no command)
BARE = re.compile(r"(?:^|[^/a-z])netplan (?:generate|apply|status)")


def jammy(host):
    release = host.path("/etc/os-release")
    release.write_text(release.read_text().replace("24.04", "22.04"))


@pytest.fixture(scope="module")
def templates():
    return {}


@pytest.fixture
def enrolled(tmp_path, tmp_path_factory, monkeypatch, templates):
    """enrolled(name): the runtime and a copy of the host of a system, which is enrolled once per module."""
    def make(name):
        kind, setup, firmware, manager = {**SYSTEMS, **OTHERS}[name]
        if name not in templates:
            base = tmp_path_factory.mktemp("system")
            with pytest.MonkeyPatch.context() as patch:
                host = kind(base / "device")
                host.install(patch)
                setup(host)
                result = enrollment.run(make_runtime(base, host), DEVICE, None)
            assert result["self_test"] == "reverted" and result["firmware"] == firmware
            assert linux_manager(host) == manager
            templates[name] = base, host
        base, host = templates[name]
        fake = kind.copy(host, tmp_path / "device")
        fake.install(monkeypatch)
        for directory in ("state", "audit"):
            copy_tree(base / directory, tmp_path / directory)
        fake.log.clear()
        fake.check_log.clear()
        return make_runtime(tmp_path, fake), fake
    return make


def linux_manager(host):
    rc, out, _err = host.linux_command(lx_reads._sh(system.MANAGER_READ, "manager"))
    return system.manager(system.manager_states(rc, out))


def shells(runtime):
    device = access.DeviceAccess(runtime.config.devices[DEVICE])
    return lx_transaction.Session(device), lx_transaction.Session(device, check=True)


def refused(call, *args):
    with pytest.raises(Rejected) as caught:
        call(*args)
    return caught.value.reason_codes


def objects(manager):
    """The change of each table and what must exist before it: Admin changes only its own VLANs on NetworkManager."""
    owner = VLAN if manager == "networkmanager" else "eth1"
    address = ("ip-address", owner + ":192.0.2.3/28", {})
    route = ("static-route", ROUTE, {"via": "192.0.2.1", "interface": owner})
    if manager != "networkmanager":
        return {"ip-address": ((), ("ip-address", "eth1:192.0.2.20/24", {})), "vlan": ((), ("vlan", VLAN, {})),
                "static-route": ((), route)}
    vlan = ("vlan", VLAN, {})
    return {"vlan": ((), vlan), "ip-address": ((vlan,), address), "static-route": ((vlan, address), route)}


def files(fake):
    """The own files of the network families with their content and mode."""
    return {str(path.relative_to(fake.root)): (path.read_bytes(), path.stat().st_mode & 0o777)
            for pattern in ("etc/netplan/90-netops.yaml", "etc/systemd/network/**/50-netops-*",
                            "etc/network/interfaces.d/netops", "etc/NetworkManager/system-connections/netops-*")
            for path in fake.root.glob(pattern)}


def network(fake):
    """The links, addresses and routes of the kernel."""
    return tuple(fake.linux_command(command)[1] for command in (lx_reads.LINKS, lx_reads.ADDRESSES, lx_reads.ROUTES))


# --- every table on every system -------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", SYSTEMS)
@pytest.mark.parametrize("table", ["ip-address", "vlan", "static-route"])
def test_create_and_return(enrolled, name, table):
    runtime, fake = enrolled(name)
    manager = SYSTEMS[name][3]
    needed, (table, key, changes) = objects(manager)[table]
    for item in needed:
        assert approved(runtime, request(item[0], "create", *item[1:]))["result"] == "confirmed"
    before, kernel = files(fake), network(fake)
    created = approved(runtime, request(table, "create", key, changes))
    assert created["result"] == "confirmed", created.get("reason_codes")
    plan = created["plan"]
    assert (plan["family"], plan["network_manager"], plan["firmware"]) == (manager, manager, SYSTEMS[name][2])
    assert plan["firmware_support"]["status"] == "tested"
    after = files(fake)
    assert after != before and network(fake) != kernel
    assert {mode for _data, mode in after.values()} == {0o644 if manager == "networkd" else 0o600}
    undone = undo_change(runtime, created, key)
    assert undone["result"] == "confirmed", undone.get("reason_codes")
    assert (files(fake), network(fake)) == (before, kernel)
    clean(fake)


@pytest.mark.parametrize("name", SYSTEMS)
@pytest.mark.parametrize("table", ["ip-address", "vlan", "static-route"])
def test_delete_and_return(enrolled, name, table):
    runtime, fake = enrolled(name)
    needed, (table, key, changes) = objects(SYSTEMS[name][3])[table]
    for item in needed:
        assert approved(runtime, request(item[0], "create", *item[1:]))["result"] == "confirmed"
    before, kernel = files(fake), network(fake)
    assert approved(runtime, request(table, "create", key, changes))["result"] == "confirmed"
    after = files(fake)
    deleted = approved(runtime, request(table, "delete", key, endpoint_impact=key))
    assert deleted["result"] == "confirmed", deleted.get("reason_codes")
    assert (files(fake), network(fake)) == (before, kernel)
    restored = undo_change(runtime, deleted, key)
    assert restored["result"] == "confirmed", restored.get("reason_codes")
    assert files(fake) == after
    clean(fake)


@pytest.mark.parametrize("name", SYSTEMS)
@pytest.mark.parametrize("table", ["ip-address", "vlan", "static-route"])
def test_the_guard_returns_a_change_nobody_confirmed(enrolled, name, table):
    runtime, fake = enrolled(name)
    needed, (table, key, changes) = objects(SYSTEMS[name][3])[table]
    for item in needed:
        assert approved(runtime, request(item[0], "create", *item[1:]))["result"] == "confirmed"
    before, kernel = files(fake), network(fake)
    fake.hooks.append(("^id -un && ", lambda: fake.access_fault("check", "cut")))
    record = approved(runtime, request(table, "create", key, changes))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_login_failed"], record
    assert (files(fake), network(fake)) == (before, kernel)
    clean(fake)


# --- netplan is named with its path, and only where it manages the network ------------------------------------------

def test_debian_names_netplan_with_its_path_everywhere(enrolled):
    runtime, fake = enrolled("debian-13-netplan")
    # the simulated Debian has no bare netplan: not for an account, not for root and not in a nested script
    for command in ("netplan status --all --format json", "sudo -n netplan generate",
                    "sh -c 'x=$(netplan generate --root-dir /nowhere) || exit'",
                    "sudo -n /bin/sh -c 'timeout 5 /bin/sh -c \"netplan apply\"'"):
        assert fake.linux_command(command)[0] == 127, command
    (fake.root / "netplan-calls").unlink()
    fake.log.clear()
    scripts = []
    fake.hooks.append(("netops-write", lambda: scripts.extend(
        path.read_text() for path in fake.path("/var/lib/netops-admin").glob("*/restore"))))
    fake.hooks.append(("^id -un && ", lambda: fake.access_fault("check", "cut")))
    record = approved(runtime, request("vlan", "create", VLAN))
    assert record["result"] == "reverted", record
    assert record["plan"]["reload"] == ["/usr/sbin/netplan generate", "/usr/sbin/netplan apply"]
    calls = [line.split() for line in hosts.netplan_calls(fake)]
    assert {call[0] for call in calls} == {"/usr/sbin/netplan"}
    # the reads, the validation, the write and the return of the guard
    assert [call[1] for call in calls].count("apply") == 2
    assert {tuple(call[1:3]) for call in calls} >= {("status", "--all"), ("status", "--diff-only"), ("apply",),
                                                    ("generate",), ("generate", "--root-dir")}
    assert len(scripts) == 1 and "/usr/sbin/netplan generate && /usr/sbin/netplan apply" in scripts[0]
    assert not [text for text in (*fake.log, *fake.check_log, *scripts) if BARE.search(text)]


@pytest.mark.parametrize("name", ["debian-13-networkd", "debian-12-networkd"])
def test_native_networkd_never_runs_an_installed_netplan(enrolled, name):
    runtime, fake = enrolled(name)
    fake.path("/etc/netplan/50-unused.yaml").write_text("network: {version: 2}\n")
    assert linux_manager(fake) == "networkd"
    for table, key in (("ip-address", "eth1:192.0.2.20/24"), ("vlan", VLAN)):
        assert refused(execute.preview, runtime, DEVICE, request(table, "create", key)) == ["linux_mixed_ownership"]
    facts = lx_reads.facts(*shells(runtime))
    assert facts.status == {} and facts.addresses
    assert hosts.netplan_calls(fake) == [] and device_writes(fake) == [] and files(fake) == {}
    clean(fake)


@pytest.mark.parametrize("name", ["proxmox", "debian-13-ifupdown", "fedora-45"])
def test_a_host_without_networkd_never_runs_netplan(enrolled, name):
    runtime, fake = enrolled(name)
    facts = lx_reads.facts(*shells(runtime))
    assert facts.status == {} and facts.extra["network_files"] == {} and facts.addresses
    item = request("vlan", "create", VLAN)
    if name == "debian-13-ifupdown":
        assert refused(execute.preview, runtime, DEVICE, item) == ["linux_family_unsupported"]
    else:
        assert approved(runtime, item)["result"] == "confirmed"
    assert hosts.netplan_calls(fake) == []
    assert not [command for command in (*fake.log, *fake.check_log) if BARE.search(command)]


def test_a_failed_netplan_read_stays_an_error(enrolled, monkeypatch):
    runtime, fake = enrolled("debian-13-netplan")

    def failed(address, port, login, credential, host_key_line, command, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, command, **options)
        if command == failing:
            result.rc = 1
        elif command == incomplete:
            result.stdout = b'{"Interfaces":[{"NetworkFile":7}]}'
        return result
    monkeypatch.setattr(access.ssh, "run_command", failed)
    item = request("ip-address", "create", "eth1:192.0.2.20/24")
    for failing, incomplete, code in ((lx_reads.STATUS, None, "linux_read_failed"),
                                      (lx_reads.NETPLAN_DIFF, None, "linux_read_failed"),
                                      (None, lx_reads.NETWORKCTL, "linux_read_incomplete")):
        assert refused(execute.preview, runtime, DEVICE, item) == [code]
    assert device_writes(fake) == []


# --- refusals --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["debian-13-ifupdown", "ubuntu-22.04"])
@pytest.mark.parametrize("table", ["ip-address", "vlan", "static-route"])
def test_an_unsupported_network_is_refused_without_a_write(enrolled, name, table):
    runtime, fake = enrolled(name)
    _needed, (table, key, changes) = objects(OTHERS[name][3])[table]
    for op, values in (("create", changes), ("delete", {})):
        assert refused(execute.preview, runtime, DEVICE, request(table, op, key, values)) == [
            "linux_family_unsupported"]
    assert device_writes(fake) == [] and files(fake) == {}
    clean(fake)


def test_the_supported_systems_have_all_three_tables():
    rows = {("debian", "13", "netplan"), ("debian", "12", "networkd"), ("debian", "13", "networkd"),
            ("fedora", "44", "networkmanager"), ("fedora", "45", "networkmanager"), ("ubuntu", "24.04", "netplan"),
            ("ubuntu", "26.04", "netplan"), ("proxmox-ve", "9", "ifupdown2")}
    for name, major, manager in rows:
        for table in linux_network.TABLES:
            assert support.supported(system.System(name, major + ".1", major), manager, table) == {"create", "delete"}
    for name, major, manager in (("debian", "13", "ifupdown"), ("ubuntu", "22.04", "netplan"),
                                 ("debian", "12", "netplan")):
        assert not support.any_supported(system.System(name, major + ".1", major), manager, linux_network.TABLES)
    assert ("debian", "12", "networkd") in linux_network.SUPPORTED


def container(bridge):
    """The measured veth port of a container, joined to this bridge. Its peer has the index 2 in the network namespace
    of the container, which is the index of the management interface of the host."""
    row = next(row for row in measured("ubuntu-24.04-docker/ip-j-d-link-show.json") if row["ifname"] == "veth0")
    assert (row["link_index"], row["link_netnsid"]) == (2, 0)
    return {"veth0": {**row, "master": bridge}}


def measured(name):
    return json.loads(hosts.measured(*name.split("/")))


PROTECTED = {
    "management interface": ("ip-address", "eth0:203.0.113.77/24", {}, {}),
    "VLAN on the management interface": ("vlan", "eth0.30", {}, {}),
    "default route": ("static-route", "0.0.0.0/0", {"via": "192.0.2.1", "interface": "eth1"}, {}),
    "port of the management bridge": ("vlan", "eth2.30", {}, {"link_masters": {"eth2": "eth0"}}),
    "parent of a port of the management bridge": (
        "vlan", "eth2.30", {}, {"kernel_vlans": {"eth2.9": {"link": "eth2", "id": 9}},
                                "link_masters": {"eth2.9": "eth0"}}),
    "parent of the management VLAN": ("vlan", "eth2.30", {}, {"link_rows": {"eth0": {"link": "eth2"}}}),
    "address of a VLAN on the management interface": (
        "ip-address", "eth0.9:198.51.100.20/24", {}, {"kernel_vlans": {"eth0.9": {"link": "eth0", "id": 9}}}),
    "port of the management bridge beside a container": (
        "vlan", "eth2.30", {}, {"link_masters": {"eth2": "eth0"}, "link_rows": container("eth0")}),
}


@pytest.mark.parametrize("name", ["debian-13-netplan", "debian-12-networkd", "fedora-45"])
@pytest.mark.parametrize("case", PROTECTED)
def test_the_management_path_is_protected(enrolled, name, case):
    runtime, fake = enrolled(name)
    table, key, changes, state = PROTECTED[case]
    fake.update(**state)
    assert refused(execute.preview, runtime, DEVICE, request(table, "create", key, changes)) == [
        "linux_default_route" if case == "default route" else "linux_management_interface"]
    assert device_writes(fake) == [] and files(fake) == {}


@pytest.mark.parametrize("name", ["debian-13-netplan", "debian-12-networkd", "fedora-45"])
def test_a_bridge_with_a_container_is_not_joined_to_the_management_interface(enrolled, name):
    runtime, fake = enrolled(name)
    fake.update(link_rows=container("eth2"))
    links = {row["ifname"]: row["ifindex"] for row in json.loads(fake.linux_command(lx_reads.LINKS)[1])}
    assert links["eth0"] == 2 and "veth0" in links
    items = [("ip-address", "eth2:198.51.100.20/24")]
    if SYSTEMS[name][3] == "networkmanager":
        # Admin changes only its own VLANs there
        items = [("vlan", VLAN), ("ip-address", VLAN + ":192.0.2.3/28")]
    for table, key in items:
        assert approved(runtime, request(table, "create", key))["result"] == "confirmed"
    clean(fake)


def default_route(fake, family, name):
    """The default route of the family leaves through this interface; the SSH sessions stay on eth0."""
    path = fake.root / hosts.ADMIN_FILE
    header, body = path.read_text().split("\n", 1)
    document = json.loads(body)
    network = document["network"]
    if name == "eth1.20":
        network["vlans"] = {name: {"id": 20, "link": "eth1", "addresses": ["198.51.100.130/28"]}}
    if family == 4:
        del network["ethernets"]["eth0"]["routes"]
        entry = network["vlans"][name] if name == "eth1.20" else network["ethernets"][name]
        entry["routes"] = [{"to": "default", "via": "198.51.100.129" if name == "eth1.20" else "192.0.2.1"}]
    else:
        fake.update(routes6=[{"dst": "default", "gateway": "fe80::1", "dev": name, "protocol": "ra", "flags": []}])
    path.write_text(header + "\n" + json.dumps(document) + "\n")
    assert fake.linux_command("sudo -n /usr/sbin/netplan apply")[0] == 0
    fake.log.clear()


@pytest.mark.parametrize("family", [4, 6])
@pytest.mark.parametrize(("name", "table", "key", "changes"), [
    ("eth1", "ip-address", "eth1:198.51.100.200/28", {}), ("eth1", "vlan", "eth1.30", {}),
    ("eth1", "static-route", ROUTE, {"via": "192.0.2.1", "interface": "eth1"}),
    # the parent of the VLAN with the default route
    ("eth1.20", "vlan", "eth1.30", {}), ("eth1.20", "ip-address", "eth1:198.51.100.200/28", {})])
def test_netplan_protects_the_default_route_beside_the_management_path(enrolled, family, name, table, key, changes):
    runtime, fake = enrolled("debian-13-netplan")
    default_route(fake, family, name)
    assert refused(execute.preview, runtime, DEVICE, request(table, "create", key, changes)) == [
        "linux_management_interface"]
    assert device_writes(fake) == [] and files(fake) == {}
    # an interface that is joined to neither of them is changed
    assert approved(runtime, request("vlan", "create", VLAN))["result"] == "confirmed"
    clean(fake)


def test_netplan_refuses_an_incomplete_read_of_the_ipv6_routes(enrolled):
    runtime, fake = enrolled("debian-13-netplan")
    item = request("vlan", "create", VLAN)
    fake.update(routes6={})
    assert refused(execute.preview, runtime, DEVICE, item) == ["linux_read_incomplete"]
    assert device_writes(fake) == [] and files(fake) == {}
    # an ordinary server: both default routes on the interface of the SSH sessions
    default_route(fake, 6, "eth0")
    assert approved(runtime, item)["result"] == "confirmed"


# one system of each network manager
MANAGERS = {"netplan": "debian-13-netplan", "networkd": "debian-12-networkd", "ifupdown2": "proxmox",
            "networkmanager": "fedora-45"}


# the measured routes of every table: a second uplink, a VRF, WireGuard and routes that reject packets
ROUTES_OF = "debian-13.8-routes"


def gateways(fake, manager, *devices, **fields):
    """An IPv6 default route with one gateway on each of these interfaces; None is a gateway without its interface."""
    hops = [{"gateway": "fe80::%d" % number, "weight": 1, "flags": [], **({"dev": name} if name else {})}
            for number, name in enumerate(devices, 1)]
    row = {"dst": "default", "protocol": "ra", "metric": 1024, "flags": [], "pref": "medium", "nexthops": hops}
    fake.update(**{"nm_ipv6_extra" if manager == "networkmanager" else "routes6": [{**row, **fields}]})


@pytest.mark.parametrize("manager", MANAGERS)
@pytest.mark.parametrize("devices", [("eth0", "eth0"), ("eth0", "eth1")])
def test_a_default_route_with_more_gateways_leaves_other_interfaces_free(enrolled, manager, devices):
    runtime, fake = enrolled(MANAGERS[manager])
    before, kernel = files(fake), network(fake)
    gateways(fake, manager, *devices)
    created = approved(runtime, request("vlan", "create", VLAN))
    assert created["result"] == "confirmed", created.get("reason_codes")
    assert files(fake) != before and network(fake) != kernel
    undone = undo_change(runtime, created, VLAN)
    assert undone["result"] == "confirmed", undone.get("reason_codes")
    assert (files(fake), network(fake)) == (before, kernel)
    clean(fake)


@pytest.mark.parametrize("manager", MANAGERS)
@pytest.mark.parametrize(("devices", "table", "key", "carries"), [
    (("eth0", "eth1"), "vlan", "eth0.30", False), (("eth0", "eth1"), "vlan", "eth1.30", True),
    (("eth1", "eth0"), "ip-address", "eth1:198.51.100.200/28", True),
    # the parent of the VLAN with the second gateway, and that VLAN
    (("eth0", "eth1.20"), "vlan", "eth1.30", False),
    (("eth0", "eth1.20"), "ip-address", "eth1.20:198.51.100.200/28", True)])
def test_the_interface_of_every_gateway_is_protected(enrolled, manager, devices, table, key, carries):
    runtime, fake = enrolled(MANAGERS[manager])
    fake.update(kernel_vlans={"eth1.20": {"link": "eth1", "id": 20}})
    gateways(fake, manager, *devices)
    before = files(fake)
    # NetworkManager names the default route when the target itself carries it
    code = "linux_default_route" if carries and manager == "networkmanager" else "linux_management_interface"
    assert refused(execute.preview, runtime, DEVICE, request(table, "create", key)) == [code]
    assert device_writes(fake) == [] and files(fake) == before


@pytest.mark.parametrize("manager", MANAGERS)
def test_an_undo_on_the_interface_of_a_later_gateway_is_refused(enrolled, manager):
    runtime, fake = enrolled(MANAGERS[manager])
    created = approved(runtime, request("vlan", "create", VLAN))
    assert created["result"] == "confirmed", created.get("reason_codes")
    after = files(fake)
    fake.log.clear()
    gateways(fake, manager, "eth0", "eth2")
    code = "linux_default_route" if manager == "networkmanager" else "linux_management_interface"
    assert refused(undo_change, runtime, created, VLAN) == [code]
    assert device_writes(fake) == [] and files(fake) == after


@pytest.mark.parametrize("manager", MANAGERS)
def test_a_gateway_without_its_interface_is_refused(enrolled, manager):
    runtime, fake = enrolled(MANAGERS[manager])
    item = request("vlan", "create", VLAN)
    for devices in (("eth0", None), (None, "eth0"), ()):
        gateways(fake, manager, *devices)
        assert refused(execute.preview, runtime, DEVICE, item) == ["linux_management_unknown"], devices
    assert device_writes(fake) == [] and files(fake) == {}
    # a route that only rejects packets needs no interface
    for kind in ("unreachable", "blackhole", "prohibit", "throw"):
        gateways(fake, manager, type=kind)
        assert execute.preview(runtime, DEVICE, item)["result"] == "ready", kind


# --- default routes of every routing table ----------------------------------------------------------------------------

def every_table(fake, manager, family, *rows):
    """These rows of ip -4 or -6 route show table all beside the ones of the main table."""
    fake.update(**{("nm_ipv%d_extra" if manager == "networkmanager" else "routes%d") % family: list(rows)})


def second_uplink(family, name="eth1", table="100"):
    return {"dst": "default", "gateway": "192.0.2.1" if family == 4 else "fe80::1", "dev": name, "table": table,
            "flags": []}


@pytest.mark.parametrize("manager", MANAGERS)
@pytest.mark.parametrize("family", [4, 6])
def test_a_default_route_of_another_table_protects_its_interface(enrolled, tmp_path, manager, family):
    runtime, fake = enrolled(MANAGERS[manager])
    before, kernel = files(fake), network(fake)
    every_table(fake, manager, family, second_uplink(family))
    code = "linux_default_route" if manager == "networkmanager" else "linux_management_interface"
    for table, key, changes in (("ip-address", "eth1:198.51.100.200/28", {}), ("vlan", "eth1.30", {}),
                                ("static-route", ROUTE, {"via": "192.0.2.1", "interface": "eth1"})):
        assert refused(execute.preview, runtime, DEVICE, request(table, "create", key, changes)) == [code], table
    assert device_writes(fake) == [] and files(fake) == before
    # another interface is free: a confirmed change with its undo, and a change the recovery returns
    created = approved(runtime, request("vlan", "create", VLAN))
    assert created["result"] == "confirmed", created.get("reason_codes")
    assert undo_change(runtime, created, VLAN)["result"] == "confirmed"
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, request("vlan", "create", VLAN, request_id="req-recovered"))
    record, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    assert record["result"] == "reverted", record
    assert (files(fake), network(fake)) == (before, kernel)
    clean(fake)


@pytest.mark.parametrize("manager", MANAGERS)
def test_a_second_uplink_after_the_preview_stops_the_write(enrolled, manager):
    runtime, fake = enrolled(MANAGERS[manager])
    item = request("vlan", "create", VLAN)
    preview = execute.preview(runtime, DEVICE, item)
    every_table(fake, manager, 4, second_uplink(4, "eth2"))
    code = "linux_default_route" if manager == "networkmanager" else "linux_management_interface"
    assert refused(lambda: execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])) == [code]
    assert device_writes(fake) == [] and files(fake) == {}


@pytest.mark.parametrize("manager", MANAGERS)
def test_ordinary_tables_leave_other_interfaces_free(enrolled, manager):
    """The measured VRF, WireGuard and unreachable rows: a VRF with a default route on eth1 and eth2 beside it, a
    tunnel with its own table, the default route of a router advertisement and the ones that only reject packets."""
    runtime, fake = enrolled(MANAGERS[manager])
    links = {row["ifname"]: row for row in measured(ROUTES_OF + "/ip-j-d-link-show.json")}
    port = {key: links["eth2"][key] for key in ("master", "linkinfo")}
    fake.update(link_rows={"eth1": port, "eth2": port, "vrf-blue": links["vrf-blue"], "wg0": links["wg0"]})
    rows = {family: [row for row in measured(ROUTES_OF + "/ip-%d-j-route-show-table-all.json" % family)
                     if row["dst"] == "default" and row.get("dev") in ("eth0", "eth2", "wg0", "lo", None)
                     and (family == 6 or "table" in row)] for family in (4, 6)}
    for family in rows:
        every_table(fake, manager, family, *(
            {**row, "dev": "eth1"} if row.get("dev") == "eth2" else row for row in rows[family]))
    assert {row.get("type") for row in (*rows[4], *rows[6])} == {None, "unreachable"}
    code = "linux_default_route" if manager == "networkmanager" else "linux_management_interface"
    assert refused(execute.preview, runtime, DEVICE, request("vlan", "create", "eth1.30")) == [code]
    created = approved(runtime, request("vlan", "create", VLAN))
    assert created["result"] == "confirmed", created.get("reason_codes")
    clean(fake)


def test_the_measured_default_routes_of_every_table():
    links = measured(ROUTES_OF + "/ip-j-d-link-show.json")
    names = {family: common.default_devices(measured(ROUTES_OF + "/ip-%d-j-route-show-table-all.json" % family))
             for family in (4, 6)}
    assert names == {4: {"eth0", "eth1", "eth2", "wg0"}, 6: {"eth0"}}
    # the VRF belongs to its uplink; eth3 in the same VRF, eth4 and the bridge of the containers do not
    assert common.connected_interfaces(links, names[4]) == {"eth0", "eth1", "eth2", "wg0", "vrf-blue"}
    assert common.connected_interfaces(links, {"vrf-blue"}) == {"vrf-blue"}


# --- a VLAN that something uses --------------------------------------------------------------------------------------

def used(fake, manager, case):
    """Something uses the VLAN of Admin; the returned function takes it away again."""
    if case == "address":
        fake.update(addresses6={VLAN: ["2001:db8:30::5"]})
    elif case == "route":
        every_table(fake, manager, 6, {"dst": "2001:db8:31::/64", "gateway": "fe80::1", "dev": VLAN, "protocol": "ra",
                                       "metric": 1024, "flags": [], "pref": "medium"})
    elif case == "gateway of a route in another table":
        every_table(fake, manager, 4, {"dst": "203.0.113.128/27", "table": "100", "flags": [], "nexthops": [
            {"gateway": "192.0.2.%d" % number, "dev": name, "weight": 1, "flags": []}
            for number, name in enumerate(("eth1", VLAN), 1)]})
    elif case == "VLAN on it":
        fake.update(kernel_vlans={**fake.state["kernel_vlans"], VLAN + ".5": {"link": VLAN, "id": 5}})
    else:
        fake.update(link_masters={VLAN: "br0"})

    def free():
        vlans = {name: row for name, row in fake.state["kernel_vlans"].items() if name != VLAN + ".5"}
        fake.update(addresses6={}, link_masters={}, kernel_vlans=vlans)
        for family in (4, 6):
            every_table(fake, manager, family)
    return free


@pytest.mark.parametrize("manager", MANAGERS)
@pytest.mark.parametrize("case", ["address", "route", "gateway of a route in another table", "VLAN on it",
                                  "port of a bridge"])
def test_a_vlan_in_use_is_not_removed(enrolled, tmp_path, manager, case):
    runtime, fake = enrolled(MANAGERS[manager])
    created = approved(runtime, request("vlan", "create", VLAN))
    assert created["result"] == "confirmed", created.get("reason_codes")
    after, kernel = files(fake), network(fake)
    # a profile of NetworkManager has IPv6 off: any address or route that is not in it is a foreign change
    code = ("linux_object_changed" if manager == "networkmanager" and case in (
        "address", "route", "gateway of a route in another table") else "linux_vlan_in_use")
    item = request("vlan", "delete", VLAN, endpoint_impact=VLAN)
    approved_plan = execute.preview(runtime, DEVICE, item)["plan_sha256"]
    fake.log.clear()
    free = used(fake, manager, case)
    assert refused(execute.preview, runtime, DEVICE, item) == [code]
    assert refused(lambda: execute.apply(runtime, DEVICE, item, expected_plan_sha256=approved_plan)) == [code]
    assert refused(undo_change, runtime, created, VLAN) == [code]
    assert device_writes(fake) == [] and files(fake) == after and VLAN in fake.kernel_links()
    # unused again (its link-local address stays): an interrupted removal is returned, then the undo removes it
    free()
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, request("vlan", "delete", VLAN, endpoint_impact=VLAN, request_id="req-interrupted"))
    record, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    assert record["result"] == "reverted", record
    assert (files(fake), network(fake)) == (after, kernel)
    assert undo_change(runtime, created, VLAN)["result"] == "confirmed"
    assert VLAN not in fake.kernel_links()
    clean(fake)


def test_the_links_of_a_measured_docker_host_are_joined_by_their_own_namespace():
    links = measured("ubuntu-24.04-docker/ip-j-d-link-show.json")
    ports = {row["ifname"] for row in links if row.get("link_netnsid") is not None}
    bridge, = {row["master"] for row in links if "master" in row}
    assert {row["link_index"] for row in links if row["ifname"] in ports} == {2}
    assert next(row["ifname"] for row in links if row["ifindex"] == 2) == "enp1s0"
    assert common.connected_interfaces(links, {"enp1s0"}) == {"enp1s0", "enp1s0.30"}
    assert common.connected_interfaces(links, {bridge}) == {bridge, *ports}
    # a link of this host given only by its index still joins
    local = [{"ifindex": 2, "ifname": "eth0"}, {"ifindex": 3, "ifname": "eth0.9", "link_index": 2}]
    assert common.connected_interfaces(local, {"eth0"}) == {"eth0", "eth0.9"}


# --- the planners with the measured outputs --------------------------------------------------------------------------

class Device:
    protected = {}


def facts(name, **fields):
    """The facts of a measured host with the management session on its first interface."""
    rows = {row["Name"]: row for row in measured(name + "/networkctl-list")["Interfaces"]}
    addresses = measured(name + "/ip-j-addr-show.json")
    server = addresses[1]["addr_info"][0]["local"]
    values = {
        "os_release": common.os_release(hosts.measured(name, "os-release")), "sessions": (("192.0.2.200", server),),
        "management": {"192.0.2.200": {"dev": "enp1s0"}}, "status": {},
        "links": measured(name + "/ip-j-d-link-show.json"), "addresses": addresses,
        "routes": measured(name + "/ip-j-route-show.json"),
        "services": {"systemd-networkd": "active", "NetworkManager": "inactive", "pve": "no"},
        "ifupdown": frozenset(), "files": {}, "guards": [],
        "extra": {"network_files": {key: row["NetworkFile"] for key, row in rows.items() if "NetworkFile" in row},
                  "networkd": linux_network_files.networkd_rows({"Interfaces": list(rows.values())}),
                  "management_devices": {"enp1s0"}, "ifquery": {}, "corosync": set()}}
    if name == "debian-13.8":
        values["status"] = measured(name + "/netplan-status.json")
    values.update(fields)
    values["extra"]["all_routes"] = values["routes"]
    return common.Facts(**values)


def netplan_plan(found, key="data0:198.51.100.20/24", op="create", table="ip-address", **fields):
    return netplan.plan(Device, found, table, op, key, {}, **fields)


def test_netplan_plans_on_the_measured_debian_13():
    change = netplan_plan(facts("debian-13.8"))
    assert (change.family, change.path) == ("netplan", NETPLAN)
    assert netplan.parse_model(change.after.decode().split("\n", 1)[1]) == {
        "bridges": {"data0": {"addresses": ["198.51.100.20/24"]}}}
    # the management interface has another definition name (nic0) there
    assert refused(netplan_plan, facts("debian-13.8"), "enp1s0:198.51.100.20/24") == ["linux_management_interface"]


def test_the_netplan_family_check_and_its_order():
    active = {"systemd-networkd": "active", "NetworkManager": "inactive", "pve": "no"}
    for services, code in (({"pve": "yes"}, "linux_family_unsupported"),
                           ({"systemd-networkd": "inactive"}, "linux_family_unsupported"),
                           ({"NetworkManager": "active"}, "linux_mixed_ownership"),
                           ({"NetworkManager": "activating"}, "linux_mixed_ownership"),
                           ({"systemd-networkd": "inactive", "NetworkManager": "active"}, "linux_family_unsupported"),
                           ({"pve": "yes", "NetworkManager": "active"}, "linux_family_unsupported")):
        assert refused(netplan_plan, facts("debian-13.8", services={**active, **services})) == [code], services
    for state in ("inactive", "failed", "unknown"):
        assert netplan_plan(facts("debian-13.8", services={**active, "NetworkManager": state})).after


@pytest.mark.parametrize("path", [None, "/etc/systemd/network/20-data0.network",
                                  "/run/systemd/network/20-data0.network"])
def test_netplan_needs_its_generated_file_on_the_target(path):
    found = facts("debian-13.8")
    found.extra["network_files"].pop("data0")
    if path is not None:
        found.extra["network_files"]["data0"] = path
    assert refused(netplan_plan, found) == ["linux_mixed_ownership"]


@pytest.mark.parametrize("missing", ["id", "backend", None])
def test_netplan_needs_its_definition_of_an_own_vlan(missing):
    # an own VLAN is found in the drop-in, not in netplan status: the last check still asks for its definition
    found = facts("debian-13.8")
    found.files[NETPLAN] = common.render("netplan", {"vlans": {"data0.30": {"id": 30, "link": "data0"}}})
    found.extra["network_files"]["data0.30"] = "/run/systemd/network/10-netplan-data0.30.network"
    found.status["data0.30"] = {"type": "vlan", "backend": "networkd", "id": "data0.30"}
    found.addresses.append({"ifname": "data0.30", "addr_info": []})
    key = "data0.30:203.0.113.10/28"
    if missing is None:
        assert netplan_plan(found, key).after
        return
    found.status["data0.30"].pop(missing)
    assert refused(netplan_plan, found, key) == ["linux_mixed_ownership"]


def networkd_plan(found, key="data0:198.51.100.20/24"):
    return linux_network.plan(Device, found, "networkd", "ip-address", "create", key, {}, None, lambda path: None,
                              lambda path, name: None)


def test_networkd_plans_on_the_measured_debian_12():
    assert all("NetworkFileDropins" not in row for row in measured("debian-12.15/networkctl-list")["Interfaces"])
    change = networkd_plan(facts("debian-12.15"))
    assert change.path == "/etc/systemd/network/20-data0.network.d/50-netops-data0.conf"
    assert refused(networkd_plan, facts("debian-12.15"), "enp1s0:198.51.100.20/24") == ["linux_management_interface"]


@pytest.mark.parametrize(("name", "plan"), [("debian-13.8", netplan_plan), ("debian-12.15", networkd_plan)])
def test_the_gateways_of_an_ipv4_default_route_on_the_measured_hosts(name, plan):
    def routes(*devices):
        hops = [{"gateway": "192.0.2.%d" % number, "dev": device, "weight": 1, "flags": []}
                for number, device in enumerate(devices, 1)]
        return [*(row for row in measured(name + "/ip-j-route-show.json") if row["dst"] != "default"),
                {"dst": "default", "protocol": "static", "flags": [], "nexthops": hops}]
    assert plan(facts(name, routes=routes("enp1s0", "enp1s0"))).after
    assert refused(plan, facts(name, routes=routes("enp1s0", "data0"))) == ["linux_management_interface"]


def test_a_generated_file_is_no_networkd_owner():
    found = facts("debian-12.15")
    found.extra["networkd"]["data0"]["NetworkFile"] = "/run/systemd/network/10-netplan-data0.network"
    assert refused(networkd_plan, found) == ["linux_mixed_ownership"]


class Answers:
    """A write account that answers the reads of check_family with these service states."""

    def __init__(self, **services):
        states = {"systemd-networkd": "inactive", "NetworkManager": "active", "systemd-timesyncd": "inactive",
                  "chrony": "inactive", "chronyd": "active", "rsyslog": "inactive", "pve": "no", **services}
        self.services = "".join("%s=%s\n" % item for item in states.items())

    def run(self, command):
        return 0, self.services if command == lx_reads.SERVICES else "end\n" if "netplan" in command else "", ""


@pytest.mark.parametrize(("services", "code"), [
    ({}, None), ({"systemd-networkd": "active"}, "linux_mixed_ownership"),
    ({"NetworkManager": "inactive"}, "linux_family_unsupported"), ({"pve": "yes"}, "linux_family_unsupported")])
def test_the_networkmanager_family_check(services, code):
    if code is None:
        nm.check_family(Answers(**services))
    else:
        assert refused(nm.check_family, Answers(**services)) == [code]


@pytest.mark.parametrize("version", ["44", "45"])
def test_the_measured_keyfiles_of_fedora_are_accepted(version):
    created = hosts.measured("fedora-" + version, "vlan-add.nmconnection").encode()
    changed = hosts.measured("fedora-" + version, "vlan-modify.nmconnection").encode()
    assert nm._settings(created, "lab0.100") == nm.Settings()
    assert nm._settings(changed, "lab0.100") == nm.Settings(("192.0.2.3/24",), (("198.51.100.128/25", "192.0.2.1"),))


# --- foreign networkd files on Debian 12 -----------------------------------------------------------------------------

def test_networkd_files_that_are_not_loaded_on_debian_12(enrolled):
    runtime, fake = enrolled("debian-12-networkd")
    item = request("ip-address", "create", "eth1:192.0.2.20/24")
    foreign = fake.path("/etc/systemd/network/20_eth2.network.d/50-site.conf")
    foreign.parent.mkdir()
    foreign.write_text("[Network]\nDescription=site\n")
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, DEVICE, item)
    assert caught.value.reason_codes == ["linux_networkd_pending"]
    assert caught.value.reasons[0].endswith(
        '(/etc/systemd/network/20_eth2.network.d/50-site.conf changed); load them with "networkctl reload" '
        "(systemd before 253: restart systemd-networkd) or revert them first")
    # a reload does not move the load time of systemd 252, so the change stays refused until a restart
    fake.linux_command("sudo -n networkctl reload")
    assert refused(execute.preview, runtime, DEVICE, item) == ["linux_networkd_pending"]
    assert device_writes(fake) == []
    foreign.unlink()
    foreign.parent.rmdir()
    # measured on systemd 252: no output names a drop-in that is loaded and was removed, so this is not refused; the
    # documentation requires a restart of systemd-networkd after a foreign change
    assert approved(runtime, item)["result"] == "confirmed"


def test_own_files_on_debian_12_do_not_block_the_next_change(enrolled):
    runtime, fake = enrolled("debian-12-networkd")
    loaded = fake.state["networkd_loaded_usec"]
    assert approved(runtime, request("vlan", "create", VLAN))["result"] == "confirmed"
    # the own files are newer than the load of networkd (a reload does not move its time there) and are not foreign
    assert "networkd" in fake.state["restarts"] and fake.state["networkd_loaded_usec"] == loaded
    own = [path for path in fake.root.glob("etc/systemd/network/**/50-netops-*") if path.is_file()]
    assert own and all(path.stat().st_ctime_ns // 1000 > loaded for path in own)
    writer, _checker = shells(runtime)
    rows = linux_network_files.networkd_rows(json.loads(fake.linux_command(lx_reads.NETWORKCTL)[1]))
    assert linux_network_io.networkd_pending(writer, rows) == []
    assert execute.preview(runtime, DEVICE, request("ip-address", "create", VLAN + ":192.0.2.3/28"))["plan_sha256"]


@pytest.mark.parametrize(("row", "pending"), [
    # systemd 252 has no such key: no proof, and nothing to report; an empty list of a newer systemd is an answer
    ({}, []), ({"NetworkFileDropins": []}, []),
    ({"NetworkFileDropins": ["/etc/systemd/network/20-data0.network.d/9.conf"]},
     ["/etc/systemd/network/20-data0.network.d/9.conf removed"])])
def test_a_removed_drop_in_is_known_only_from_its_list(row, pending):
    class Shell:
        def run(self, _command):
            return 0, "t 1796337600500000\n1796337600.400000 /etc/systemd/network/20-data0.network\n", ""
    rows = {"data0": {"NetworkFile": "/etc/systemd/network/20-data0.network", **row}}
    assert linux_network_io.networkd_pending(Shell(), rows) == pending
