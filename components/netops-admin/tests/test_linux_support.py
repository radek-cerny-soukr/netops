"""What decides about a Linux operation: the system with its exact version, the network manager, the table and the
operation (for the time also its service). Evidence of one never stands for another.

The refusals and permissions go through the preview, the enrollment and the doctor of a simulated host (fake_linux);
only the evidence and the supported operations are replaced where a real system has none to exchange.
"""

from __future__ import annotations

import re
import runpy
from types import SimpleNamespace

import pytest

import fake_linux
import fake_linux_ntp
import fake_networkmanager
from fake_linux import FakeLinux, copy_tree
from fake_networkmanager import FakeNetworkManager
from netops_admin import access, enrollment, execute, gate, plugin_host, profiles, readiness
from netops_admin.errors import Rejected
from netops_core import admin_gate, api, registry, tested
from netops_core.plugins import lx
from netops_core.plugins.lx.identity import tested_builds
from netops_core.plugins.lx.plan import linux_accounts as accounts_module, linux_network as network_module
from test_linux_admin import DEVICE, approved, device_writes, make_runtime, request

linux_admin = plugin_host.lx_layer("adapter.linux_admin")
lx_reads = plugin_host.lx_layer("adapter.reads")
system = plugin_host.lx_layer("identity.system")
lx_transaction = plugin_host.lx_layer("adapter.transaction")
support = plugin_host.lx_layer("plan.support")
linux_accounts = plugin_host.lx_layer("plan.linux_accounts")
linux_firewall = plugin_host.lx_layer("plan.linux_firewall")
linux_network = plugin_host.lx_layer("plan.linux_network")
nm = plugin_host.lx_layer("plan.linux_networkmanager")

ADDRESS = ("ip-address", "create", "eth1:192.0.2.20/24")
VLAN = ("vlan", "create", "eth1.42")
NM_VLAN = ("vlan", "create", "eth2.30")
TIME = ("ntp-server", "create", "192.0.2.123")
UPDATE = ("local-user", "update", "testuser", {"locked": "locked"})
ENFORCE = {"schema": "netops-security-modes-1", "admin_gate": "enforce"}


def modes(*firmware, mode="enforce"):
    """The security modes of a call with the operator's acceptance of these firmware strings."""
    return gate.Input(document={**ENFORCE, "admin_gate": mode, "admin_gate_accept": [
        {"platform": "linux", "firmware": item, "all_devices": True, "reason": "test", "accepted": "2026-12-23"}
        for item in firmware]})


def debian(host):
    host.native("networkd")


def proxmox(host, version="9.3.1"):
    host.native("ifupdown2")
    host.update(pve_manager=[0, "installed " + version])


def proxmox_networkd(host):
    """Proxmox VE whose network is configured by systemd-networkd."""
    host.native("networkd")
    host.path("/etc/debian_version").write_text("13.8\n")
    host.update(pve="yes", pve_manager=[0, "installed 9.3.1"])


def ubuntu(host):
    # the check account has the entries of both forms of the account check
    host.update(check_sudo=[NETPLAN, OLD_VERIFY, VERIFY], accounts={"testuser": {"uid": 1100, "gid": 100, "groups": [100], "gecos": "NetOps Admin",
                                      "home": "/home/testuser", "passwordless": True, "shell": "/bin/bash",
                                      "expiry": -1}})
    host.path("/home/testuser").mkdir(parents=True)


def raspberry(host):
    """Raspberry Pi OS with NetworkManager."""
    host.path("/etc/os-release").write_text('ID=debian\nVERSION_ID="13"\n')
    host.path("/etc/debian_version").write_text("13.7\n")
    host.path("/etc/rpi-issue").write_text("reference image\n")
    host.install_stubs(("dpkg-query",))


def fedora(host):
    host.path("/etc/os-release").write_text('NAME="Fedora Linux"\nID=fedora\nVERSION_ID=45\n')


def ubuntu_chrony(host):
    fake_linux_ntp.run_chrony(host)


def raspberry_network(host):
    """Raspberry Pi OS with the files its network changes read."""
    fake_networkmanager.raspberry(host)


KINDS = {raspberry_network: FakeNetworkManager, fedora: FakeNetworkManager}


@pytest.fixture(scope="module")
def templates():
    return {}


@pytest.fixture
def enrolled(tmp_path, tmp_path_factory, monkeypatch, templates):
    """enrolled(setup): the runtime and the host of a system, enrolled once per module and copied for each test."""
    def make(setup):
        if setup not in templates:
            base = tmp_path_factory.mktemp("system")
            with pytest.MonkeyPatch.context() as patch:
                host = KINDS.get(setup, FakeLinux)(base / "device")
                host.install(patch)
                setup(host)
                assert enrollment.run(make_runtime(base, host), DEVICE, None)["self_test"] == "reverted"
            templates[setup] = base, host
        base, host = templates[setup]
        fake = type(host).copy(host, tmp_path / "device")
        fake.install(monkeypatch)
        for name in ("state", "audit"):
            copy_tree(base / name, tmp_path / name)
        fake.log.clear()
        fake.check_log.clear()
        return make_runtime(tmp_path, fake), fake
    return make


@pytest.fixture
def fresh(tmp_path, monkeypatch):
    """fresh(kind, setup): a host that is not enrolled."""
    def make(setup=None, kind=FakeLinux):
        fake = kind(tmp_path / "device")
        fake.install(monkeypatch)
        if setup is not None:
            setup(fake)
        return make_runtime(tmp_path, fake), fake
    return make


NETWORK = {table: ("create", "delete") for table in linux_network.TABLES}
ACCOUNTS = {linux_accounts.USER: ("create", "update"), linux_accounts.KEY: ("create", "delete")}
FIREWALL = {linux_firewall.TABLE: ("create", "delete")}
TIMESYNCD = {"ntp-server": ("create@timesyncd", "delete@timesyncd")}


@pytest.fixture
def only(monkeypatch):
    """only(system, main version, network manager, tables): exactly these operations are supported on that host, in the
    modules that have them. The exact version goes before "*", so a scenario of a missing support stays valid when the
    product gets the support."""
    def limit(name, major, manager, tables):
        network = {"netplan": "netplan", "networkmanager": "linux_networkmanager"}.get(manager, "linux_network")
        owners = {**dict.fromkeys(NETWORK, network), **dict.fromkeys(ACCOUNTS, "linux_accounts"),
                  **dict.fromkeys(FIREWALL, "linux_firewall"), "ntp-server": "ntp", "syslog-host": "syslog"}
        modules = {module.__name__.rpartition(".")[2]: module for module in support.MODULES}
        assert set(owners.values()) <= set(modules) and set(tables) <= set(owners)
        for owner, module in modules.items():
            monkeypatch.setitem(module.SUPPORTED, (name, major, manager),
                                {table: ops for table, ops in tables.items() if owners[table] == owner})
    return limit


def item(operation):
    table, op, key, *changes = operation
    return request(table, op, key, *changes, **({} if op == "create" else {"endpoint_impact": key}))


@pytest.fixture
def evidence(monkeypatch):
    """evidence(row, ...): the only live evidence, as (build, network manager, operations) rows."""
    def only(*rows):
        monkeypatch.setattr(tested_builds, "ADMIN", {(build, manager): operations for build, manager, *operations in rows})
        registry.tested_identities.cache_clear()
    yield only
    monkeypatch.undo()
    registry.tested_identities.cache_clear()


def refused(call, *args):
    with pytest.raises(Rejected) as caught:
        call(*args)
    return caught.value.reason_codes


def permitted(runtime, operation, *accepted):
    """The exact version of the host whose live evidence permits the operation."""
    with gate.use(modes(*accepted)):
        answer = execute.preview(runtime, DEVICE, item(operation))
    assert answer["result"] == "ready", answer
    assert answer["plan"]["security_modes"]["gate_basis"] == "tested"
    return answer["plan"]["firmware"]


def accounts(runtime):
    """The write and the check account over the simulated SSH transport."""
    device = access.DeviceAccess(runtime.config.devices[DEVICE])
    return lx_transaction.Session(device), lx_transaction.Session(device, check=True)


def host(name, version, manager, major=None):
    return system.Host({}, system.System(name, version, major or version.split(".")[0]), manager)


# --- exchanged evidence ---------------------------------------------------------------------------------------------

EXCHANGES = {
    # name: (host, requested operation, its exact evidence, the evidence that differs in one field)
    "N1 Debian for Proxmox VE on that Debian": (
        proxmox, ADDRESS, ("proxmox-ve 9.3.1", "ifupdown2", "ip-address:create"),
        ("debian 13.8", "ifupdown2", "ip-address:create")),
    "N2 Proxmox VE for its plain Debian": (
        debian, ADDRESS, ("debian 13.7", "networkd", "ip-address:create"),
        ("proxmox-ve 9.3.1", "networkd", "ip-address:create")),
    "N3 another Proxmox VE 9": (
        proxmox, ADDRESS, ("proxmox-ve 9.3.1", "ifupdown2", "ip-address:create"),
        ("proxmox-ve 9.3.2", "ifupdown2", "ip-address:create")),
    "N4 another table": (
        proxmox, VLAN, ("proxmox-ve 9.3.1", "ifupdown2", "vlan:create"),
        ("proxmox-ve 9.3.1", "ifupdown2", "ip-address:create")),
    "N5 another operation": (
        ubuntu, UPDATE, ("ubuntu 24.04.5", "netplan", "local-user:update"),
        ("ubuntu 24.04.5", "netplan", "local-user:create")),
    "N6 another network manager": (
        debian, ADDRESS, ("debian 13.7", "networkd", "ip-address:create"),
        ("debian 13.7", "netplan", "ip-address:create")),
    "N7 another time service": (
        ubuntu_chrony, TIME, ("ubuntu 24.04.5", "netplan", "ntp-server:create@chrony"),
        ("ubuntu 24.04.5", "netplan", "ntp-server:create@timesyncd")),
    "N12 Debian for Raspberry Pi OS with the same number": (
        raspberry_network, NM_VLAN, ("raspberry-pi-os 13.7", "networkmanager", "vlan:create"),
        ("debian 13.7", "networkmanager", "vlan:create")),
}


@pytest.mark.parametrize("name", EXCHANGES)
def test_evidence_of_another_quadruple_is_no_evidence(enrolled, evidence, name):
    setup, operation, exact, other = EXCHANGES[name]
    runtime, fake = enrolled(setup)
    with gate.use(modes()):
        evidence(exact)
        allowed = execute.preview(runtime, DEVICE, item(operation))
        assert allowed["result"] == "ready"
        assert allowed["plan"]["security_modes"]["gate_basis"] == "tested"
        assert (allowed["plan"]["firmware"], allowed["plan"]["network_manager"]) == exact[:2]
        evidence(other)
        answer = execute.preview(runtime, DEVICE, item(operation))
    assert answer["result"] == "refused" and answer["reason_codes"] == ["firmware_not_verified"]
    assert answer["firmware_support"]["status"] == "untested"
    assert device_writes(fake) == []


@pytest.mark.parametrize(("found", "operation", "exact", "other"), [
    # N7: the time service
    (host("ubuntu", "26.04.1", "netplan", "26.04"), ("ntp-server", "create", "chrony"),
     ("ubuntu 26.04.1", "netplan", "ntp-server:create@chrony"),
     ("ubuntu 26.04.1", "netplan", "ntp-server:create@timesyncd")),
    # N2 with the Debian version of the measured Proxmox VE host
    (host("debian", "13.8", "ifupdown2"), ("ip-address", "create"), ("debian 13.8", "ifupdown2", "ip-address:create"),
     ("proxmox-ve 9.3.1", "ifupdown2", "ip-address:create")),
    # N12: Raspberry Pi OS and Debian with the same number, both ways
    (host("raspberry-pi-os", "13.7", "networkmanager"), ("vlan", "create"),
     ("raspberry-pi-os 13.7", "networkmanager", "vlan:create"), ("debian 13.7", "networkmanager", "vlan:create")),
    (host("debian", "13.7", "networkmanager"), ("vlan", "create"), ("debian 13.7", "networkmanager", "vlan:create"),
     ("raspberry-pi-os 13.7", "networkmanager", "vlan:create")),
])
def test_exchanges_without_a_supported_host(evidence, found, operation, exact, other):
    evidence(exact)
    result = support.firmware_support(found.system, found.manager, *operation)
    assert result["status"] == "tested" and tested.valid(result)
    evidence(other)
    result = support.firmware_support(found.system, found.manager, *operation)
    assert result["status"] == "untested" and tested.valid(result)
    assert (result["device_version"], result["model"]) == (found.system.build, found.manager)


def test_a_tested_creation_is_no_evidence_of_the_removal(enrolled, evidence):
    runtime, _fake = enrolled(debian)
    evidence(DEBIAN_ADDRESS)
    table, _op, key = ADDRESS
    with gate.use(modes()):
        created = approved(runtime, item(ADDRESS))
        assert created["result"] == "confirmed"
        assert created["plan"]["security_modes"]["gate_basis"] == "tested"
        answer = execute.preview(runtime, DEVICE, request(table, "delete", key, endpoint_impact=key))
        assert answer["result"] == "refused" and answer["firmware_support"]["status"] == "untested"
        # the undo of the creation is never gated
        undo = execute.preview_undo(runtime, created["change_id"], "return", endpoint_impact=key)
    assert undo["result"] == "ready" and undo["plan"]["firmware_support"]["status"] == "untested"


@pytest.mark.parametrize(("firmware", "basis"), [
    ("debian 13.8", None), ("13.8", None), ("9.3.1", None), ("proxmox-ve 9.3.2", None),
    ("proxmox-ve 9.3.1", "operator-accepted")])
def test_an_acceptance_names_the_system_and_its_version(enrolled, evidence, firmware, basis):
    # N10: the acceptances of 1.0.26 and earlier named the bare number
    runtime, _fake = enrolled(proxmox)
    evidence(("proxmox-ve 9.3.1", "ifupdown2", "ip-address:create"))
    with gate.use(modes(firmware)):
        answer = execute.preview(runtime, DEVICE, item(VLAN))
    assert answer["result"] == ("ready" if basis else "refused")
    if basis:
        assert answer["plan"]["security_modes"]["gate_basis"] == basis
    evidence(("proxmox-ve 9.3.1", "ifupdown2", "vlan:create"))
    assert permitted(runtime, VLAN, firmware) == "proxmox-ve 9.3.1"


DEBIAN_ADDRESS = ("debian 13.7", "networkd", "ip-address:create")


# --- identity ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("change", [{"pve_manager": [0, "installed 9.3.1"]}, {"pve": "yes"}, {"pve_manager": [127, ""]}])
def test_an_unknown_system_is_refused_also_with_an_acceptance(enrolled, evidence, change):
    # N8: a package without /etc/pve, /etc/pve without the package, and a package state that cannot be read
    runtime, fake = enrolled(debian)
    evidence(DEBIAN_ADDRESS, ("proxmox-ve 9.3.1", "networkd", "ip-address:create"))
    assert permitted(runtime, ADDRESS) == "debian 13.7"
    fake.update(**change)
    for mode in ("enforce", "warn"):
        with gate.use(modes("debian 13.7", "proxmox-ve 9.3.1", "13.7", mode=mode)):
            assert refused(execute.preview, runtime, DEVICE, item(ADDRESS)) == ["linux_system_unknown"]
            assert refused(enrollment.run, runtime, DEVICE, None) == ["linux_system_unknown"]
    assert device_writes(fake) == []


def test_a_removed_proxmox_package_leaves_the_enrolled_debian(enrolled, evidence):
    # N9: the configuration of the removed package is left
    runtime, fake = enrolled(debian)
    fake.update(pve_manager=[0, "config-files 9.3.1"])
    evidence(DEBIAN_ADDRESS)
    assert permitted(runtime, ADDRESS) == "debian 13.7"


def install_proxmox(fake):
    fake.update(pve="yes", pve_manager=[0, "installed 9.3.1"])


def next_debian(fake):
    fake.path("/etc/os-release").write_text('ID=debian\nVERSION_ID="14"\n')
    fake.path("/etc/debian_version").write_text("14.0\n")


def next_point_release(fake):
    fake.path("/etc/debian_version").write_text("13.8\n")


def ifupdown(fake):
    fake.update(services={**fake.state["services"], "systemd-networkd": "inactive", "networking": "active"})


@pytest.mark.parametrize(("change", "again"), [
    (install_proxmox, True), (next_debian, True), (ifupdown, True), (next_point_release, False)])
def test_another_system_main_version_or_network_manager_needs_an_enrollment(enrolled, evidence, change, again):
    # N11 is the first case; a point release keeps the enrollment
    runtime, fake = enrolled(debian)
    evidence(DEBIAN_ADDRESS)
    assert permitted(runtime, ADDRESS) == "debian 13.7"
    change(fake)
    if again:
        assert refused(execute.preview, runtime, DEVICE, item(ADDRESS)) == ["enrollment_required"]
    else:
        assert execute.preview(runtime, DEVICE, item(ADDRESS))["plan"]["firmware"] == "debian 13.8"
    assert device_writes(fake) == []


@pytest.mark.parametrize("kind", ["ubuntu", "debian", "proxmox", "fedora", "raspberry"])
def test_both_roles_identify_the_same_system(fresh, kind):
    # N13: the Admin asks only what it needs, the Helper passes the answers of all commands of its unprivileged account
    setup = {"debian": debian, "proxmox": proxmox, "raspberry": raspberry}.get(kind)
    runtime, fake = fresh(setup, FakeNetworkManager if kind in ("fedora", "raspberry") else FakeLinux)
    writer, checker = accounts(runtime)
    _release, found = linux_admin.read_system(writer)
    manager = linux_admin.read_manager(writer)
    helper = system.identify({key: checker.run(command)[:2] for key, command in system.COMMANDS.items()})
    rc, out, _err = checker.run(lx_reads._sh(system.MANAGER_READ, "helper"))
    assert helper == found
    assert system.manager(system.manager_states(rc, out)) == manager
    assert (found.build, manager) == {
        "ubuntu": ("ubuntu 24.04.5", "netplan"), "debian": ("debian 13.7", "networkd"),
        "proxmox": ("proxmox-ve 9.3.1", "ifupdown2"), "fedora": ("fedora 45", "networkmanager"),
        "raspberry": ("raspberry-pi-os 13.7", "networkmanager")}[kind]
    # netplan status as root starts systemd-networkd on Proxmox VE
    assert not [command for command in (*fake.log, *fake.check_log) if "netplan" in command]


@pytest.mark.parametrize(("setup", "kind", "operation"), [
    (None, FakeLinux, VLAN), (debian, FakeLinux, VLAN), (proxmox, FakeLinux, VLAN),
    (fedora, FakeNetworkManager, NM_VLAN), (raspberry_network, FakeNetworkManager, NM_VLAN)],
    ids=["ubuntu", "debian", "proxmox", "fedora", "raspberry"])
def test_evidence_of_the_system_the_helper_reads_permits_the_change(fresh, evidence, setup, kind, operation):
    # N13: the Admin decides about the same system the Helper names
    runtime, _fake = fresh(setup, kind)
    _writer, checker = accounts(runtime)
    helper = system.identify({key: checker.run(command)[:2] for key, command in system.COMMANDS.items()})
    rc, out, _err = checker.run(lx_reads._sh(system.MANAGER_READ, "helper"))
    enrollment.run(runtime, DEVICE, None)
    evidence((helper.build, system.manager(system.manager_states(rc, out)), "vlan:create"))
    assert permitted(runtime, operation) == helper.build


def test_an_unused_netplan_file_does_not_change_the_network_manager(enrolled):
    runtime, fake = enrolled(debian)
    fake.path("/etc/netplan/50-unused.yaml").write_text("network: {version: 2}\n")
    writer, _checker = accounts(runtime)
    assert linux_admin.read_manager(writer) == "networkd"


def test_a_failed_network_manager_read_is_no_plan(enrolled, monkeypatch):
    runtime, fake = enrolled(debian)
    fake.update(services={**fake.state["services"], "networking": "activating"})
    assert refused(execute.preview, runtime, DEVICE, item(ADDRESS)) == ["linux_read_failed"]


# --- supported operations ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("operation", "code"), [
    (("local-user", "create", "testuser"), "linux_family_unsupported"),
    (("ntp-server", "create", "192.0.2.123"), "linux_family_unsupported"),
    (("syslog-host", "create", "192.0.2.50"), "linux_family_unsupported"),
    # an operation the profile does not know is a wrong request on every system
    (("vlan", "update", "eth1.42"), "linux_request_invalid"),
    (("local-user", "delete", "testuser"), "linux_request_invalid"),
])
def test_an_unsupported_operation_is_refused_also_with_an_acceptance(enrolled, only, operation, code):
    runtime, fake = enrolled(proxmox)
    only("proxmox-ve", "9", "ifupdown2", NETWORK)
    for mode in ("enforce", "warn"):
        with gate.use(modes("proxmox-ve 9.3.1", mode=mode)):
            assert refused(execute.preview, runtime, DEVICE, item(operation)) == [code]
    assert device_writes(fake) == []


def test_ubuntu_22_04_keeps_its_network_refused(fresh):
    def jammy(fake):
        release = fake.path("/etc/os-release")
        release.write_text(release.read_text().replace("24.04", "22.04"))
    runtime, _fake = fresh(jammy)
    result = enrollment.run(runtime, DEVICE, None)
    assert result["firmware"] == "ubuntu 22.04.5"
    assert {name.partition(":")[0] for name in result["operations"]["unsupported"]} == set(linux_network.TABLES)
    assert refused(execute.preview, runtime, DEVICE, item(ADDRESS)) == ["linux_family_unsupported"]
    assert execute.preview(runtime, DEVICE, item(("ntp-server", "create", "192.0.2.123")))["result"] == "ready"


def test_the_exact_version_goes_before_any_version(monkeypatch):
    monkeypatch.setattr(network_module, "SUPPORTED", {("debian", "*", "networkd"): {"vlan": ("create", "delete")},
                                                     ("debian", "14", "networkd"): {}})
    assert support.supported(host("debian", "13.8", "networkd").system, "networkd", "vlan") == {"create", "delete"}
    assert support.supported(host("debian", "14.0", "networkd").system, "networkd", "vlan") == set()
    assert support.supported(host("raspberry-pi-os", "13.8", "networkd").system, "networkd", "vlan") == set()


def test_a_return_needs_only_the_table(only):
    only("fedora", "45", "networkmanager", NETWORK)
    found = host("ubuntu", "26.04.1", "netplan", "26.04")
    support.require(found.system, found.manager, "local-user", "delete", undo=True)
    assert refused(support.require, found.system, found.manager, "local-user", "delete") == ["linux_family_unsupported"]
    with pytest.raises(Rejected):
        support.require(host("fedora", "45", "networkmanager").system, "networkmanager", "local-user", "delete",
                        undo=True)


def test_the_evidence_rows_are_complete():
    rows = [row for row in lx.identities() if row.function is not None]
    assert rows and all(row.os == "linux" and row.model and row.function.startswith("admin_profile:") for row in rows)
    for row in rows:
        name, version = row.build.split(" ")
        major = version.rsplit(".", 1)[0] if name == "ubuntu" else version.split(".")[0]
        _prefix, table, operation = row.function.split(":")
        found = system.System(name, version, major)
        assert operation in support.supported(found, row.model, table), row
    source = runpy.run_path(tested_builds.__file__)
    assert source["CONNECTION"] == {} and source["ADMIN"] == tested_builds.ADMIN


LIVE = [(build, manager, operation) for (build, manager), operations in tested_builds.ADMIN.items()
        for operation in operations]


def named(build):
    name, version = build.split(" ")
    return system.System(name, version, version.rpartition(".")[0] if name == "ubuntu" else version.split(".")[0])


@pytest.mark.parametrize(("build", "manager", "name"), LIVE)
def test_every_operation_with_live_evidence_is_supported_and_passes_the_gate(build, manager, name):
    found = named(build)
    table, operation = name.split(":")
    op, _, variant = operation.partition("@")
    support.require(found, manager, table, op, variant or None)
    row = support.firmware_support(found, manager, table, op, variant or None)
    assert row["status"] == "tested" and tested.valid(row)
    with gate.use(modes()):
        answer = admin_gate.check(admin_gate.CHANGE, row, admin_gate.modes(DEVICE, modes()), None, platform="linux")
    assert answer == {"gate": "allowed", "gate_basis": "tested"}


def test_every_supported_operation_has_live_evidence_on_its_main_version():
    live = {(named(build).name, named(build).major, manager, *name.split(":")) for build, manager, name in LIVE}
    rows = {(*key, table, op) for module in support.MODULES for key, tables in module.SUPPORTED.items()
            for table, operations in tables.items() for op in operations}
    assert rows == live


@pytest.mark.parametrize(("name", "version", "major", "manager"), [
    ("raspberry-pi-os", "12.15", "12", "networkmanager"), ("fedora", "43", "43", "networkmanager"),
    ("fedora", "46", "46", "networkmanager"), ("debian", "14.0", "14", "networkd"),
    ("ubuntu", "25.10", "25.10", "netplan"), ("proxmox-ve", "8.4.1", "8", "ifupdown2")])
def test_a_main_version_without_live_evidence_has_no_operation(name, version, major, manager):
    found = system.System(name, version, major)
    assert not support.any_supported(found, manager)
    for (platform, table), profile in profiles.load_profiles().items():
        if platform == "linux":
            for op in profile.ops:
                assert refused(support.require, found, manager, table, op) == ["linux_family_unsupported"]


def test_a_removed_main_version_is_refused_also_with_an_acceptance(fresh):
    runtime, fake = fresh(kind=FakeNetworkManager)
    fake.path("/etc/os-release").write_text('NAME="Fedora Linux"\nID=fedora\nVERSION_ID=43\n')
    fake.update(check_sudo="none")
    for mode in ("enforce", "warn"):
        with gate.use(modes("fedora 43", mode=mode)):
            assert refused(enrollment.run, runtime, DEVICE, None) == ["linux_family_unsupported"]
    assert device_writes(fake) == []


@pytest.mark.parametrize(("setup", "build"), [(fedora, "fedora 45"), (raspberry_network, "raspberry-pi-os 13.7")])
def test_the_doctor_shows_the_live_operations_of_a_new_system(enrolled, setup, build):
    runtime, fake = enrolled(setup)
    if setup is fedora:
        fake_linux_ntp.run_chrony(fake)
    else:
        fake.update(services={**fake.state["services"], "systemd-timesyncd": "active"})
    with gate.use(modes()):
        report = readiness.doctor(runtime, DEVICE)
    assert report["firmware"] == build
    live = set(tested_builds.ADMIN[build, "networkmanager"])
    assert live and report["gate_operations"] == dict.fromkeys(sorted(live), "allowed")
    assert set(report["operations"]["tested"]) == live and report["operations"]["untested"] == []
    assert set(report["gate"].values()) == {"allowed"}


def test_each_table_of_a_host_has_one_module():
    owners = {}
    for module in support.MODULES:
        for key, tables in module.SUPPORTED.items():
            for table, operations in tables.items():
                assert (key, table) not in owners, (key, table, module, owners[key, table])
                owners[key, table] = module
                assert operations and len(set(operations)) == len(operations)
    profile_tables = {table for platform, table in profiles.load_profiles() if platform == "linux"}
    assert {table for _key, table in owners} == profile_tables


def test_the_versions_of_the_profiles_unlock_nothing():
    builds = {build for build, _manager in tested_builds.ADMIN}
    for (platform, _table), profile in profiles.load_profiles().items():
        if platform == "linux":
            for build in builds:
                assert profiles.firmware_support(profile, build)["status"] == "untested"
                for op in profile.ops:
                    assert profiles.firmware_support(profile, build, unmeasured_operation=True,
                                                     operation=op)["status"] == "untested"


# --- the sudo entries of the check account ----------------------------------------------------------------------------

NETPLAN, KEYFILE = linux_admin.CHECK_SUDO_ENTRY, linux_admin.CHECK_NM_ENTRY
NFT, BIN_NFT = linux_admin.CHECK_NFT_ENTRY, linux_admin.CHECK_NFT_BIN_ENTRY
VERIFY, OLD_VERIFY = linux_accounts.CHECK_ENTRY, linux_accounts.OLD_CHECK_ENTRY


def jammy(fake):
    release = fake.path("/etc/os-release")
    release.write_text(release.read_text().replace("24.04", "22.04"))


def ubuntu_networkmanager(fake):
    fake.update(services={**fake.state["services"], "systemd-networkd": "inactive", "NetworkManager": "active"})


UBUNTU, JAMMY = ("ubuntu", "24.04", "netplan"), ("ubuntu", "22.04", "netplan")
FEDORA, DEBIAN = ("fedora", "45", "networkmanager"), ("debian", "13", "networkd")
RASPBERRY = ("raspberry-pi-os", "13", "networkmanager")
# host: (kind, setup, required entries, other allowed entries, the host and its supported tables)
RIGHTS = {
    "ubuntu": (FakeLinux, None, {NETPLAN}, {OLD_VERIFY, VERIFY, NFT}, UBUNTU, {**NETWORK, **ACCOUNTS, **FIREWALL}),
    "ubuntu 22.04": (FakeLinux, jammy, {NETPLAN}, {OLD_VERIFY, VERIFY, NFT}, JAMMY, {**ACCOUNTS, **FIREWALL}),
    "ubuntu without a supported table": (FakeLinux, ubuntu_networkmanager, {NETPLAN}, {OLD_VERIFY},
                                         ("ubuntu", "24.04", "networkmanager"), {}),
    "fedora": (FakeNetworkManager, None, {KEYFILE}, set(), FEDORA, NETWORK),
    "fedora with a firewall": (FakeNetworkManager, None, {KEYFILE}, {NFT, BIN_NFT}, FEDORA, {**NETWORK, **FIREWALL}),
    "debian": (FakeLinux, debian, set(), {NETPLAN}, DEBIAN, NETWORK),
    "debian with a firewall": (FakeLinux, debian, set(), {NETPLAN, NFT}, DEBIAN, {**NETWORK, **FIREWALL}),
    "debian with accounts": (FakeLinux, debian, set(), {NETPLAN, VERIFY}, DEBIAN, {**NETWORK, **ACCOUNTS}),
    "proxmox": (FakeLinux, proxmox, set(), {NETPLAN}, ("proxmox-ve", "9", "ifupdown2"), NETWORK),
    # NetworkManager with accounts, without and with a supported network
    "raspberry with accounts": (FakeNetworkManager, raspberry, set(), {NETPLAN, VERIFY}, RASPBERRY, ACCOUNTS),
    "raspberry with a network": (FakeNetworkManager, raspberry, {KEYFILE}, {VERIFY}, RASPBERRY,
                                 {**NETWORK, **ACCOUNTS}),
}


@pytest.mark.parametrize("name", RIGHTS)
def test_the_check_account_has_exactly_the_entries_of_the_supported_tables(fresh, only, name):
    kind, setup, required, allowed, target, tables = RIGHTS[name]
    only(*target, tables)
    runtime, fake = fresh(setup, kind)

    def accepted(entries):
        fake.update(check_sudo=sorted(entries))
        fake.check_log.clear()
        writer, checker = accounts(runtime)
        found = system.Host(*linux_admin.read_system(writer), linux_admin.read_manager(writer))
        try:
            linux_admin.check_rights(checker, found, writer, "netops-check")
        except Rejected as exc:
            assert exc.reason_codes == ["linux_check_account_privileged"]
            return False
        return True
    everything = {NETPLAN, KEYFILE, NFT, BIN_NFT, VERIFY, OLD_VERIFY}
    base = required or {NETPLAN}
    assert accepted(base) and accepted(required | allowed)
    for entry in everything:
        assert accepted(base | {entry}) == (entry in required | allowed), entry
    for entry in required:
        assert not accepted(allowed) and not accepted(allowed | everything - {entry})
    # another command, another argument of an allowed command, an entry with a password and a general command
    for entry in ("(root) NOPASSWD: /usr/bin/systemctl", NFT.replace("inet netops", "ip filter"),
                  NETPLAN.replace("90-netops", "50-other"), VERIFY + " verify", NETPLAN.replace("NOPASSWD: ", ""),
                  "(ALL) NOPASSWD: ALL"):
        assert not accepted(base | {entry}), entry


@pytest.mark.parametrize(("setup", "kind", "sudo", "read"), [
    (None, FakeLinux, None, linux_admin.netplan.NETPLAN_FILE), (debian, FakeLinux, "none", None),
    (fedora, FakeNetworkManager, None, nm.CHECK_PATH), (raspberry, FakeNetworkManager, [VERIFY], None)])
def test_only_a_required_entry_is_read_through_sudo(fresh, only, setup, kind, sudo, read):
    only(*RASPBERRY, ACCOUNTS)
    runtime, fake = fresh(setup, kind)
    if sudo is not None:
        fake.update(check_sudo=sudo)
    writer, checker = accounts(runtime)
    linux_admin.identity(writer, checker)
    hashed = [command for command in fake.check_log if "sha256sum" in command]
    assert hashed == ([] if read is None else [linux_admin.check_file_command(read)])
    # the probe of the write account runs the shell and sudo of the confirmation
    assert lx_reads.SUDO_PROBE in fake.log and "sudo -n true" not in fake.log
    assert "sudo -n true" in fake.check_log


@pytest.mark.parametrize("entries", [[KEYFILE], [KEYFILE, VERIFY], ["(ALL) NOPASSWD: ALL"]])
@pytest.mark.parametrize("version", ["43", "46"])
def test_an_unsupported_main_version_is_refused_before_the_rights(fresh, version, entries):
    # no sudo entry is approved there, also not the one that a supported Fedora needs
    runtime, fake = fresh(kind=FakeNetworkManager)
    fake.path("/etc/os-release").write_text('NAME="Fedora Linux"\nID=fedora\nVERSION_ID=%s\n' % version)
    fake.update(check_sudo=entries)
    with pytest.raises(Rejected) as caught:
        enrollment.run(runtime, DEVICE, None)
    assert caught.value.reason_codes == ["linux_family_unsupported"]
    assert caught.value.reasons == ["the operating system has no Linux Admin family"]
    assert device_writes(fake) == []


def test_a_supported_main_version_still_checks_the_rights_first(fresh):
    runtime, fake = fresh(fedora, FakeNetworkManager)
    fake.update(check_sudo=["(ALL) NOPASSWD: ALL"], services={**fake.state["services"], "NetworkManager": "inactive"})
    assert refused(enrollment.run, runtime, DEVICE, None) == ["linux_check_account_privileged"]


def test_a_write_account_without_sudo_is_refused(fresh, monkeypatch):
    runtime, fake = fresh()

    def denied(*args, **options):
        result = original(*args, **options)
        if args[5] == lx_reads.SUDO_PROBE:
            result.rc = 1
        return result
    original = fake.run_command
    monkeypatch.setattr(access.ssh, "run_command", denied)
    assert refused(enrollment.run, runtime, DEVICE, None) == ["linux_write_account_rights"]


@pytest.mark.parametrize("listing", ["none", "restricted"])
def test_the_rights_of_another_account_are_never_asked_of_sudo_rs(fresh, listing):
    # sudo-rs of Ubuntu 26.04 refuses sudo -l -U also to an administrator: Ubuntu always has a required entry
    runtime, fake = fresh()
    fake.update(sudo_rs=True, check_sudo=listing)
    if listing == "none":
        assert refused(enrollment.run, runtime, DEVICE, None) == ["linux_check_account_privileged"]
    else:
        assert enrollment.run(runtime, DEVICE, None)["enrollment"] == "valid"
    assert not [command for command in fake.log if "-l -U" in command]


# --- enrollment and doctor --------------------------------------------------------------------------------------------

def test_the_enrollment_records_the_system_and_the_network_manager(enrolled):
    runtime, _fake = enrolled(proxmox)
    assert runtime.store.enrollment(DEVICE)["os"] == {
        "id": "debian", "version": "13.8", "system": "proxmox-ve 9.3.1", "manager": "ifupdown2"}


def test_a_host_without_a_supported_table_is_not_enrolled(fresh, only):
    only("debian", "13", "ifupdown", {})
    runtime, fake = fresh(lambda fake: (debian(fake), ifupdown(fake)))
    with pytest.raises(Rejected) as caught:
        enrollment.run(runtime, DEVICE, None)
    assert caught.value.reason_codes == ["linux_family_unsupported"]
    assert caught.value.reasons == ["the operating system has no Linux Admin family"]
    fake.update(services={**fake.state["services"], "networking": "inactive"})
    with pytest.raises(Rejected) as caught:
        enrollment.run(runtime, DEVICE, None)
    assert caught.value.reason_codes == ["linux_family_unsupported"]
    assert caught.value.reasons == ["the network manager of the host cannot be determined"]
    assert device_writes(fake) == []


def test_raspberry_pi_os_tests_the_safeguard_on_its_own_file(fresh, only):
    only(*RASPBERRY, ACCOUNTS)
    runtime, fake = fresh(raspberry, FakeNetworkManager)
    fake.update(check_sudo=[VERIFY])
    result = enrollment.run(runtime, DEVICE, None)
    assert result["self_test"] == "reverted" and result["firmware"] == "raspberry-pi-os 13.7"
    stage, = [command for command in fake.log if "netops-stage" in command]
    assert "/var/lib/netops-admin/enrollment-self-test" in stage and nm.CHECK_PATH not in stage
    assert "wheel" not in runtime.store.enrollment(DEVICE)["baseline"]["groups"]


def groups(report):
    return {name: group for group, names in report["operations"].items() for name in names}


UNSUPPORTED = "refused (linux_family_unsupported)"


def test_the_doctor_divides_the_operations_and_the_gate_agrees(enrolled, evidence, only):
    runtime, fake = enrolled(debian)
    only(*DEBIAN, NETWORK)
    network = {"%s:%s" % (table, op) for table in linux_network.TABLES for op in ("create", "delete")}
    evidence(("debian 13.7", "networkd", "ip-address:create", "vlan:create", "static-route:create"))
    with gate.use(modes()):
        first = readiness.doctor(runtime, DEVICE)
        evidence(("debian 13.7", "networkd", "vlan:create", "vlan:delete", "ip-address:create"))
        second = readiness.doctor(runtime, DEVICE)
    with gate.use(modes("debian 13.7")):
        accepted = readiness.doctor(runtime, DEVICE)
    assert first["firmware"] == "debian 13.7"
    assert first["operations"]["tested"] == ["ip-address:create", "static-route:create", "vlan:create"]
    assert set(first["operations"]["tested"]) | set(first["operations"]["untested"]) == network
    with gate.use(modes(mode="warn")):
        relaxed = readiness.doctor(runtime, DEVICE)
    for table, support_ in first["firmware_support"].items():
        unknown = support_["status"] == "unknown"
        # no table has evidence of a removal; neither the mode warn nor an accepted version adds an operation
        assert first["gate"][table] == (UNSUPPORTED if unknown else "refused (firmware_not_verified)"), table
        assert relaxed["gate"][table] == (UNSUPPORTED if unknown else "allowed"), table
        assert accepted["gate"][table] == (UNSUPPORTED if unknown else "allowed"), table
    assert {UNSUPPORTED, "allowed"} == set(relaxed["gate"].values())
    for report in (first, second):
        found = groups(report)
        by_table = {}
        for name, group in found.items():
            by_table.setdefault(name.partition(":")[0], set()).add(group)
        assert set(by_table) == set(report["gate"]) == set(report["firmware_support"])
        for table, answer in report["gate"].items():
            complete = by_table[table] == {"tested"}
            assert (report["firmware_support"][table]["status"] == "tested") == complete, table
            assert (answer == "allowed") == complete, table
    # an operation with live evidence is shown apart, also when its table is refused because of another operation
    allowed = {"ip-address:create": "allowed", "vlan:create": "allowed"}
    assert first["gate_operations"] == {**allowed, "static-route:create": "allowed"}
    assert second["gate_operations"] == {**allowed, "vlan:delete": "allowed"}
    assert second["gate"]["vlan"] == "allowed" and second["gate"]["ip-address"] != "allowed"
    # an accepted version opens the untested tables and none without a supported operation
    unsupported = {name.partition(":")[0] for name in accepted["operations"]["unsupported"]}
    assert unsupported and unsupported.isdisjoint(NETWORK)
    for table, answer in accepted["gate"].items():
        assert (answer == "allowed") == (table not in unsupported), table
        if table in unsupported:
            summary = accepted["firmware_support"][table]
            assert summary["status"] == "unknown" and summary["tested_versions"] == [] and tested.valid(summary)
    # each group meets its own answer of the preview
    for operation, group in ((ADDRESS, "tested"), (("static-route", "create", "203.0.113.192/27", {
            "via": "192.0.2.1", "interface": "eth1"}), "untested"), (("syslog-host", "create", "192.0.2.50"),
                                                                     "unsupported")):
        assert groups(second)["%s:%s" % operation[:2]] == group
        with gate.use(modes()):
            answers = "unsupported" if group == "unsupported" else execute.preview(runtime, DEVICE, item(operation))
        shown = second["gate_operations"].get("%s:%s" % operation[:2], second["gate"][operation[0]])
        assert (shown == "allowed") == (answers != "unsupported" and answers["result"] == "ready"), operation
        if group == "unsupported":
            with gate.use(modes("debian 13.7")):
                assert refused(execute.preview, runtime, DEVICE, item(operation)) == ["linux_family_unsupported"]
        else:
            assert answers["result"] == ("ready" if group == "tested" else "refused")
            with gate.use(modes("debian 13.7")):
                assert execute.preview(runtime, DEVICE, item(operation))["result"] == "ready"
    assert device_writes(fake) == []


def test_the_doctor_names_the_running_time_service(fresh, only):
    only(*UBUNTU, {**NETWORK, **TIMESYNCD})
    runtime, fake = fresh()
    enrollment.run(runtime, DEVICE, None)
    assert "ntp-server:create@timesyncd" in readiness.doctor(runtime, DEVICE)["operations"]["tested"]
    fake.update(services={**fake.state["services"], "systemd-timesyncd": "inactive", "chrony": "active"})
    assert "ntp-server:create@chrony" in readiness.doctor(runtime, DEVICE)["operations"]["unsupported"]
    # without exactly one running time service the table is unknown too, and the preview refuses with the same code
    fake.update(services={**fake.state["services"], "systemd-timesyncd": "active"})
    with gate.use(modes(mode="warn")):
        report = readiness.doctor(runtime, DEVICE)
        assert report["firmware_support"]["ntp-server"]["status"] == "unknown"
        assert report["gate"]["ntp-server"] == UNSUPPORTED
        assert refused(execute.preview, runtime, DEVICE, item(("ntp-server", "create", "192.0.2.123"))) == [
            "linux_family_unsupported"]


@pytest.mark.parametrize(("timesyncd", "chrony", "running"), [
    ("inactive", "active", "chrony"), ("active", "inactive", "timesyncd"),
    ("active", "active", None), ("inactive", "inactive", None)])
@pytest.mark.parametrize("measured", [("timesyncd",), ("timesyncd", "chrony")])
def test_the_gate_of_a_service_is_shown_only_while_it_runs(fresh, evidence, timesyncd, chrony, running, measured):
    runtime, fake = fresh()
    enrollment.run(runtime, DEVICE, None)
    evidence(("ubuntu 24.04.5", "netplan", "ip-address:create", *("ntp-server:create@" + name for name in measured)))
    fake.update(services={**fake.state["services"], "systemd-timesyncd": timesyncd, "chrony": chrony})
    with gate.use(modes()):
        report = readiness.doctor(runtime, DEVICE)
    expected = {"ip-address:create": "allowed"}
    if running in measured:
        expected["ntp-server:create@" + running] = "allowed"
    assert report["gate_operations"] == expected
    assert set(expected) == set(report["operations"]["tested"])


@pytest.mark.parametrize(("report", "status"), [(None, None), ("installed and verified", "ok"), ("fault", "refused")])
def test_the_doctor_reports_the_account_helper(enrolled, monkeypatch, report, status):
    def helper_report(writer, checker):
        if report == "fault":
            raise api.Rejected(["the account helper differs from the release"], reason_codes=["linux_account_helper"])
        return report
    runtime, _fake = enrolled(debian)
    monkeypatch.setattr(accounts_module, "helper_report", helper_report)
    found = readiness.doctor(runtime, DEVICE)
    rows = {row["check"]: row for row in found["checks"]}
    if report is None:
        assert "account helper" not in rows and found["ready"]
        return
    assert (rows["account helper"]["status"] == readiness.OK) == (status == "ok"), rows["account helper"]
    assert found["ready"] == (status == "ok")


# --- the divided simulator --------------------------------------------------------------------------------------------

def test_a_command_nobody_answers_exits_with_127(fresh, monkeypatch):
    _runtime, fake = fresh()
    for command in ("timedatectl unknown", "nft unknown", "rsyslogd -unknown", "ip unknown", "getent unknown x",
                    "netops-linux-account unknown", "systemctl unknown", "nowhere", "systemctl restart rsysolg",
                    "systemctl try-restart unknown", "networkctl unknown", "networkctl reconfigure", "ss unknown",
                    "busctl unknown"):
        assert fake.linux_command(command)[0] == 127, command
    assert fake.state["restarts"] == []
    proxmox(fake)
    for command in ("ifquery unknown", "ifreload unknown", "networkctl unknown"):
        assert fake.linux_command("sudo -n " + command)[0] == 127, command
    seen = []

    def handle(root, account, program, args):
        seen.append((root, account, program, args))
        return (0, "answered\n", "") if program == "probe" else None
    monkeypatch.setattr(fake_linux, "families", lambda: (SimpleNamespace(handle=handle),))
    assert fake_linux.dispatch(fake.root, "check", "probe", ["one"]) == (0, "answered\n", "")
    assert fake_linux.dispatch(fake.root, "check", "other", [])[0] == 127
    assert seen == [(fake.root, "check", "probe", ["one"]), (fake.root, "check", "other", [])]


def test_a_refusal_of_the_support_names_no_host_output(enrolled, only):
    runtime, _fake = enrolled(proxmox)
    only("proxmox-ve", "9", "ifupdown2", NETWORK)
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, DEVICE, item(("syslog-host", "create", "192.0.2.50")))
    assert caught.value.reasons == ["Admin has no syslog-host create on proxmox-ve with ifupdown2"]
    assert not re.search(r"[0-9]", caught.value.reasons[0].replace("ifupdown2", ""))
