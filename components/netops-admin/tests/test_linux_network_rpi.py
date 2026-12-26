"""The network tables on Raspberry Pi OS 13, whose NetworkManager keeps the management profile in netplan or in /run.

The simulated host has the files and answers measured there (fixtures/linux_admin/systems/rpios13).
"""

from __future__ import annotations

import pytest

import fake_linux_network as hosts
from fake_linux import copy_tree
from fake_networkmanager import NETPLAN_FILES, FakeNetworkManager, fedora, raspberry, reload_calls, waits
from netops_admin import access, enrollment, execute, plugin_host
from netops_admin.errors import Rejected
from test_linux_admin import DEVICE, approved, clean, device_writes, make_runtime, request, undo_change
from test_linux_network_systems import BARE, VLAN, files, network, objects, refused, shells

linux_admin = plugin_host.lx_layer("adapter.linux_admin")
lx_reads = plugin_host.lx_layer("adapter.reads")
nm = plugin_host.lx_layer("plan.linux_networkmanager")
PATH = nm.PREFIX + VLAN + nm.SUFFIX
UUID = "0b9c1f6e-3a52-4c1d-9d57-6f0a1c2b3d4e"
TABLES = ("ip-address", "vlan", "static-route")
DEBIAN = {"ID": "debian"}


def raspberry_12(host):
    host.path("/etc/os-release").write_text('ID=debian\nVERSION_ID="12"\n')
    host.path("/etc/debian_version").write_text("12.15\n")
    # nothing is supported there: the check account needs no entry
    host.update(check_sudo="none")


SYSTEMS = {
    "netplan": (raspberry, "raspberry-pi-os 13.7"),
    "run": (lambda host: raspberry(host, netplan=False), "raspberry-pi-os 13.7"),
    "fedora": (lambda host: fedora(host, "45"), "fedora 45"),
}


@pytest.fixture(scope="module")
def templates():
    return {}


@pytest.fixture
def enrolled(tmp_path, tmp_path_factory, monkeypatch, templates):
    """enrolled(name): the runtime and a copy of the host of a system, which is enrolled once per module."""
    def make(name):
        setup, firmware = SYSTEMS[name]
        if name not in templates:
            base = tmp_path_factory.mktemp("system")
            with pytest.MonkeyPatch.context() as patch:
                host = FakeNetworkManager(base / "device")
                host.install(patch)
                setup(host)
                result = enrollment.run(make_runtime(base, host), DEVICE, None)
            assert result["self_test"] == "reverted" and result["firmware"] == firmware
            templates[name] = base, host
        base, host = templates[name]
        fake = FakeNetworkManager.copy(host, tmp_path / "device")
        fake.install(monkeypatch)
        for directory in ("state", "audit"):
            copy_tree(base / directory, tmp_path / directory)
        fake.log.clear()
        fake.check_log.clear()
        return make_runtime(tmp_path, fake), fake
    return make


@pytest.fixture
def fresh(tmp_path, monkeypatch):
    """A Raspberry Pi OS host that is not enrolled."""
    host = FakeNetworkManager(tmp_path / "device")
    host.install(monkeypatch)
    raspberry(host)
    return host


def netplan_files(fake):
    return {str(path.relative_to(fake.root)): (path.read_bytes(), path.stat().st_mtime_ns)
            for directory in ("etc/netplan", "run/netplan", "lib/netplan") for path in fake.root.glob(directory + "/*")}


@pytest.fixture
def watched(enrolled):
    """watched(name): an enrolled host; at the end of the test its netplan files are unchanged and no command of
    netplan ran; the directory is named only by two reads, of the names of the files and of the rights of the check
    account."""
    seen = []

    def make(name):
        runtime, fake = enrolled(name)
        scripts = []

        def restore_script():
            scripts.extend(path.read_text() for path in fake.path("/var/lib/netops-admin").glob("*/restore"))
            fake.hooks.append(("netops-write", restore_script))
        fake.hooks.append(("netops-write", restore_script))
        seen.append((fake, netplan_files(fake), scripts))
        return runtime, fake
    yield make
    presence = lx_reads._sudo(nm.NETPLAN_FILES, "netops-netplan-presence")
    reads = (presence, linux_admin.CHECK_WRITABLE)
    for fake, before, scripts in seen:
        assert netplan_files(fake) == before and hosts.netplan_calls(fake) == []
        assert scripts and presence in fake.log
        for text in (*fake.log, *fake.check_log, *scripts):
            assert not BARE.search(text) and "sbin/netplan" not in text, text
            assert text in reads or "/etc/netplan" not in text, text


def prepare(runtime, table):
    needed, item = objects("networkmanager")[table]
    for other in needed:
        assert approved(runtime, request(other[0], "create", *other[1:]))["result"] == "confirmed"
    return item


# --- every table -----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("profile", ["netplan", "run"])
@pytest.mark.parametrize("table", TABLES)
def test_create_and_return(watched, profile, table):
    runtime, fake = watched(profile)
    table, key, changes = prepare(runtime, table)
    before, kernel = files(fake), network(fake)
    created = approved(runtime, request(table, "create", key, changes))
    assert created["result"] == "confirmed", created.get("reason_codes")
    plan = created["plan"]
    assert (plan["family"], plan["network_manager"], plan["firmware"]) == (
        "networkmanager", "networkmanager", "raspberry-pi-os 13.7")
    assert plan["firmware_support"]["status"] == "tested"
    assert files(fake) != before and network(fake) != kernel
    assert set(files(fake)) == {PATH.lstrip("/")} and files(fake)[PATH.lstrip("/")][1] == 0o600
    undone = undo_change(runtime, created, key)
    assert undone["result"] == "confirmed", undone.get("reason_codes")
    assert (files(fake), network(fake)) == (before, kernel)
    assert not [call for call in reload_calls(fake) if call.startswith("restorecon")]
    clean(fake)


@pytest.mark.parametrize("profile", ["netplan", "run"])
@pytest.mark.parametrize("table", TABLES)
def test_delete_and_return(watched, profile, table):
    runtime, fake = watched(profile)
    table, key, changes = prepare(runtime, table)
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


@pytest.mark.parametrize("profile", ["netplan", "run"])
@pytest.mark.parametrize("table", TABLES)
def test_the_guard_returns_a_change_nobody_confirmed(watched, profile, table):
    runtime, fake = watched(profile)
    table, key, changes = prepare(runtime, table)
    before, kernel = files(fake), network(fake)
    fake.hooks.append(("^id -un && ", lambda: fake.access_fault("check", "cut")))
    record = approved(runtime, request(table, "create", key, changes))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_login_failed"], record
    assert (files(fake), network(fake)) == (before, kernel)
    clean(fake)


# --- the netplan files -----------------------------------------------------------------------------------------------

FOREIGN = {
    "a file of an administrator": "/etc/netplan/60-zkouska.yaml",
    "a file of cloud-init": "/etc/netplan/50-cloud-init.yaml",
    "no UUID": "/etc/netplan/90-NM-eth0.yaml",
    "more than the UUID": "/etc/netplan/90-NM-%s-eth0.yaml" % UUID,
    "a profile in /run": "/run/netplan/90-NM-%s.yaml" % UUID,
    "a link": "/etc/netplan/90-NM-%s.yaml" % UUID,
    "a directory": "/etc/netplan/90-NM-%s.yaml" % UUID,
}


@pytest.mark.parametrize("case", FOREIGN)
def test_a_foreign_netplan_file_is_refused(enrolled, case):
    runtime, fake = enrolled("netplan")
    path = fake.path(FOREIGN[case])
    path.parent.mkdir(parents=True, exist_ok=True)
    if case == "a link":
        path.symlink_to(fake.path(NETPLAN_FILES[0]))
    elif case == "a directory":
        path.mkdir()
    else:
        path.write_text("network: {version: 2}\n")
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, DEVICE, request("vlan", "create", VLAN))
    assert caught.value.reason_codes == ["linux_mixed_ownership"]
    assert caught.value.reasons == ["NetworkManager shares the host with the netplan file " + FOREIGN[case]]
    assert device_writes(fake) == [] and files(fake) == {}
    clean(fake)


def test_fedora_has_no_netplan_file(enrolled):
    runtime, fake = enrolled("fedora")
    for name in NETPLAN_FILES:
        path = fake.path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("network: {version: 2}\n")
        with pytest.raises(Rejected) as caught:
            execute.preview(runtime, DEVICE, request("vlan", "create", VLAN))
        assert caught.value.reason_codes == ["linux_mixed_ownership"] and caught.value.reasons[0].endswith(name)
        path.unlink()
    assert device_writes(fake) == []


@pytest.mark.parametrize("case", ["unreadable", "unsearchable", "dangling", "failed", "no end", "another line"])
def test_an_incomplete_list_of_netplan_files_is_refused(enrolled, monkeypatch, case):
    runtime, fake = enrolled("netplan")
    directory = fake.path("/etc/netplan")
    if case in ("unreadable", "unsearchable"):
        directory.chmod(0o300 if case == "unreadable" else 0o600)
    elif case == "dangling":
        fake.path("/run/netplan").parent.mkdir(exist_ok=True)
        fake.path("/run/netplan").symlink_to("nowhere")
    elif case == "failed":
        fake.update(netplan_find_fails="/etc/netplan")
    else:
        def cut(*args, **options):
            result = fake.run_command(*args, **options)
            if "netops-netplan-presence" in args[5]:
                result.stdout = (result.stdout.removesuffix(b"end\n") if case == "no end" else
                                 b"unexpected\n" + result.stdout)
            return result
        monkeypatch.setattr(access.ssh, "run_command", cut)
    try:
        assert refused(execute.preview, runtime, DEVICE, request("vlan", "create", VLAN)) == ["linux_read_incomplete"]
    finally:
        directory.chmod(0o755)
    assert device_writes(fake) == [] and files(fake) == {}


def test_the_listing_script(fresh):
    # the real sh with the directories of the simulated host
    def listing():
        return fresh.linux_command(lx_reads._sh(nm.NETPLAN_FILES, "listing"))[:2]
    assert listing() == (0, hosts.measured("rpios13", "netplan-files"))
    for name in NETPLAN_FILES:
        fresh.path(name).unlink()
    assert not fresh.path("/run/netplan").exists() and listing() == (0, "end\n")
    directory = fresh.path("/etc/netplan")
    (directory / "a.yaml").write_text("")
    (directory / "b.yaml").symlink_to("a.yaml")
    (directory / "c.yaml").symlink_to("nowhere")
    (directory / "x.yaml").mkdir()
    (directory / "x.yaml/inner.yaml").write_text("")
    for name in (".hidden.yaml", "a.yml", "PLACEHOLDER"):
        (directory / name).write_text("")
    rows = "f /etc/netplan/a.yaml\nl /etc/netplan/b.yaml\nl /etc/netplan/c.yaml\nd /etc/netplan/x.yaml\n"
    assert listing() == (0, rows + "end\n")
    # a directory that is a link is searched as well
    fresh.path("/run/netplan").symlink_to(directory)
    assert listing() == (0, rows + rows.replace("/etc/", "/run/") + "end\n")
    # find printed a part and failed: no end, and no further directory
    fresh.update(netplan_find_fails="/etc/netplan")
    assert listing() == (4, rows)


# --- the other conditions of the family --------------------------------------------------------------------------------

def test_the_family_check(enrolled):
    runtime, fake = enrolled("netplan")
    writer, _checker = shells(runtime)
    services = fake.state["services"]
    nm.check_family(writer, DEBIAN)
    # without the release, as the enrollment of Fedora asks, no netplan file is allowed
    assert refused(nm.check_family, writer) == ["linux_mixed_ownership"]
    assert refused(nm.check_family, writer, {"ID": "fedora"}) == ["linux_mixed_ownership"]
    for change, code in (({"systemd-networkd": "active"}, "linux_mixed_ownership"),
                         ({"NetworkManager": "inactive"}, "linux_family_unsupported")):
        fake.update(services={**services, **change})
        assert refused(nm.check_family, writer, DEBIAN) == [code]
    fake.update(services=services, pve="yes")
    assert refused(nm.check_family, writer, DEBIAN) == ["linux_family_unsupported"]
    assert device_writes(fake) == []


@pytest.mark.parametrize(("package", "code"), [
    ([0, "installed 1.52.1-1+rpt4"], None), ([0, "installed 1.52.1-1+rpt5"], None),
    ([0, "installed 1.52.1-1+rpt3"], "linux_family_unsupported"),
    ([0, "installed 1.42.4-1"], "linux_family_unsupported"),
    ([1, ""], "linux_read_incomplete"), ([0, "config-files 1.52.1-1+rpt4"], "linux_read_incomplete")])
def test_the_version_of_networkmanager(enrolled, package, code):
    runtime, fake = enrolled("netplan")
    fake.update(nm_package=package)
    item = request("vlan", "create", VLAN)
    if code is None:
        assert execute.preview(runtime, DEVICE, item)["result"] == "ready"
    else:
        with pytest.raises(Rejected) as caught:
            execute.preview(runtime, DEVICE, item)
        assert caught.value.reason_codes == [code]
        if code == "linux_family_unsupported":
            assert caught.value.reasons == ["network-manager 1.52.1-1+rpt4 or later is required"]
    version, = [command for command in fake.log if "netops-nm-version" in command]
    assert "sudo" not in version
    assert device_writes(fake) == []


def test_only_the_loopback_is_allowed_in_ifupdown(enrolled):
    runtime, fake = enrolled("netplan")
    item = request("vlan", "create", VLAN)
    fake.update(ifupdown="auto lo\niface lo inet loopback\n")
    assert execute.preview(runtime, DEVICE, item)["result"] == "ready"
    fake.update(ifupdown="auto lo\niface lo inet loopback\niface eth1 inet manual\n")
    assert refused(execute.preview, runtime, DEVICE, item) == ["linux_mixed_ownership"]
    assert device_writes(fake) == []


@pytest.mark.parametrize("profile", ["netplan", "run"])
@pytest.mark.parametrize(("table", "key"), [("vlan", "eth0.9"), ("ip-address", "eth0:203.0.113.77/24")])
def test_the_management_interface_is_protected(enrolled, profile, table, key):
    runtime, fake = enrolled(profile)
    assert refused(execute.preview, runtime, DEVICE, request(table, "create", key)) == ["linux_management_interface"]
    assert device_writes(fake) == [] and files(fake) == {}


def test_version_12_is_not_supported(tmp_path, fresh):
    raspberry_12(fresh)
    assert refused(enrollment.run, make_runtime(tmp_path, fresh), DEVICE, None) == ["linux_family_unsupported"]
    assert device_writes(fresh) == []


def test_the_check_account_needs_the_keyfile_entry(tmp_path, fresh):
    # also for accounts and time: the rights are checked before any operation
    fresh.update(check_sudo="none")
    assert refused(enrollment.run, make_runtime(tmp_path, fresh), DEVICE, None) == ["linux_check_account_privileged"]


@pytest.mark.parametrize("name", ["vlan-add", "vlan-modify"])
def test_the_measured_keyfiles_are_accepted(name):
    data = hosts.measured("rpios13", name + ".nmconnection").encode()
    changed = nm.Settings(("192.0.2.3/24",), (("198.51.100.128/25", "192.0.2.1"),))
    assert nm._settings(data, "lab0.100") == (nm.Settings() if name == "vlan-add" else changed)


# --- the VLAN of a removed profile -----------------------------------------------------------------------------------

@pytest.mark.parametrize("system", ["netplan", "fedora"])
@pytest.mark.parametrize(("leaves", "waited"), [
    (0, []), (2, ["sleep 1"] * 2), (5, ["sleep 1"] * 5), (None, ["sleep 1"] * 5 + ["delete " + VLAN])])
def test_the_reload_waits_until_the_vlan_disappears(enrolled, system, leaves, waited):
    runtime, fake = enrolled(system)
    kernel = network(fake)
    created = approved(runtime, request("vlan", "create", VLAN))
    assert created["result"] == "confirmed" and waits(fake) == []
    fake.update(nm_vlan_leaves=leaves)
    undone = undo_change(runtime, created, VLAN)
    assert undone["result"] == "confirmed", undone.get("reason_codes")
    assert waits(fake) == waited
    assert files(fake) == {} and network(fake) == kernel
    clean(fake)


@pytest.mark.parametrize("identity", ["VID: 30\t REORDER_HDR: 1\nDevice: eth1\n",
                                      "VID: 300\t REORDER_HDR: 1\nDevice: eth2\n"])
def test_a_vlan_with_another_parent_or_number_is_not_deleted(enrolled, identity):
    runtime, fake = enrolled("netplan")
    assert approved(runtime, request("vlan", "create", VLAN))["result"] == "confirmed"
    fake.path("/proc/net/vlan/" + VLAN).write_text(VLAN + "  " + identity)
    fake.path(PATH).unlink()
    rc, _out, _err = fake.linux_command("sudo -n " + nm.reload_command(PATH))
    assert rc != 0 and waits(fake) == ["sleep 1"] * 5
    assert VLAN in fake.kernel_links()


def test_a_return_that_leaves_the_vlan_is_not_reverted(enrolled):
    runtime, fake = enrolled("netplan")

    def replaced():
        fake.path("/proc/net/vlan/" + VLAN).write_text(VLAN + "  VID: 30\t REORDER_HDR: 1\nDevice: eth1\n")
        fake.access_fault("check", "cut")
    fake.hooks.append(("^id -un && ", replaced))
    record = approved(runtime, request("vlan", "create", VLAN))
    assert record["result"] not in ("reverted", "confirmed"), record
    assert VLAN in fake.kernel_links() and "delete " + VLAN not in waits(fake)


# --- a VLAN whose journal stayed with an earlier instance ------------------------------------------------------------

EARLIER = "eth2.100"
EARLIER_PATH = nm.PREFIX + EARLIER + nm.SUFFIX
EARLIER_ROUTE = "198.51.100.128/25"
MEASURED = {"netplan": "rpios13", "fedora": "fedora-45"}


def earlier(fake, profile, name="vlan-modify", alter=lambda data: data, mode=0o600):
    """Put a measured keyfile on the host, which activates it; the Admin journal does not know it. Only the parent of
    the measured VLAN lab0.100 is replaced by an interface of the simulated host, and the UUID that follows from it."""
    data = hosts.measured(MEASURED[profile], name + ".nmconnection")
    data = data.replace(nm._uuid("lab0.100"), nm._uuid(EARLIER)).replace("lab0", "eth2")
    data = alter(data).encode()
    path = fake.path(EARLIER_PATH)
    path.write_bytes(data)
    path.chmod(mode)
    fake.reboot()
    return data


@pytest.mark.parametrize(("profile", "keyfile", "table", "op", "key", "changes"), [
    ("fedora", "vlan-add", "vlan", "delete", EARLIER, {}),
    ("fedora", "vlan-add", "ip-address", "create", EARLIER + ":192.0.2.3/24", {}),
    ("fedora", "vlan-modify", "ip-address", "create", EARLIER + ":192.0.2.4/24", {}),
    ("fedora", "vlan-modify", "static-route", "create", "203.0.113.192/27",
     {"via": "192.0.2.1", "interface": EARLIER}),
    ("fedora", "vlan-modify", "static-route", "delete", EARLIER_ROUTE, {}),
    ("netplan", "vlan-add", "vlan", "delete", EARLIER, {}),
    ("netplan", "vlan-modify", "static-route", "delete", EARLIER_ROUTE, {}),
])
def test_a_vlan_of_an_earlier_instance_is_taken_over(enrolled, profile, keyfile, table, op, key, changes):
    runtime, fake = enrolled(profile)
    original = earlier(fake, profile, keyfile)
    kernel = network(fake)
    item = request(table, op, key, changes, endpoint_impact=key if op == "delete" else None)
    record = approved(runtime, item)
    assert record["result"] == "confirmed", record.get("reason_codes")
    assert fake.read(EARLIER_PATH) != original and network(fake) != kernel
    undone = undo_change(runtime, record, key)
    assert undone["result"] == "confirmed", undone.get("reason_codes")
    assert (fake.read(EARLIER_PATH), network(fake)) == (original, kernel)
    # from now on the journal knows the file and has precedence
    fake.path(EARLIER_PATH).write_bytes(original + b"\n")
    assert refused(execute.preview, runtime, DEVICE, item) == ["linux_dropin_changed"]
    clean(fake)


FOREIGN_KEYFILES = {
    "another UUID": (lambda data: data.replace(nm._uuid(EARLIER), UUID), 0o600),
    "another key": (lambda data: data.replace("[ipv6]", "dns-search=canary.example\n\n[ipv6]"), 0o600),
    "another section": (lambda data: data + "\n[802-1x]\npassword=canary\n", 0o600),
    "not a keyfile": (lambda data: data + "canary\n", 0o600),
    "another mode": (lambda data: data, 0o644),
}


@pytest.mark.parametrize("case", FOREIGN_KEYFILES)
def test_a_keyfile_that_admin_does_not_write_stays_foreign(enrolled, case):
    profile = "fedora"
    runtime, fake = enrolled(profile)
    alter, mode = FOREIGN_KEYFILES[case]
    for table, key in (("vlan", VLAN), ("ip-address", VLAN + ":198.51.100.67/27")):
        assert approved(runtime, request(table, "create", key))["result"] == "confirmed"
    fake.log.clear()
    if case == "not a keyfile":  # changed after NetworkManager loaded it
        earlier(fake, profile)
        original = alter(fake.read(EARLIER_PATH).decode()).encode()
        fake.path(EARLIER_PATH).write_bytes(original)
    else:
        original = earlier(fake, profile, alter=alter, mode=mode)
    for item in (request("vlan", "delete", EARLIER, endpoint_impact=EARLIER),
                 request("ip-address", "create", EARLIER + ":192.0.2.4/24"),
                 request("static-route", "delete", EARLIER_ROUTE, endpoint_impact=EARLIER_ROUTE)):
        with pytest.raises(Rejected) as caught:
            execute.preview(runtime, DEVICE, item)
        assert caught.value.reason_codes == ["linux_nm_connection_foreign"]
        assert "canary" not in repr(caught.value.reasons)
    assert device_writes(fake) == [] and fake.read(EARLIER_PATH) == original
    # it does not stop the routes of the own VLAN
    route = request("static-route", "create", "203.0.113.192/27", {"via": "198.51.100.65", "interface": VLAN})
    assert execute.preview(runtime, DEVICE, route)["result"] == "ready"
