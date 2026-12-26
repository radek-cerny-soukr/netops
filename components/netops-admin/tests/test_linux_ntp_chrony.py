"""NTP servers of every supported system with systemd-timesyncd or chrony: the own file of the running service, the
sources chrony reads and the directory it must load.

Every case goes through the enrollment and the preview, apply and undo of a simulated host (fake_linux); the scripts
run with the real /bin/sh.
"""

from __future__ import annotations

import re

import pytest

import fake_linux_ntp
from fake_linux import FakeLinux, copy_tree
from fake_networkmanager import FakeNetworkManager
from netops_admin import enrollment, execute, plugin_host
from netops_admin.errors import Rejected
from test_linux_admin import (DEVICE, approved, clean, device_writes, late_edit_is_not_applied, make_runtime, request,
                              undo_change)

linux_admin = plugin_host.lx_layer("adapter.linux_admin")
lx_ntp = plugin_host.lx_layer("adapter.ntp_io")
lx_reads = plugin_host.lx_layer("adapter.reads")
lx_transaction = plugin_host.lx_layer("adapter.transaction")
common = plugin_host.lx_layer("plan.common")
ntp = plugin_host.lx_layer("plan.ntp")
system = plugin_host.lx_layer("identity.system")

SERVER, OTHER = "192.0.2.123", "ntp.example.net"
HEADER = b"# NetOps Admin drop-in: written only by NetOps Admin; edits are refused, not merged\n"
FEDORA_FILE, DEBIAN_FILE = "/etc/chrony.d/90-netops.conf", "/etc/chrony/conf.d/90-netops.conf"
SOURCES = "/etc/chrony/sources.d/site.sources"
UBUNTU_SOURCES = ("pool 1.ntp.ubuntu.com iburst maxsources 1 nts prefer", "pool 2.ntp.ubuntu.com iburst nts prefer")


# --- the systems ------------------------------------------------------------------------------------------------------

def debian_version(host, version):
    host.path("/etc/os-release").write_text('ID=debian\nVERSION_ID="%s"\n' % version.split(".")[0])
    host.path("/etc/debian_version").write_text(version + "\n")


def ubuntu(host, version):
    release = host.path("/etc/os-release")
    release.write_text(release.read_text().replace("24.04.5", version).replace("24.04", version.rpartition(".")[0]))


def networkd(host, version):
    host.native("networkd")
    debian_version(host, version)


def ifupdown(host, version):
    networkd(host, version)
    host.update(services={**host.state["services"], "systemd-networkd": "inactive", "networking": "active"})


def fedora(host, version):
    host.path("/etc/os-release").write_text("ID=fedora\nVERSION_ID=%s\n" % version)


def raspberry(host, version):
    debian_version(host, version)
    host.path("/etc/rpi-issue").write_text("reference image\n")
    host.install_stubs(("dpkg-query",))
    host.update(services={**host.state["services"], "systemd-timesyncd": "active"})


def proxmox(host, version):
    host.native("ifupdown2")


# (system, main version, network manager): (host, setup, exact version)
HOSTS = {
    ("ubuntu", "26.04", "netplan"): (FakeLinux, ubuntu, "26.04.1"),
    ("ubuntu", "24.04", "netplan"): (FakeLinux, ubuntu, "24.04.5"),
    ("ubuntu", "22.04", "netplan"): (FakeLinux, ubuntu, "22.04.5"),
    ("debian", "13", "netplan"): (FakeLinux, debian_version, "13.8"),
    ("debian", "13", "networkd"): (FakeLinux, networkd, "13.7"),
    ("debian", "13", "ifupdown"): (FakeLinux, ifupdown, "13.7"),
    ("debian", "12", "networkd"): (FakeLinux, networkd, "12.15"),
    ("fedora", "45", "networkmanager"): (FakeNetworkManager, fedora, "45"),
    ("fedora", "44", "networkmanager"): (FakeNetworkManager, fedora, "44"),
    ("raspberry-pi-os", "13", "networkmanager"): (FakeNetworkManager, raspberry, "13.7"),
    ("proxmox-ve", "9", "ifupdown2"): (FakeLinux, proxmox, "9.3.1"),
}
UBUNTU_26, UBUNTU_24, UBUNTU_22, DEBIAN, DEBIAN_NETWORKD, _IFUPDOWN, DEBIAN_12, FEDORA, FEDORA_44, _RPI, PROXMOX = HOSTS
CHRONY = (UBUNTU_26, UBUNTU_24, DEBIAN, FEDORA, FEDORA_44, PROXMOX)
TIMESYNCD = tuple(key for key in HOSTS if key not in (FEDORA, FEDORA_44, PROXMOX))


def name(value):
    return " ".join(value) if isinstance(value, tuple) else None


@pytest.fixture(scope="module")
def templates():
    return {}


@pytest.fixture
def enrolled(tmp_path, tmp_path_factory, monkeypatch, templates):
    """enrolled(key, service): the runtime and the host of a system with this time service, enrolled once per module
    and copied for each test; confdir=False leaves Fedora as it is installed."""
    def make(key, service="chrony", *, confdir=True):
        if (key, service) not in templates:
            base = tmp_path_factory.mktemp("system")
            kind, setup, version = HOSTS[key]
            with pytest.MonkeyPatch.context() as patch:
                host = kind(base / "device")
                host.install(patch)
                setup(host, version)
                # exactly the sudo entry this system needs
                entry = linux_admin.required_entry(system.Host({}, system.System(key[0], version, key[1]), key[2]))
                host.update(check_sudo="none" if entry is None else [entry])
                if service == "chrony":
                    fake_linux_ntp.run_chrony(host, **({"pool": None, "sources": UBUNTU_SOURCES}
                                                       if key == UBUNTU_26 else {}))
                assert enrollment.run(make_runtime(base, host), DEVICE, None)["self_test"] == "reverted"
            templates[key, service] = base, host
        base, host = templates[key, service]
        fake = type(host).copy(host, tmp_path / "device")
        fake.install(monkeypatch)
        for directory in ("state", "audit"):
            copy_tree(base / directory, tmp_path / directory)
        if key[0] == "fedora" and service == "chrony" and confdir:
            load_directory(fake)
        fake.update(restarts=[])
        fake.log.clear()
        fake.check_log.clear()
        return make_runtime(tmp_path, fake), fake
    return make


def load_directory(fake, line="confdir {root}/etc/chrony.d", directory="/etc/chrony.d"):
    """What the administrator of Fedora does once: the directory and its confdir line."""
    if directory is not None:
        fake.path(directory).mkdir()
    if line is not None:
        with fake.path("/etc/chrony.conf").open("a") as config:
            config.write(line.format(root=fake.root) + "\n")


def create(server=SERVER, **fields):
    return request("ntp-server", "create", server, **fields)


def delete(server=SERVER, **fields):
    return request("ntp-server", "delete", server, **fields)


def refused(runtime, item):
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, DEVICE, item)
    return caught.value


def untouched(fake, *paths):
    assert device_writes(fake) == [] and fake.state["restarts"] == []
    assert [path for path in (FEDORA_FILE, DEBIAN_FILE, *paths) if fake.read(path) is not None] == []
    clean(fake)


def own(*servers):
    return HEADER + b"".join(b"server %s iburst\n" % server.encode() for server in servers)


@pytest.mark.parametrize("key", [UBUNTU_26, FEDORA], ids=name)
def test_the_preview_names_the_way_back_of_chrony(enrolled, key):
    runtime, _fake = enrolled(key)
    preview = execute.preview(runtime, DEVICE, create())
    assert preview["plan"]["family"] == "chrony"
    assert "90-netops.conf of chrony" in preview["rollback_evidence"]


# --- the own file -----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("servers", "data"), [
    ([], None), ([SERVER], own(SERVER)), ([OTHER], own(OTHER)), ([SERVER, OTHER], own(SERVER, OTHER))])
def test_the_chrony_file_is_rendered_and_read_back(servers, data):
    assert ntp.render_chrony(servers) == data
    assert ntp.parse_chrony(data) == servers


@pytest.mark.parametrize("data", [
    b"", HEADER, own(SERVER) + b"# note\n", own(SERVER) + b"\n", own(SERVER) + b"pool pool.example.net iburst\n",
    own(SERVER).replace(b" iburst", b""), own(SERVER).replace(b"iburst", b"iburst prefer"), own(SERVER)[:-1],
    own(SERVER).replace(b"\n", b"\r\n"), own(SERVER).replace(b"NetOps", b"Another"), own(SERVER)[len(HEADER):],
    own(SERVER) + b"\xff\n"])
def test_another_content_of_the_chrony_file_is_foreign(data):
    with pytest.raises(Rejected) as caught:
        ntp.parse_chrony(data)
    assert caught.value.reason_codes == ["linux_dropin_foreign"]


def test_a_foreign_edit_is_refused_before_writing(enrolled):
    runtime, fake = enrolled(DEBIAN)
    fake.path(DEBIAN_FILE).write_bytes(own(OTHER) + b"makestep 1 3\n")
    assert refused(runtime, create()).reason_codes == ["linux_dropin_foreign"]
    # content Admin would write, but not the content its last change left
    fake.path(DEBIAN_FILE).unlink()
    assert approved(runtime, create())["result"] == "confirmed"
    fake.path(DEBIAN_FILE).write_bytes(own(OTHER))
    assert refused(runtime, delete(OTHER)).reason_codes == ["linux_dropin_changed"]


# --- the supported systems --------------------------------------------------------------------------------------------

def test_the_supported_operations_are_exactly_these():
    timesyncd, chrony = [("create@" + service, "delete@" + service) for service in ("timesyncd", "chrony")]
    expected = {key: {"ntp-server": (timesyncd if key in TIMESYNCD else ()) + (chrony if key in CHRONY else ())}
                for key in HOSTS}
    assert ntp.SUPPORTED == expected


@pytest.mark.parametrize(("key", "service"), [(key, "chrony") for key in CHRONY]
                         + [(key, "timesyncd") for key in TIMESYNCD], ids=name)
def test_create_delete_and_both_returns(enrolled, key, service):
    runtime, fake = enrolled(key, service)
    if service == "timesyncd":
        path, unit, content = common.TIMESYNCD_FILE, "systemd-timesyncd", HEADER + b"[Time]\nNTP=192.0.2.123\n"
        running = "ntp"
    else:
        path, unit = (FEDORA_FILE, "chronyd.service") if key[0] == "fedora" else (DEBIAN_FILE, "chrony.service")
        content, running = own(SERVER), "chrony_loaded"
    before = fake.state[running]
    impact = {} if before else {"endpoint_impact": SERVER}

    preview = execute.preview(runtime, DEVICE, create())["plan"]
    assert (preview["file"], preview["reload"]) == (path, ["systemctl restart " + unit])
    assert preview["expect"] == {"kind": "ntp", "server": SERVER, "present": True, **(
        {"service": "chrony", "unit": unit} if service == "chrony" else {})}
    assert preview["firmware_support"]["device_version"] == "%s %s" % (key[0], HOSTS[key][2])

    created = approved(runtime, create())
    assert created["result"] == "confirmed", created
    assert fake.read(path) == content and sorted(fake.state[running]) == sorted([*before, SERVER])
    assert undo_change(runtime, created, SERVER)["result"] == "confirmed"
    assert fake.read(path) is None and fake.state[running] == before

    assert approved(runtime, create(request_id="req-again"))["result"] == "confirmed"
    deleted = approved(runtime, delete(**impact))
    assert deleted["result"] == "confirmed" and fake.read(path) is None and fake.state[running] == before
    assert undo_change(runtime, deleted, SERVER)["result"] == "confirmed"
    assert fake.read(path) == content and SERVER in fake.state[running]
    assert set(fake.state["restarts"]) == {unit}
    # the directory of the administrator stays
    assert service == "timesyncd" or fake.path(path).parent.is_dir()
    assert not any("is-enabled chrony" in command for command in (*fake.log, *fake.check_log))
    clean(fake)


@pytest.mark.parametrize(("key", "service"), [
    (UBUNTU_22, "chrony"), (DEBIAN_NETWORKD, "chrony"), (DEBIAN_12, "chrony"), (FEDORA, "timesyncd"),
    (PROXMOX, "timesyncd")], ids=name)
def test_a_time_service_without_a_row_is_refused(enrolled, key, service):
    runtime, fake = enrolled(key, "chrony" if service == "timesyncd" else "timesyncd")
    if service == "chrony":
        fake_linux_ntp.run_chrony(fake)
    else:
        fake.update(services={**fake.state["services"], "chrony": "inactive", "chronyd": "inactive",
                              "systemd-timesyncd": "active"})
    assert refused(runtime, create()).reason_codes == ["linux_family_unsupported"]
    untouched(fake)


def test_two_own_servers_share_the_file(enrolled):
    runtime, fake = enrolled(DEBIAN)
    assert approved(runtime, create())["result"] == approved(runtime, create(OTHER))["result"] == "confirmed"
    assert fake.read(DEBIAN_FILE) == own(SERVER, OTHER)
    assert refused(runtime, create(request_id="req-twice")).reason_codes == ["linux_object_exists"]
    assert approved(runtime, delete())["result"] == "confirmed"
    assert fake.read(DEBIAN_FILE) == own(OTHER)
    assert refused(runtime, delete(request_id="req-gone")).reason_codes == ["linux_not_owned"]


def test_debian_12_plans_without_netplan(enrolled):
    runtime, fake = enrolled(DEBIAN_12, "timesyncd")
    fake.path("/stub-bin/netplan").unlink()
    assert fake.linux_command("netplan status")[0] == 127
    fake.log.clear()
    assert execute.preview(runtime, DEVICE, create())["result"] == "ready"
    commands = [*fake.log, *fake.check_log]
    assert not [command for command in commands if re.search(r"\bnetplan (status|generate|apply|get)|\bip -j", command)]


@pytest.mark.parametrize("last", ["chrony", None])
def test_a_time_service_replaced_during_the_preview_is_refused(enrolled, last):
    # the support is decided for timesyncd (its create has live evidence there); the next read finds another service
    runtime, fake = enrolled(UBUNTU_24, "timesyncd")
    services = "^" + re.escape(lx_reads.SERVICES) + "$"
    assert execute.preview(runtime, DEVICE, create())["plan"]["firmware_support"]["status"] == "tested"

    def replaced():
        if last == "chrony":
            fake_linux_ntp.run_chrony(fake)
        else:
            fake.update(services={**fake.state["services"], "systemd-timesyncd": "inactive"})
    fake.hooks.append((services, lambda: fake.hooks.append((services, replaced))))
    fault = refused(runtime, create())
    assert fault.reason_codes == ["linux_read_incomplete"] and "time service changed" in fault.reasons[0]
    assert fake.hooks == []
    untouched(fake)
    if last == "chrony":
        # a new preview decides everything for chrony
        plan = execute.preview(runtime, DEVICE, create())["plan"]
        assert plan["file"] == DEBIAN_FILE and plan["reload"] == ["systemctl restart chrony.service"]
        assert plan["firmware_support"]["status"] == "tested"


# --- the directory chrony loads ---------------------------------------------------------------------------------------

@pytest.mark.parametrize(("line", "directory"), [
    (None, "/etc/chrony.d"), ("#confdir {root}/etc/chrony.d", "/etc/chrony.d"),
    ("! confdir {root}/etc/chrony.d", "/etc/chrony.d"), ("confdir {root}/etc/chrony.d", None),
    # a dot stands for itself only
    ("confdir {root}/etc/chronyXd", "/etc/chrony.d"), ("confdir {root}/etc/chrony.d/site", "/etc/chrony.d"),
    ("sourcedir {root}/etc/chrony.d", "/etc/chrony.d")])
def test_fedora_without_the_confdir_is_refused(enrolled, line, directory):
    runtime, fake = enrolled(FEDORA, confdir=False)
    load_directory(fake, line, directory)
    fault = refused(runtime, create())
    assert fault.reason_codes == ["linux_chrony_include_missing"]
    assert fault.reasons == ['chrony does not load /etc/chrony.d; create the directory and add "confdir /etc/chrony.d" '
                             'to /etc/chrony.conf once']
    untouched(fake)
    assert directory is not None or not fake.path("/etc/chrony.d").exists()


@pytest.mark.parametrize("line", ["confdir {root}/etc/chrony.d", "  ConfDir   {root}/etc/chrony.d"])
def test_fedora_with_the_confdir_is_changed(enrolled, line):
    runtime, fake = enrolled(FEDORA, confdir=False)
    load_directory(fake, line)
    main = fake.read("/etc/chrony.conf")
    assert approved(runtime, create())["result"] == "confirmed"
    assert fake.read(FEDORA_FILE) == own(SERVER) and fake.state["restarts"] == ["chronyd.service"]
    assert fake.read("/etc/chrony.conf") == main


def test_a_missing_main_file_is_a_failed_read(enrolled):
    runtime, fake = enrolled(FEDORA)
    fake.path("/etc/chrony.conf").unlink()
    assert refused(runtime, create()).reason_codes == ["linux_read_failed"]
    untouched(fake)


# --- the sources ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("line", ["server {} iburst", "pool {}", "peer {}", "  SERVER  {} minpoll 6"])
@pytest.mark.parametrize("path", [SOURCES, "/etc/chrony/conf.d/site.conf"])
def test_a_server_of_the_administrator_is_known(enrolled, path, line):
    runtime, fake = enrolled(DEBIAN)
    fake.path(path).write_text("# site\n" + line.format(SERVER))
    assert refused(runtime, create()).reason_codes == ["linux_object_exists"]
    assert refused(runtime, delete(endpoint_impact=SERVER)).reason_codes == ["linux_not_owned"]
    untouched(fake)


def test_only_the_last_server_needs_endpoint_impact(enrolled):
    runtime, fake = enrolled(UBUNTU_26)
    assert approved(runtime, create())["result"] == "confirmed"
    # the default sources of Ubuntu 26.04 are only in sources.d
    assert execute.preview(runtime, DEVICE, delete())["result"] == "ready"
    fake.path(SOURCES).unlink()
    assert refused(runtime, delete()).reason_codes == ["endpoint_impact_required"]
    deleted = approved(runtime, delete(endpoint_impact=SERVER))
    assert deleted["result"] == "confirmed" and fake.state["chrony_loaded"] == []


def test_a_host_without_the_directory_of_sources_is_read(enrolled):
    runtime, fake = enrolled(DEBIAN)
    fake.path("/etc/chrony/sources.d").rmdir()
    assert execute.preview(runtime, DEVICE, create())["result"] == "ready"


@pytest.mark.parametrize("path", [SOURCES, "/etc/chrony/sources.d", "/etc/chrony/conf.d/site.conf"])
def test_an_unreadable_file_is_no_shorter_list(enrolled, path):
    runtime, fake = enrolled(UBUNTU_26)
    target = fake.path(path)
    if not target.exists():
        target.write_text("server 192.0.2.99\n")
    mode = target.stat().st_mode & 0o777
    target.chmod(0)
    try:
        assert refused(runtime, create()).reason_codes == ["linux_read_failed"]
    finally:
        target.chmod(mode)
    untouched(fake)


def test_two_accounts_that_read_different_servers_are_refused(enrolled):
    runtime, fake = enrolled(DEBIAN)

    def after_the_writer():
        fake.hooks.append((r"^/usr/sbin/chronyd -p$", lambda: fake.path(SOURCES).write_text("server 192.0.2.99\n")))
    fake.hooks.append((r"^/usr/sbin/chronyd -p$", after_the_writer))
    assert refused(runtime, create()).reason_codes == ["linux_read_incomplete"]
    assert fake.hooks == []
    untouched(fake)


# --- the guarded write ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("key", "target"), [
    (FEDORA, "/etc/chrony.conf"), (FEDORA, "/etc/chrony.d/site.conf"), (DEBIAN, "/etc/chrony/chrony.conf"),
    (DEBIAN, "/etc/chrony/conf.d/site.conf"), (DEBIAN, SOURCES)])
def test_a_file_of_the_administrator_changed_after_the_plan(enrolled, key, target):
    runtime, fake = enrolled(key)
    path = FEDORA_FILE if key == FEDORA else DEBIAN_FILE
    late_edit_is_not_applied(runtime, fake, "ntp-server", SERVER, {}, path, target, "server 192.0.2.99\n")


@pytest.mark.parametrize("key", [FEDORA, DEBIAN], ids=name)
def test_a_failed_restart_returns_the_file_and_the_service(enrolled, key):
    runtime, fake = enrolled(key)
    path, unit = (FEDORA_FILE, "chronyd.service") if key == FEDORA else (DEBIAN_FILE, "chrony.service")
    before = fake.state["chrony_loaded"]
    fake.update(chrony_rejects=SERVER)
    record = approved(runtime, create())
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_reload_failed"], record
    assert fake.read(path) is None and fake.state["restarts"] == [unit, unit]
    assert fake.state["services"]["chronyd"] == "active" and fake.state["chrony_loaded"] == before
    clean(fake)


def test_a_stopped_chrony_verifies_nothing(enrolled):
    runtime, fake = enrolled(DEBIAN)
    checker = lx_transaction.Session(runtime.access_factory(runtime.config.devices[DEVICE]), check=True)
    expect = {"kind": "ntp", "server": SERVER, "present": False, "service": "chrony", "unit": "chrony.service"}
    assert lx_ntp.check_reads(checker, expect) == {"ntp_servers": ("2.debian.pool.ntp.org",)}
    assert fake.check_log[0] == "systemctl is-active chrony.service"
    fake.update(services={**fake.state["services"], "chrony": "failed", "chronyd": "failed"})
    with pytest.raises(Rejected) as caught:
        lx_ntp.check_reads(checker, expect)
    # systemctl answered: a proven other state, not a failed read
    assert caught.value.reason_codes == ["linux_family_unsupported"]
    assert linux_admin.checker_for(checker, DEBIAN_FILE)(expect, None) is False


def test_a_pending_safeguard_is_refused_before_the_configuration_is_read(enrolled):
    runtime, fake = enrolled(FEDORA, confdir=False)
    fake.path("/var/lib/netops-admin/" + "0" * 32).mkdir(parents=True)
    assert refused(runtime, create()).reason_codes == ["linux_guard_pending"]
    assert not [command for command in fake.log if "chronyd -p" in command]


@pytest.mark.parametrize(("item", "code"), [
    (create("192.0.2.999"), "linux_request_invalid"), (create("-pool"), "linux_request_invalid"),
    (delete(), "linux_not_owned")])
def test_invalid_requests(enrolled, item, code):
    runtime, fake = enrolled(DEBIAN)
    assert refused(runtime, item).reason_codes == [code]
    untouched(fake)


def test_a_protected_server_is_refused(enrolled, tmp_path):
    _runtime, fake = enrolled(DEBIAN)
    runtime = make_runtime(tmp_path, fake, protected={"ntp-server": [SERVER]})
    assert refused(runtime, create()).reason_codes == ["linux_protected"]
    untouched(fake)


def test_a_server_added_under_timesyncd_is_not_owned_under_chrony(enrolled):
    runtime, fake = enrolled(UBUNTU_24, "timesyncd")
    record = approved(runtime, create())
    assert record["result"] == "confirmed"
    fake_linux_ntp.run_chrony(fake)
    fake.log.clear()
    assert refused(runtime, delete(endpoint_impact=SERVER)).reason_codes == ["linux_not_owned"]
    with pytest.raises(Rejected) as caught:
        execute.preview_undo(runtime, record["change_id"], "return", endpoint_impact=SERVER)
    assert caught.value.reason_codes == ["linux_not_owned"]
    assert device_writes(fake) == [] and fake.read(common.TIMESYNCD_FILE) is not None
