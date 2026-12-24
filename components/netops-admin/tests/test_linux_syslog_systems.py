"""Syslog hosts on every system that runs rsyslog: the guarded change and its return, the options of the service on
Fedora and an own file the service does not load.

Every test goes through the simulated SSH transport (fake_linux); the outputs of the service and of rsyslogd have the
measured formats (rsyslogd 8.2302 to 8.2604, 2026-12-22).
"""

from __future__ import annotations

import pytest

from fake_linux import FakeLinux, Killed, copy_tree
from fake_networkmanager import FakeNetworkManager
from netops_admin import enrollment, execute, plugin_host
from netops_admin.errors import Rejected
from test_linux_admin import DEVICE, approved, clean, device_writes, late_edit_is_not_applied, make_runtime, request

RSYSLOG_FILE = plugin_host.lx_layer("plan.common").RSYSLOG_FILE
HOST, SECOND = "192.0.2.50", "192.0.2.51"
LINE = '*.* action(type="omfwd" target="%s" port="514" protocol="udp")'
OPTIONS = "/etc/sysconfig/rsyslog"
EXEC = ("{ path=/usr/sbin/rsyslogd ; argv[]=/usr/sbin/rsyslogd -n %s ; ignore_errors=no ; "
        "start_time=[Tue 2026-12-22 21:21:51 UTC] ; stop_time=[n/a] ; pid=895 ; code=(null) ; status=0/0 }\n")


def debian(fake, version="13.8"):
    fake.path("/etc/os-release").write_text('ID=debian\nVERSION_ID="%s"\n' % version.split(".")[0])
    fake.path("/etc/debian_version").write_text(version + "\n")


def debian_13(fake):
    fake.native("networkd")


def debian_12(fake):
    fake.native("networkd")
    debian(fake, "12.15")


def debian_ifupdown(fake):
    fake.native("networkd")
    fake.update(services={**fake.state["services"], "systemd-networkd": "inactive", "networking": "active"})


def proxmox(fake):
    fake.native("ifupdown2")


def ubuntu_22_04(fake):
    release = fake.path("/etc/os-release")
    release.write_text(release.read_text().replace("24.04", "22.04"))


def fedora(fake, version="45"):
    fake.path("/etc/os-release").write_text('NAME="Fedora Linux"\nID=fedora\nVERSION_ID=%s\n' % version)
    fake.path("/etc/rsyslog.conf").write_text('module(load="imuxsock"\n       SysSock.Use="off")\n'
                                              'include(file="/etc/rsyslog.d/*.conf" mode="optional")\n')
    fake.path("/etc/sysconfig").mkdir()
    fake.path(OPTIONS).write_text('# Options for rsyslogd\n# See rsyslogd(8) for more details\nSYSLOGD_OPTIONS=""\n')
    fake.update(rsyslog_exec=EXEC % "$SYSLOGD_OPTIONS")


def fedora_44(fake):
    fedora(fake, "44")


def raspberry(fake):
    debian(fake, "13.7")
    fake.path("/etc/rpi-issue").write_text("reference image\n")
    fake.install_stubs(("dpkg-query",))
    fake.update(check_sudo="nm")


SYSTEMS = {
    "debian 13.7 networkd": (FakeLinux, debian_13), "debian 13.7 ifupdown": (FakeLinux, debian_ifupdown),
    "debian 13.8 netplan": (FakeLinux, debian), "debian 12.15 networkd": (FakeLinux, debian_12),
    "fedora 45 networkmanager": (FakeNetworkManager, fedora),
    "fedora 44 networkmanager": (FakeNetworkManager, fedora_44),
    "raspberry-pi-os 13.7 networkmanager": (FakeNetworkManager, raspberry),
    "proxmox-ve 9.3.1 ifupdown2": (FakeLinux, proxmox), "ubuntu 22.04.5 netplan": (FakeLinux, ubuntu_22_04),
}
DEBIAN, FEDORA = "debian 13.7 networkd", "fedora 45 networkmanager"


@pytest.fixture(scope="module")
def templates():
    return {}


@pytest.fixture
def system(tmp_path, tmp_path_factory, monkeypatch, templates):
    """system(name): the runtime and the host of a system, enrolled once per module and copied for each test."""
    def make(name):
        if name not in templates:
            kind, setup = SYSTEMS[name]
            base = tmp_path_factory.mktemp("system")
            with pytest.MonkeyPatch.context() as patch:
                host = kind(base / "device")
                host.install(patch)
                setup(host)
                assert enrollment.run(make_runtime(base, host), DEVICE, None)["self_test"] == "reverted"
            templates[name] = base, host
        base, host = templates[name]
        fake = host.copy(host, tmp_path / "device")
        fake.install(monkeypatch)
        for directory in ("state", "audit"):
            copy_tree(base / directory, tmp_path / directory)
        fake.update(restarts=[])
        fake.log.clear()
        fake.check_log.clear()
        return make_runtime(tmp_path, fake), fake
    return make


def syslog(op, key=HOST, number=1):
    return request("syslog-host", op, key, request_id="req-syslog-%s-%d" % (op, number),
                   **({} if op == "create" else {"endpoint_impact": key}))


def undone(runtime, record, impact=None):
    preview = execute.preview_undo(runtime, record["change_id"], "return it", issue=True, endpoint_impact=impact)
    return execute.undo(runtime, record["change_id"], "return it", preview["plan_sha256"], endpoint_impact=impact)


def refused(runtime, item):
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, DEVICE, item)
    return caught.value


@pytest.mark.parametrize("name", SYSTEMS)
def test_a_syslog_host_is_added_removed_and_returned(system, name):
    runtime, fake = system(name)
    assert fake.linux_command("rsyslogd -N1", check=True)[0] == 127, "the PATH of an account has no /usr/sbin"
    netplan = fake.path("/stub-bin/netplan")
    netplan.write_text('#!/bin/sh\ntouch "%s/netplan-called"\nexit 1\n' % fake.root)
    netplan.chmod(0o755)
    created = approved(runtime, syslog("create"))
    assert created["result"] == "confirmed", created
    plan = created["plan"]
    assert "%s %s" % (plan["firmware"], plan["network_manager"]) == name
    assert plan["reload"] == ["/usr/sbin/rsyslogd -N1", "systemctl restart rsyslog"]
    assert plan["rsyslog_config"] == "/etc/rsyslog.conf"
    content = fake.read(RSYSLOG_FILE)
    assert content.decode().splitlines()[1:] == [LINE % HOST]
    assert undone(runtime, created, HOST)["result"] == "confirmed" and fake.read(RSYSLOG_FILE) is None
    assert approved(runtime, syslog("create", number=2))["result"] == "confirmed"
    deleted = approved(runtime, syslog("delete"))
    assert deleted["result"] == "confirmed" and fake.read(RSYSLOG_FILE) is None, deleted
    assert undone(runtime, deleted)["result"] == "confirmed" and fake.read(RSYSLOG_FILE) == content
    assert fake.state["restarts"] == ["rsyslog"] * 5
    assert not fake.path("/netplan-called").exists(), "a syslog change does not ask netplan"
    clean(fake)


@pytest.mark.parametrize(("name", "status"), [
    # the exit status of systemctl is-active for a unit that is not installed (measured)
    (DEBIAN, 4), ("debian 12.15 networkd", 3), ("proxmox-ve 9.3.1 ifupdown2", 4),
    ("raspberry-pi-os 13.7 networkmanager", 4), ("ubuntu 22.04.5 netplan", 3)])
def test_a_host_without_a_running_rsyslog_is_refused(system, name, status):
    runtime, fake = system(name)
    fake.update(rsyslog_missing=status)
    assert fake.linux_command("systemctl is-active rsyslog", check=True)[:2] == (status, "inactive\n")
    error = refused(runtime, syslog("create"))
    assert error.reason_codes == ["linux_family_unsupported"]
    assert error.reasons == ["syslog changes need an active rsyslog; Admin does not install packages"]
    assert device_writes(fake) == [] and fake.read(RSYSLOG_FILE) is None
    clean(fake)


def test_a_reload_that_fails_returns_through_the_guard(system):
    runtime, fake = system("debian 12.15 networkd")
    program = fake.path("/stub-bin/sbin-rsyslogd")

    def broken():
        # only the validation of the whole configuration in the reload fails
        real = program.rename(program.with_name("real-rsyslogd"))
        program.write_text('#!/bin/sh\n[ "$*" != -N1 ] || exit 1\nexec "%s" "$@"\n' % real)
        program.chmod(0o755)
    fake.hooks.append(("netops-write", broken))
    record = approved(runtime, syslog("create"))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_reload_failed"], record
    assert fake.read(RSYSLOG_FILE) is None and fake.state["restarts"] == ["rsyslog"]
    clean(fake)


# --- the file the service loads ---------------------------------------------------------------------------------------

def without_include(fake):
    conf = fake.path("/etc/rsyslog.conf")
    conf.write_text(conf.read_text().replace("$IncludeConfig", "#$IncludeConfig").replace("include(", "#include("))


def unreadable(fake):
    # rsyslogd leaves out a file it cannot read: exit status 0 and no message (measured)
    fake.path(RSYSLOG_FILE).chmod(0o600)


@pytest.mark.parametrize("name", [DEBIAN, FEDORA])
@pytest.mark.parametrize("change", [without_include, unreadable])
def test_an_own_file_the_service_does_not_load_is_refused_before_the_safeguard(system, name, change):
    runtime, fake = system(name)
    created = approved(runtime, syslog("create"))
    content = fake.read(RSYSLOG_FILE)
    change(fake)
    fake.log.clear()
    for item in (syslog("create", SECOND), syslog("delete")):
        error = refused(runtime, item)
        assert error.reason_codes == ["linux_read_incomplete"]
        assert error.reasons == ["the configuration rsyslog loads does not match the NetOps drop-in " + RSYSLOG_FILE]
    with pytest.raises(Rejected) as caught:
        execute.preview_undo(runtime, created["change_id"], "return it", endpoint_impact=HOST)
    assert caught.value.reason_codes == ["linux_read_incomplete"]
    assert device_writes(fake) == [] and fake.read(RSYSLOG_FILE) == content
    clean(fake)


def test_the_same_line_in_another_file_is_not_a_line_of_the_own_file(system):
    # Proxmox VE has files before and after the own one; rsyslogd prints them inside each other (measured)
    runtime, fake = system("proxmox-ve 9.3.1 ifupdown2")
    for name in ("45-frr.conf", "postfix.conf"):
        fake.path("/etc/rsyslog.d/" + name).write_text(LINE % HOST + "\n")
    assert approved(runtime, syslog("create"))["result"] == "confirmed"
    assert approved(runtime, syslog("create", SECOND, 2))["result"] == "confirmed"
    assert fake.read(RSYSLOG_FILE).decode().splitlines()[1:] == [LINE % HOST, LINE % SECOND]
    for number, key in enumerate((HOST, SECOND), 1):
        assert approved(runtime, syslog("delete", key, number))["result"] == "confirmed"
    assert fake.read(RSYSLOG_FILE) is None
    clean(fake)


# --- the options of the service (Fedora) ------------------------------------------------------------------------------

@pytest.mark.parametrize("text", ["SYSLOGD_OPTIONS=\n", 'SYSLOGD_OPTIONS=""\n', "SYSLOGD_OPTIONS=''\n",
                                  "\n# SYSLOGD_OPTIONS=-x\n; SYSLOGD_OPTIONS=-x\nOTHER=-x\n", ""])
def test_empty_options_of_the_service_are_left_out(system, text):
    runtime, fake = system(FEDORA)
    fake.path(OPTIONS).write_text(text)
    assert execute.preview(runtime, DEVICE, syslog("create"))["plan"]["rsyslog_config"] == "/etc/rsyslog.conf"
    # both accounts read the file themselves, without sudo
    assert "cat " + OPTIONS in fake.log and "cat " + OPTIONS in fake.check_log


@pytest.mark.parametrize("text", ["SYSLOGD_OPTIONS=-f /etc/other.conf\n", 'SYSLOGD_OPTIONS="-f /etc/other.conf"\n',
                                  ' SYSLOGD_OPTIONS = "-f /etc/other.conf"\n',
                                  'SYSLOGD_OPTIONS=\\\n-f /etc/other.conf\n',
                                  'SYSLOGD_OPTIONS="-f /etc/other.conf"\nSYSLOGD_OPTIONS=""\n'])
def test_other_options_of_the_service_are_refused_without_their_value(system, text):
    runtime, fake = system(FEDORA)
    fake.path(OPTIONS).write_text(text)
    error = refused(runtime, syslog("create"))
    assert error.reason_codes == ["linux_read_incomplete"]
    assert error.reasons == ["SYSLOGD_OPTIONS in /etc/sysconfig/rsyslog must be empty"]
    assert device_writes(fake) == []


@pytest.mark.parametrize("words", ["$OTHER_OPTIONS", "${SYSLOGD_OPTIONS}", "-f$SYSLOGD_OPTIONS",
                                   "$SYSLOGD_OPTIONS $OTHER_OPTIONS"])
def test_any_other_variable_of_the_service_command_is_refused(system, words):
    runtime, fake = system(FEDORA)
    fake.update(rsyslog_exec=EXEC % words)
    error = refused(runtime, syslog("create"))
    assert error.reason_codes == ["linux_read_incomplete"]
    assert error.reasons == ["the rsyslog service command line cannot be resolved"]
    assert device_writes(fake) == []


@pytest.mark.parametrize("change", [lambda path: path.chmod(0o000), lambda path: path.unlink()])
def test_options_that_cannot_be_read_are_a_failed_read(system, change):
    runtime, fake = system(FEDORA)
    change(fake.path(OPTIONS))
    assert refused(runtime, syslog("create")).reason_codes == ["linux_read_failed"]
    assert device_writes(fake) == []


def test_options_changed_after_the_plan_are_not_applied(system):
    runtime, fake = system(FEDORA)
    late_edit_is_not_applied(runtime, fake, "syslog-host", HOST, {}, RSYSLOG_FILE, OPTIONS,
                             'SYSLOGD_OPTIONS="-f /etc/other.conf"\n')


# --- the journal of 1.0.26 --------------------------------------------------------------------------------------------

def test_an_interrupted_change_of_1_0_26_is_recovered(system, tmp_path):
    runtime, fake = system("ubuntu 22.04.5 netplan")
    item = syslog("create")
    preview = execute.preview(runtime, DEVICE, item)
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    record, = runtime.store.running(DEVICE)
    # the journal of version 1.0.26: rsyslogd without its path, the bare version of the system, no network manager
    old = ["rsyslogd -N1", "systemctl restart rsyslog"]
    record["linux_change"]["reload"] = record["plan"]["reload"] = old
    record["plan"].update(admin_version="1.0.26", firmware="22.04.5")
    record["plan"].pop("network_manager")
    runtime.store.save(record)
    assert fake.read(RSYSLOG_FILE) is not None and fake.guard_units()
    fake.update(restarts=[])
    settled, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    assert settled["result"] == "reverted", settled
    assert settled["linux_change"]["reload"] == old
    assert fake.read(RSYSLOG_FILE) is None and fake.state["restarts"] == ["rsyslog"]
    clean(fake)
