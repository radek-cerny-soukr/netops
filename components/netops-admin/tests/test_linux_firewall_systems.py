"""The inet netops table on Debian, Raspberry Pi OS and Fedora: the main nftables file, firewalld and foreign rules.

Every case goes through the enrollment and the preview, apply, undo and recovery of a simulated host (fake_linux).
"""

import base64
import json
import re

import pytest

import fake_linux_firewall
from fake_linux import FakeLinux, Killed, copy_tree
from fake_networkmanager import FakeNetworkManager
from netops_admin import enrollment, execute, gate, plugin_host
from netops_admin.errors import Rejected
from test_linux_admin import DEVICE, approved, clean, device_writes, make_runtime, request, undo_change

linux_admin = plugin_host.lx_layer("adapter.linux_admin")
linux_firewall = plugin_host.lx_layer("plan.linux_firewall")
FIREWALL = linux_firewall.TABLE
RULE = {"source": "192.0.2.0/24", "destination": "203.0.113.9", "protocol": "tcp", "port": 443, "verdict": "accept"}
CREATE = request(FIREWALL, "create", "web", RULE)
DEBIAN_FILE, FEDORA_FILE = "/etc/nftables.conf", "/etc/sysconfig/nftables.conf"
DEBIAN_EXEC, FEDORA_EXEC = "/usr/sbin/nft -f " + DEBIAN_FILE, "/sbin/nft -f " + FEDORA_FILE
IS_ACTIVE, IS_ENABLED = "systemctl is-active firewalld.service", "systemctl is-enabled firewalld.service"
OLDER_SYSTEMD = {"is-active": [3, "inactive\n"], "is-enabled": [1, ""]}
MASKED = {"is-active": [3, "inactive\n"], "is-enabled": [1, "masked\n"], "show": [0, "masked\n"]}
# a table of another program, for example Docker
FOREIGN = {"ip docker-test": [{"chain": "forward", "expr": "ip saddr 192.0.2.77 drop"}]}


def debian(host, version="13.7"):
    host.native("networkd")
    host.path("/etc/os-release").write_text('ID=debian\nVERSION_ID="%s"\n' % version.split(".")[0])
    host.path("/etc/debian_version").write_text(version + "\n")
    host.update(check_sudo=[linux_admin.CHECK_NFT_ENTRY])


def debian_12(host):
    debian(host, "12.15")
    host.update(firewalld=OLDER_SYSTEMD)


def raspberry(host):
    host.path("/etc/os-release").write_text('ID=debian\nVERSION_ID="13"\n')
    host.path("/etc/debian_version").write_text("13.7\n")
    host.path("/etc/rpi-issue").write_text("reference image\n")
    host.install_stubs(("dpkg-query",))
    host.update(check_sudo=[linux_admin.CHECK_NFT_ENTRY, linux_admin.CHECK_NM_ENTRY])


def fedora(host, version="45"):
    host.path("/etc/os-release").write_text("ID=fedora\nVERSION_ID=%s\n" % version)
    host.path(DEBIAN_FILE).unlink()
    fake_linux_firewall.include(host, FEDORA_FILE)
    host.update(nft_exec=fake_linux_firewall.exec_start(FEDORA_EXEC), firewalld=MASKED,
                check_sudo=[linux_admin.CHECK_NM_ENTRY, linux_admin.CHECK_NFT_ENTRY])


def fedora_44(host):
    fedora(host, "44")
    # a system without a firewall row does not allow the entry of the firewall
    host.update(check_sudo=[linux_admin.CHECK_NM_ENTRY])


def proxmox(host):
    host.native("ifupdown2")


HOSTS = {"debian 13": (FakeLinux, debian), "debian 12": (FakeLinux, debian_12),
         "raspberry 13": (FakeNetworkManager, raspberry),
         "fedora 45": (FakeNetworkManager, fedora), "fedora 44": (FakeNetworkManager, fedora_44),
         "proxmox": (FakeLinux, proxmox)}
SUPPORTED = ("debian 13", "debian 12", "raspberry 13", "fedora 45")


@pytest.fixture(scope="module")
def templates():
    return {}


@pytest.fixture
def enrolled(tmp_path, tmp_path_factory, monkeypatch, templates):
    """enrolled(name): the runtime and the host of a system, enrolled once per module and copied for each test."""
    def make(name):
        if name not in templates:
            base = tmp_path_factory.mktemp("system")
            kind, setup = HOSTS[name]
            with pytest.MonkeyPatch.context() as patch:
                host = kind(base / "device")
                host.install(patch)
                setup(host)
                host.update(other_table=FOREIGN)
                assert enrollment.run(make_runtime(base, host), DEVICE, None)["self_test"] == "reverted"
            templates[name] = base, host
        base, host = templates[name]
        fake = type(host).copy(host, tmp_path / "device")
        fake.install(monkeypatch)
        for directory in ("state", "audit"):
            copy_tree(base / directory, tmp_path / directory)
        fake.log.clear()
        fake.check_log.clear()
        return make_runtime(tmp_path, fake), fake
    return make


def refused(runtime, item=CREATE):
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, DEVICE, item)
    return caught.value


def untouched(fake):
    """No safeguard, no write and no run of the batch that loads the table."""
    assert device_writes(fake) == []
    assert "-n" not in fake.state.get("nft_batches", [])
    assert fake.state["other_table"] == FOREIGN
    clean(fake)


def texts(fake):
    """Every command of both accounts with the scripts and files it carries in base64."""
    for command in (*fake.log, *fake.check_log):
        yield command
        for word in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", command):
            try:
                yield base64.b64decode(word, validate=True).decode()
            except ValueError:
                continue


def only_own_table(fake):
    found = "\n".join(texts(fake))
    assert "/usr/sbin/nft" in found and "delete table inet netops" in found
    assert "flush" not in found
    assert not re.search(r"systemctl[^\n;&|]*\b(re)?(start|load)[^\n;&|]*\bnftables", found)
    assert not [unit for unit in fake.state["restarts"] if "nft" in unit]
    assert fake.state["other_table"] == FOREIGN


# --- the whole change ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", SUPPORTED)
def test_create_delete_and_both_returns(enrolled, name):
    runtime, fake = enrolled(name)
    main = {path: fake.read(path) for path in (DEBIAN_FILE, FEDORA_FILE)}
    rules = {"web": linux_firewall.rule(RULE)}

    created = approved(runtime, CREATE)
    assert created["result"] == "confirmed" and fake.state["nft"] == rules
    assert undo_change(runtime, created, "web")["result"] == "confirmed"
    assert fake.state["nft"] == {} and fake.read(linux_firewall.FILE) is None

    again = request(FIREWALL, "create", "web", RULE, request_id="req-again")
    assert approved(runtime, again)["result"] == "confirmed"
    deleted = approved(runtime, request(FIREWALL, "delete", "web", endpoint_impact="web"))
    assert deleted["result"] == "confirmed" and fake.state["nft"] == {}
    assert undo_change(runtime, deleted, "web")["result"] == "confirmed"
    assert fake.state["nft"] == rules == linux_firewall.parse_file(fake.read(linux_firewall.FILE))

    only_own_table(fake)
    assert main == {path: fake.read(path) for path in main}
    clean(fake)


@pytest.mark.parametrize("name", SUPPORTED)
def test_the_expired_safeguard_returns_only_the_own_table(enrolled, name):
    runtime, fake = enrolled(name)
    fake.kill_after = r"netops-write [0-9a-f]+ /etc/nftables.d/netops.nft"
    with pytest.raises(Killed):
        approved(runtime, CREATE)
    assert fake.state["nft"] == {"web": linux_firewall.rule(RULE)}
    fake.advance(200)
    assert fake.state["nft"] == {} and fake.read(linux_firewall.FILE) is None
    recovered = execute.recover(runtime, DEVICE)
    assert [record["result"] for record in recovered] == ["reverted"]
    only_own_table(fake)
    clean(fake)


@pytest.mark.parametrize("name", ["fedora 44", "proxmox"])
def test_a_system_without_a_row_is_refused(enrolled, name):
    runtime, fake = enrolled(name)
    for mode in ("enforce", "warn"):
        with gate.use(gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": mode})):
            assert refused(runtime).reason_codes == ["linux_family_unsupported"]
    untouched(fake)


# --- the main file ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["debian 13", "fedora 45"])
@pytest.mark.parametrize("commands", [
    (DEBIAN_EXEC, FEDORA_EXEC), (DEBIAN_EXEC, DEBIAN_EXEC), ("/usr/sbin/nft -f /etc/nftables/main.nft",),
    ("/usr/sbin/nft -o -f /etc/nftables.conf",), ("/sbin/nft -f /etc/nftables.conf",), ()],
    ids=["two", "twice", "other path", "option", "mixed", "none"])
def test_another_command_of_the_service_is_refused(enrolled, name, commands):
    runtime, fake = enrolled(name)
    for path in (DEBIAN_FILE, FEDORA_FILE):
        fake_linux_firewall.include(fake, path)
    assert execute.preview(runtime, DEVICE, CREATE)["result"] == "ready"
    fake.update(nft_exec=fake_linux_firewall.exec_start(*commands), nft_batches=[])
    error = refused(runtime)
    assert error.reason_codes == ["linux_nft_boot_unverified"]
    assert "nftables" in error.reasons[0] and linux_firewall.INCLUDE_LINE in error.reasons[0]
    untouched(fake)


@pytest.mark.parametrize(("name", "own", "other"), [
    ("debian 13", DEBIAN_FILE, FEDORA_FILE), ("fedora 45", FEDORA_FILE, DEBIAN_FILE)])
@pytest.mark.parametrize("fault", ["other file", "comment", "missing"])
def test_the_include_must_be_in_the_file_the_service_loads(enrolled, name, own, other, fault):
    runtime, fake = enrolled(name)
    fake_linux_firewall.include(fake, other)
    if fault == "comment":
        fake_linux_firewall.include(fake, own, "# ")
    elif fault == "missing":
        fake.path(own).unlink()
    else:
        fake.path(own).write_text("flush ruleset\n")
    error = refused(runtime)
    assert error.reason_codes == ["linux_nft_boot_unverified"]
    assert all(text in error.reasons[0] for text in ("nftables", linux_firewall.INCLUDE_LINE, own))
    assert other not in error.reasons[0]
    untouched(fake)


def test_raspberry_pi_os_with_the_service_disabled(enrolled):
    # the package is installed and its service is disabled (measured on the reference image)
    runtime, fake = enrolled("raspberry 13")
    fake.update(nft_boot_unverified=True)
    assert refused(runtime).reason_codes == ["linux_nft_boot_unverified"]
    untouched(fake)


# --- firewalld -------------------------------------------------------------------------------------------------------

ACTIVE, UNREAD = "linux_firewalld_active", "linux_read_failed"
NOT_FOUND, LOADED = [0, "not-found\n"], [0, "loaded\n"]


@pytest.mark.parametrize(("active", "enabled", "load", "code"), [
    # not running and not started at boot
    ([3, "inactive\n"], [1, "disabled\n"], LOADED, None),
    ([3, "inactive\n"], [1, "masked\n"], [0, "masked\n"], None),
    ([3, "inactive\n"], [1, "masked-runtime\n"], [0, "masked\n"], None),
    ([3, "failed\n"], [1, "disabled\n"], LOADED, None),
    # not installed: current and older systemd
    ([4, "inactive\n"], [4, "not-found\n"], NOT_FOUND, None),
    ([3, "inactive\n"], [1, ""], NOT_FOUND, None),
    # running or started at boot, whatever the exit status says
    ([0, "active\n"], [0, "enabled\n"], LOADED, ACTIVE),
    ([3, "active\n"], [1, "disabled\n"], LOADED, ACTIVE),
    ([3, "activating\n"], [1, "disabled\n"], LOADED, ACTIVE),
    ([0, "reloading\n"], [1, "disabled\n"], LOADED, ACTIVE),
    ([3, "deactivating\n"], [1, "masked\n"], [0, "masked\n"], ACTIVE),
    ([3, "inactive\n"], [0, "enabled\n"], LOADED, ACTIVE),
    ([3, "inactive\n"], [0, "enabled-runtime\n"], LOADED, ACTIVE),
    ([3, "inactive\n"], [1, "enabled\n"], LOADED, ACTIVE),
    ([1, ""], [0, "enabled\n"], LOADED, ACTIVE),
    # an exit status that contradicts a favourable text
    ([1, "inactive\n"], [1, "disabled\n"], LOADED, UNREAD),
    ([0, "inactive\n"], [1, "disabled\n"], LOADED, UNREAD),
    ([4, "failed\n"], [1, "disabled\n"], LOADED, UNREAD),
    ([3, "inactive\n"], [4, "disabled\n"], LOADED, UNREAD),
    ([3, "inactive\n"], [0, "masked\n"], [0, "masked\n"], UNREAD),
    ([4, "inactive\n"], [0, "not-found\n"], NOT_FOUND, UNREAD),
    ([4, "inactive\n"], [1, "not-found\n"], NOT_FOUND, UNREAD),
    ([3, "inactive\n"], [4, ""], NOT_FOUND, UNREAD),
    # an unknown text
    ([3, "maintenance\n"], [1, "disabled\n"], LOADED, UNREAD),
    ([3, "inactive\n"], [0, "static\n"], LOADED, UNREAD),
    ([3, "inactive\n"], [1, "disabled\nenabled\n"], LOADED, UNREAD),
    # absence that LoadState does not prove
    ([4, "inactive\n"], [4, "not-found\n"], LOADED, UNREAD),
    ([4, "inactive\n"], [4, "not-found\n"], [1, "not-found\n"], UNREAD),
    ([4, "inactive\n"], [1, "disabled\n"], LOADED, UNREAD),
    ([3, "inactive\n"], [1, ""], [0, "masked\n"], UNREAD),
    ([3, "inactive\n"], [1, ""], [0, ""], UNREAD),
    # no connection to systemd
    ([1, ""], [1, ""], [1, ""], UNREAD),
    ([3, "inactive\n"], [1, ""], [1, ""], UNREAD),
])
def test_firewalld_decides_by_the_text_and_the_exit_status(enrolled, active, enabled, load, code):
    runtime, fake = enrolled("fedora 45")
    fake.update(firewalld={"is-active": active, "is-enabled": enabled, "show": load})
    if code is None:
        assert execute.preview(runtime, DEVICE, CREATE)["result"] == "ready"
    else:
        error = refused(runtime)
        assert error.reason_codes == [code]
        if code == ACTIVE:
            assert error.reasons == [
                "firewalld is running or starts at boot; Admin does not manage a host with firewalld"]
    untouched(fake)


def test_firewalld_is_the_reason_before_a_missing_include(enrolled):
    runtime, fake = enrolled("fedora 45")
    fake.path(FEDORA_FILE).write_text("flush ruleset\n")
    fake.update(nft_boot_unverified=True, firewalld={"is-active": [0, "active\n"], "is-enabled": [0, "enabled\n"]})
    assert refused(runtime).reason_codes == [ACTIVE]
    assert IS_ACTIVE in fake.log and IS_ENABLED in fake.log
    assert not [command for command in fake.log if "nftables" in command or "/nft " in command]
    untouched(fake)


# --- foreign content -------------------------------------------------------------------------------------------------

def foreign_rule():
    left = {"payload": {"protocol": "tcp", "field": "dport"}}
    return {"rule": {"family": "inet", "table": "netops", "chain": "input", "handle": 9, "expr": [
        {"match": {"op": "==", "left": left, "right": 8443}}, {"accept": None}]}}


FOREIGN_CHAIN = {"chain": {"family": "inet", "table": "netops", "name": "other", "handle": 8}}


@pytest.mark.parametrize("name", ["debian 13", "fedora 45"])
@pytest.mark.parametrize(("fault", "code"), [
    ("rule", "linux_nft_foreign"), ("chain", "linux_nft_foreign"), ("no file", "linux_nft_foreign"),
    ("different", "linux_nft_foreign"), ("no table", "linux_nft_foreign"), ("file", "linux_dropin_foreign")])
def test_foreign_content_of_the_own_table_is_refused_before_the_safeguard(enrolled, name, fault, code):
    runtime, fake = enrolled(name)
    if fault != "no file":
        assert approved(runtime, CREATE)["result"] == "confirmed"
    fake.log.clear()
    fake.update(nft_batches=[])
    if fault in ("rule", "chain"):
        fake.update(nft_extra=[foreign_rule() if fault == "rule" else FOREIGN_CHAIN])
    elif fault == "no table":
        fake.update(nft={})
    elif fault == "file":
        path = fake.path(linux_firewall.FILE)
        path.write_text(path.read_text().replace("policy accept", "policy drop"))
    else:
        fake.update(nft={"web": linux_firewall.rule(dict(RULE, port=8443))})
    before = json.dumps(fake.state, sort_keys=True), fake.read(linux_firewall.FILE)
    for item in (request(FIREWALL, "create", "new", dict(RULE, port=444)),
                 request(FIREWALL, "delete", "web", endpoint_impact="web")):
        assert refused(runtime, item).reason_codes == [code]
    assert (json.dumps(fake.state, sort_keys=True), fake.read(linux_firewall.FILE)) == before
    assert not [command for command in fake.log if "netops-nft" in command]
    untouched(fake)
