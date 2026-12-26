"""Native networkd and ifupdown2 through the normal Admin entry points."""

import json
import os
import time

import pytest

from fake_linux import FIXTURES, FakeLinux, Killed, copy_tree
from netops_admin import access, enrollment, execute, plugin_host, readiness
from netops_admin.errors import Rejected
from netops_core.plugins.lx.plan import linux_accounts
from test_linux_admin import DEVICE, addresses, approved, clean, device_writes, make_runtime, request

lx_reads = plugin_host.lx_layer("adapter.reads")
linux_network_io = plugin_host.lx_layer("adapter.linux_network_io")
linux_network = plugin_host.lx_layer("plan.linux_network")
linux_network_files = plugin_host.lx_layer("plan.linux_network_files")
VLAN = "eth1.42"
ADDRESS = "eth1:192.0.2.20/24"
ROUTE = "203.0.113.192/27"
VIA = {"via": "192.0.2.1", "interface": "eth1"}
BACKENDS = ("networkd", "ifupdown2")


@pytest.fixture(scope="module")
def enrolled():
    """The enrolled template host of each backend, made once per module on first use (native)."""
    return {}


@pytest.fixture(params=BACKENDS)
def native(tmp_path, tmp_path_factory, request, monkeypatch, enrolled):
    # one enrollment (with its self-test) per backend and module; each test gets its own copy of the enrolled host and
    # of the Admin state and audit directories
    if request.param not in enrolled:
        base = tmp_path_factory.mktemp("enrolled-" + request.param)
        with pytest.MonkeyPatch.context() as patch:
            host = FakeLinux(base / "device")
            host.install(patch)
            host.native(request.param)
            assert enrollment.run(make_runtime(base, host), DEVICE, None)["self_test"] == "reverted"
        enrolled[request.param] = base, host
    base, host = enrolled[request.param]
    fake = FakeLinux.copy(host, tmp_path / "device")
    fake.install(monkeypatch)
    for name in ("state", "audit"):
        copy_tree(base / name, tmp_path / name)
    runtime = make_runtime(tmp_path, fake)
    fake.log.clear()
    fake.check_log.clear()
    return runtime, fake, request.param


def test_the_preview_names_the_way_back_of_the_native_managers(native):
    runtime, _fake, backend = native
    preview = execute.preview(runtime, DEVICE, request("static-route", "create", ROUTE, VIA))
    assert preview["plan"]["network_manager"] == backend
    assert {"networkd": "native systemd-networkd", "ifupdown2": "ifupdown2"}[backend] in preview["rollback_evidence"]


@pytest.mark.parametrize("backend", BACKENDS)
def test_native_check_account_without_sudo_is_enrolled(tmp_path, monkeypatch, backend):
    # measured live (Debian 13.7, sudo 1.9.16p2): the check account without any sudo entry gets "sudo: a password is
    # required" for sudo -n -l, so enrollment and doctor refused the documented native setup; root's list proves it
    fake = FakeLinux(tmp_path / "device")
    fake.install(monkeypatch)
    fake.native(backend)
    fake.update(check_sudo="none")
    runtime = make_runtime(tmp_path, fake)
    result = enrollment.run(runtime, DEVICE, None)
    assert result["enrollment"] == "valid" and result["self_test"] == "reverted"
    assert "LC_ALL=C sudo -n -l -U netops-check" in fake.log
    # the point release comes from /etc/debian_version (os-release names only VERSION_ID 13)
    assert result["firmware"] == {"networkd": "debian 13.7", "ifupdown2": "proxmox-ve 9.3.1"}[backend]
    record = approved(runtime, request("ip-address", "create", ADDRESS))
    assert record["result"] == "confirmed", record.get("reason_codes")


def test_native_check_account_with_a_password_sudo_entry_is_refused(tmp_path, monkeypatch):
    fake = FakeLinux(tmp_path / "device")
    fake.install(monkeypatch)
    fake.native("networkd")
    fake.update(check_sudo="password")
    runtime = make_runtime(tmp_path, fake)
    with pytest.raises(Rejected) as refused:
        enrollment.run(runtime, DEVICE, None)
    assert refused.value.reason_codes == ["linux_check_account_privileged"]
    assert not device_writes(fake)


@pytest.mark.parametrize(("table", "key"), [("local-user", "testuser"), ("ssh-key", "testuser:work")])
def test_native_host_refuses_an_unsupported_family_with_its_reason(native, monkeypatch, table, key):
    # measured live (Debian 13.7): a profile that reads netplan status first, which the account cannot run there
    # (/usr/sbin is outside its PATH), was refused as a failed read instead of the unsupported family; the account
    # tables stand for any family without support
    runtime, fake, _backend = native
    monkeypatch.setattr(linux_accounts, "SUPPORTED", {})
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request(table, "create", key))
    assert exc.value.reason_codes == ["linux_family_unsupported"]
    assert not device_writes(fake)


def test_native_session_and_its_socket_are_read_in_one_connection(native):
    # measured live (Debian 13.7): Admin opens one SSH connection per command, so a separate ss never showed the client
    # port of the connection that read $SSH_CONNECTION and every native plan was refused (linux_management_unknown)
    runtime, fake, _backend = native
    assert execute.preview(runtime, DEVICE, request("ip-address", "create", ADDRESS))["result"] == "ready"
    assert linux_network_io.SESSION_SOCKETS in fake.log and linux_network_io.SESSION_SOCKETS in fake.check_log


@pytest.mark.parametrize("native", ["networkd"], indirect=True)
def test_native_networkd_vlan_is_configured_and_takes_an_address(native):
    # measured live (Debian 13.7): the NetOps VLAN without a static address waited for a router advertisement and stayed
    # "configuring", so its undo and an address on it were refused as without a stable owner; networkd only (selected
    # here, never skipped: a skipped case blocks the engine acceptance)
    runtime, fake, backend = native
    assert backend == "networkd"
    created = approved(runtime, request("vlan", "create", VLAN))
    assert created["result"] == "confirmed"
    address = approved(runtime, request("ip-address", "create", VLAN + ":198.51.100.1/24"))
    assert address["result"] == "confirmed", address.get("reason_codes")
    for record, key in ((address, VLAN + ":198.51.100.1/24"), (created, VLAN)):
        preview = execute.preview_undo(runtime, record["change_id"], "return", issue=True, endpoint_impact=key)
        assert execute.undo(runtime, record["change_id"], "return", preview["plan_sha256"],
                            endpoint_impact=key)["result"] == "confirmed"
    clean(fake)


def test_ifupdown2_tools_outside_the_account_path_are_found(tmp_path, monkeypatch):
    # measured live (Proxmox VE 9.3.1 on Debian 13.8): ifupdown2 is in /usr/sbin, outside the PATH of the write account
    # (PATH=/usr/local/bin:/usr/bin:/bin:/usr/games); the include proof ran a bare ifquery without sudo (exit status
    # 127), so every ifupdown2 preview was refused as linux_ifupdown_source; the candidate validation had the same call
    fake = FakeLinux(tmp_path / "device")
    fake.install(monkeypatch)
    fake.native("ifupdown2")
    assert fake.linux_command("command -v ifquery")[0] != 0, "the account finds no ifquery in its PATH"
    assert fake.linux_command("sudo -n /bin/sh -c 'command -v ifquery'")[0] == 0, "sudo searches /usr/sbin"
    runtime = make_runtime(tmp_path, fake)
    assert enrollment.run(runtime, DEVICE, None)["enrollment"] == "valid"
    fake.log.clear()
    item = request("ip-address", "create", ADDRESS)
    try:
        preview = execute.preview(runtime, DEVICE, item)
    except Rejected as exc:
        pytest.fail("the ifupdown2 preview was refused: %s" % exc.reason_codes)
    assert preview["result"] == "ready"
    record = execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", record.get("reason_codes")
    # the include proof and the candidate validation ran as the account, without sudo
    for script, label in ((linux_network_io.PROVE_INCLUDE, "netops-ifupdown-include"),
                          (linux_network_io.VALIDATE_IFUPDOWN, "netops-ifupdown-validate")):
        assert any(command.startswith(lx_reads._sh(script, label) + " ") for command in fake.log), label
    undo = execute.preview_undo(runtime, record["change_id"], "Return the address", issue=True, endpoint_impact=ADDRESS)
    undone = execute.undo(runtime, record["change_id"], "Return the address", expected_plan_sha256=undo["plan_sha256"],
                          endpoint_impact=ADDRESS)
    assert undone["result"] == "confirmed", undone.get("reason_codes")
    assert fake.read(record["plan"]["file"]) is None
    clean(fake)


def test_native_tool_formats():
    state = linux_network_files.networkd_rows(json.loads((FIXTURES / "networkctl-list.json").read_text()))
    assert state["eth1"]["NetworkFile"] == "/etc/systemd/network/20_eth1.network"
    assert state[VLAN]["AdministrativeState"] == "unmanaged"
    config = linux_network_files.ifquery_rows(json.loads((FIXTURES / "ifquery.json").read_text()))
    assert config["eth1"][1]["config"]["address"] == "192.0.2.20/24"
    assert config[VLAN][0]["config"]["vlan-id"] == "42"


@pytest.mark.parametrize(("table", "key", "changes"), [
    ("ip-address", ADDRESS, {}), ("static-route", ROUTE, VIA), ("vlan", VLAN, {}),
])
def test_native_create_and_undo(native, table, key, changes):
    runtime, fake, backend = native
    item = request(table, "create", key, changes)
    with pytest.raises(Rejected) as exc:
        execute.apply(runtime, DEVICE, item)
    assert exc.value.reason_codes == ["linux_preview_required"]
    assert not device_writes(fake)
    record = approved(runtime, item)
    assert record["result"] == "confirmed", record.get("reason_codes")
    plan = record["plan"]
    assert plan["family"] == backend
    assert plan["network_manager"] == backend
    # both are measured live: networkd on Debian 13.7, ifupdown2 on Proxmox VE 9.3.1
    assert plan["firmware_support"]["status"] == "tested"
    assert fake.read(plan["file"]) is not None
    if backend == "networkd":
        assert "networkctl reconfigure eth1" in plan["reload"]
        if table == "vlan":
            assert len(plan["extra_files"]) == 2
            assert all(fake.read(path) is not None for path in plan["extra_files"])
    else:
        assert plan["reload"][0] == linux_network.ifupdown_syntax()
        assert plan["reload"][1].startswith("ifreload -a -X ")
        assert linux_network_io.IFQUERY_CHECK in fake.log
    original = record["change_id"]
    preview = execute.preview_undo(runtime, original, "Return the network object", issue=True, endpoint_impact=key)
    undone = execute.undo(runtime, original, "Return the network object", expected_plan_sha256=preview["plan_sha256"],
                          endpoint_impact=key)
    assert undone["result"] == "confirmed", undone.get("reason_codes")
    assert fake.read(plan["file"]) is None
    assert all(fake.read(path) is None for path in plan.get("extra_files", {}))
    if backend == "networkd":
        # measured live (Debian 13.7): the drop-in directory the change created is removed with its last own file
        assert not fake.path(plan["file"].rsplit("/", 1)[0]).exists()
    clean(fake)


def test_native_failed_verification_restores_file_and_family(native):
    runtime, fake, backend = native
    fake.update(ignore=["192.0.2.20/24"])
    record = approved(runtime, request("ip-address", "create", ADDRESS))
    assert record["result"] == "reverted", record.get("reason_codes")
    assert record["reason_codes"] == ["linux_verification_failed"]
    assert fake.state["restarts"][-2:] == [backend, backend]
    assert fake.read(record["plan"]["file"]) is None
    if backend == "networkd":
        assert not fake.path(record["plan"]["file"].rsplit("/", 1)[0]).exists(), "the guard removes the empty directory"
    clean(fake)


# measured live (Proxmox VE 9.3.1 on Debian 13.8, ifupdown2 3.3.0-1+pmx14): the installer writes "bridge-fd 0" for
# vmbr0 and ifreload -a -s exits 1 with this warning alone; ifupdown2 reports an invalid value of an attribute as a
# warning too (ifup -a -s -i on a copy with address 192.0.2.300/24); an error of the parser (a copy with an unsupported
# address method) is a line "error: FILE: lineN: ..." beside the warnings, exit status 1 as well
PVE_SYNTAX_WARNING = 'warning: vmbr0: bridge-fd: value of out range "0": valid attribute range: 2-255\n'
NEW_WARNING = ('warning: eth1: address: invalid value "192.0.2.300/24": valid attribute value: '
               'IPv4/IPv6 address with prefixlen\n')
NEW_ERROR = "error: /etc/network/interfaces.d/netops: line3: iface eth1: unsupported address method 'bogusmethod'\n"


@pytest.mark.parametrize("native", ["ifupdown2"], indirect=True)
def test_ifupdown2_baseline_syntax_warnings_pass_and_are_journaled(native):
    # live (round 1): the warning of the default Proxmox VE stopped the write (linux_reload_failed) and the return of
    # the safeguard as well (revert-failed, device blocked); the warnings the check reported before the change pass,
    # bound to the plan, and are journaled
    runtime, fake, _backend = native
    fake.update(syntax_rc=1, syntax_err=PVE_SYNTAX_WARNING)
    record = approved(runtime, request("ip-address", "create", ADDRESS))
    assert record["result"] == "confirmed", record.get("reason_codes")
    assert record["plan"]["reload"][0] == linux_network.ifupdown_syntax([PVE_SYNTAX_WARNING.strip()])
    assert record["plan"]["restore_reload"][0] == record["plan"]["reload"][0]
    assert any(PVE_SYNTAX_WARNING.strip() in check for check in record["plan"]["prechecks"])
    warnings = [step["detail"] for step in record["steps"] if step["step"] == "linux_reload_warnings"]
    assert warnings == [PVE_SYNTAX_WARNING.strip()]
    assert record["linux_transaction"]["warnings"] == [PVE_SYNTAX_WARNING.strip()]
    preview = execute.preview_undo(runtime, record["change_id"], "Return the address", issue=True,
                                   endpoint_impact=ADDRESS)
    undone = execute.undo(runtime, record["change_id"], "Return the address", expected_plan_sha256=preview["plan_sha256"],
                          endpoint_impact=ADDRESS)
    assert undone["result"] == "confirmed", undone.get("reason_codes")
    assert fake.read(record["plan"]["file"]) is None
    clean(fake)


@pytest.mark.parametrize("native", ["ifupdown2"], indirect=True)
def test_ifupdown2_baseline_syntax_warnings_pass_in_the_return_of_the_safeguard(native):
    runtime, fake, _backend = native
    fake.update(syntax_rc=1, syntax_err=PVE_SYNTAX_WARNING, ignore=["192.0.2.20/24"])
    record = approved(runtime, request("ip-address", "create", ADDRESS))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_verification_failed"], record
    assert fake.read(record["plan"]["file"]) is None
    clean(fake)


@pytest.mark.parametrize("native", ["ifupdown2"], indirect=True)
@pytest.mark.parametrize("new", [NEW_WARNING, NEW_ERROR], ids=["new-warning", "error"])
def test_ifupdown2_new_syntax_message_stops_the_write(native, new):
    # a warning the candidate adds (ifupdown2 reports invalid values as warnings) or an error stops the write; the
    # return of the safeguard reloads the configuration before the change, whose baseline warning passes
    runtime, fake, _backend = native
    fake.update(syntax_rc=1, syntax_err=PVE_SYNTAX_WARNING, syntax_new=new)
    record = approved(runtime, request("ip-address", "create", ADDRESS))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_reload_failed"], record
    assert "linux_reload_warnings" not in [step["step"] for step in record["steps"]]
    assert fake.read(record["plan"]["file"]) is None
    assert "192.0.2.20" not in addresses(fake)
    clean(fake)


@pytest.mark.parametrize("native", ["ifupdown2"], indirect=True)
def test_ifupdown2_syntax_baseline_is_part_of_the_plan(native):
    # a warning that appears after the preview changes the plan: the apply is refused before any write
    runtime, fake, _backend = native
    item = request("ip-address", "create", ADDRESS)
    preview = execute.preview(runtime, DEVICE, item)
    assert preview["result"] == "ready"
    assert preview["plan"]["reload"][0] == linux_network.ifupdown_syntax()
    fake.update(syntax_rc=1, syntax_err=PVE_SYNTAX_WARNING)
    with pytest.raises(Rejected) as exc:
        execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    assert exc.value.reason_codes == ["plan_changed"]
    assert not device_writes(fake)


@pytest.mark.parametrize("native", ["ifupdown2"], indirect=True)
def test_ifupdown2_syntax_error_before_the_change_refuses_the_preview(native):
    runtime, fake, _backend = native
    fake.update(syntax_rc=1, syntax_err=NEW_ERROR + PVE_SYNTAX_WARNING)
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request("ip-address", "create", ADDRESS))
    assert exc.value.reason_codes == ["linux_ifupdown_invalid"]
    assert not device_writes(fake)


@pytest.mark.parametrize("boot", [False, True])
def test_native_guard_recovers_interrupted_vlan(native, tmp_path, boot):
    runtime, fake, backend = native
    item = request("vlan", "create", VLAN)
    preview = execute.preview(runtime, DEVICE, item)
    fake.kill_after = r"netops-write [0-9a-f]+"
    with pytest.raises(Killed):
        execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    assert fake.read(preview["plan"]["file"]) is not None
    assert all(fake.read(path) is not None for path in preview["plan"].get("extra_files", {}))
    if boot:
        fake.reboot()
        fake.advance(runtime.config.devices[DEVICE].safeguard_seconds - 1)
        assert fake.guard_units()
        fake.advance(1)
        assert fake.guard_units() == []
    restored, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    assert restored["result"] == "reverted", restored.get("reason_codes")
    assert fake.state["restarts"][-1] == backend
    assert fake.read(preview["plan"]["file"]) is None
    assert all(fake.read(path) is None for path in preview["plan"].get("extra_files", {}))
    clean(fake)


def test_native_mixed_owner_refused(native):
    runtime, fake, backend = native
    if backend == "networkd":
        fake.path("/etc/network/interfaces").write_text("iface eth1 inet manual\n")
    else:
        fake.update(services={**fake.state["services"], "systemd-networkd": "active"},
                    networkd_override={"eth1": {"Name": "eth1", "AdministrativeState": "configured",
                                               "NetworkFile": "/etc/systemd/network/20_eth1.network"}})
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request("ip-address", "create", ADDRESS))
    # networkd that runs beside ifupdown2 is another network manager than the enrolled one
    assert exc.value.reason_codes == ["linux_mixed_ownership" if backend == "networkd" else "enrollment_required"]
    assert not device_writes(fake)


@pytest.mark.parametrize(("item", "code"), [
    (request("ip-address", "create", "eth0:203.0.113.20/24"), "linux_management_interface"),
    (request("static-route", "create", "0.0.0.0/0", VIA), "linux_default_route"),
    (request("static-route", "create", "203.0.113.0/24", VIA), "linux_management_path"),
])
def test_native_management_protection(native, item, code):
    runtime, fake, _ = native
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, item)
    assert exc.value.reason_codes == [code]
    assert not device_writes(fake)


def test_native_missing_socket_refused(native):
    runtime, fake, _ = native
    from fake_linux import CHECK_CLIENT
    fake.update(missing_sockets=[CHECK_CLIENT])
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request("ip-address", "create", ADDRESS))
    assert exc.value.reason_codes == ["linux_management_unknown"]
    assert not device_writes(fake)


@pytest.mark.parametrize("native", ["networkd"], indirect=True)
@pytest.mark.parametrize("corrupt", ["environment", "socket"])
def test_malformed_native_ssh_endpoints_refuse_a_plan(native, monkeypatch, corrupt):
    runtime, fake, _ = native

    def malformed_reply(address, port, login, credential, host_key_line, query, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if query == linux_network_io.SESSION_SOCKETS:
            environment, sockets = result.stdout.split(b"\n", 1)
            if corrupt == "environment":
                environment = b"?" + environment[environment.index(b" "):]
            else:
                counters, server, client = sockets.rsplit(None, 2)
                sockets = b" ".join((counters, b"?:" + server.rsplit(b":", 1)[1], client)) + b"\n"
            result.stdout = environment + b"\n" + sockets
        return result

    monkeypatch.setattr(access.ssh, "run_command", malformed_reply)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", ADDRESS))
    assert refused.value.reason_codes == ["linux_management_unknown"]
    assert not device_writes(fake)


@pytest.mark.parametrize("native", ["ifupdown2"], indirect=True)
def test_unparseable_corosync_peer_address_refuses_a_plan(native, monkeypatch):
    from types import SimpleNamespace

    runtime, fake, _ = native
    fake.update(corosync="ring0_addr: cluster-peer.example.invalid\n")

    def malformed_lookup(address, port, login, credential, host_key_line, query, **options):
        if query == "getent ahosts -- cluster-peer.example.invalid":
            return SimpleNamespace(rc=0, stdout=b"not-an-address STREAM cluster-peer.example.invalid\n", stderr=b"")
        return fake.run_command(address, port, login, credential, host_key_line, query, **options)

    monkeypatch.setattr(access.ssh, "run_command", malformed_lookup)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", ADDRESS))
    assert refused.value.reason_codes == ["linux_pve_protection"]
    assert not device_writes(fake)


def test_native_undo_refuses_foreign_drop_in(native):
    runtime, fake, _ = native
    original = approved(runtime, request("ip-address", "create", ADDRESS))
    assert original["result"] == "confirmed"
    path = fake.path(original["plan"]["file"])
    path.write_bytes(path.read_bytes() + b"# edited elsewhere\n")
    fake.log.clear()
    with pytest.raises(Rejected) as exc:
        execute.preview_undo(runtime, original["change_id"], "Undo", endpoint_impact=ADDRESS)
    assert exc.value.reason_codes == ["linux_dropin_foreign"]
    assert not device_writes(fake)


@pytest.mark.parametrize("native", ["ifupdown2"], indirect=True)
def test_invalid_metadata_in_the_owned_native_drop_in_refuses_a_plan(native, monkeypatch):
    from base64 import b64encode

    runtime, fake, _ = native
    suffix = " netops-read " + linux_network_files.INTERFACES_FILE

    def malformed_contents(address, port, login, credential, host_key_line, query, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if query.endswith(suffix):
            result.rc = 0
            result.stdout = b64encode(("# NetOps Admin\n" + linux_network_files.METADATA + "{\n").encode())
        return result

    monkeypatch.setattr(access.ssh, "run_command", malformed_contents)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", ADDRESS))
    assert refused.value.reason_codes == ["linux_dropin_foreign"]
    assert not device_writes(fake)


@pytest.mark.parametrize("native", ["networkd"], indirect=True)
def test_native_doctor_reports_the_support_when_service_states_are_incomplete(native, monkeypatch):
    runtime, fake, _ = native

    def incomplete_services(address, port, login, credential, host_key_line, query, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if query == lx_reads.SERVICES:
            result.stdout = b"systemd-networkd=active\n"
        return result

    monkeypatch.setattr(access.ssh, "run_command", incomplete_services)
    report = readiness.doctor(runtime, DEVICE)

    assert report["firmware"] == "debian 13.7"
    assert "ntp-server:create" in report["operations"]["unsupported"]
    assert report["firmware_support"]["ip-address"]["status"] == "tested"
    assert not device_writes(fake)


@pytest.mark.parametrize(("scenario", "code"), [
    ("source", "linux_ifupdown_source"), ("ignored-directory", "linux_ifupdown_source"),
    ("corosync", "linux_management_interface"),
    ("running check", "linux_read_failed"),
])
def test_pve_refuses_ifupdown_or_cluster_risk(tmp_path, scenario, code, monkeypatch):
    fake = FakeLinux(tmp_path / "device")
    fake.install(monkeypatch)
    fake.native("ifupdown2")
    runtime = make_runtime(tmp_path, fake)
    assert enrollment.run(runtime, DEVICE, None)["self_test"] == "reverted"
    if scenario == "source":
        path = fake.path("/etc/network/interfaces")
        path.write_text(path.read_text().replace("source ", "# source "))
    elif scenario == "ignored-directory":
        path = fake.path("/etc/network/interfaces")
        path.write_text(path.read_text().replace("source /etc/network/interfaces.d/*",
                                                 "source-directory /etc/network/interfaces.d"))
    elif scenario == "corosync":
        fake.update(corosync="ring0_addr: 192.0.2.10\n")
    else:
        fake.update(ifquery_rc=1)
    fake.log.clear()
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request("ip-address", "create", ADDRESS))
    assert exc.value.reason_codes == [code]
    assert not device_writes(fake)


def test_pending_write_does_not_run_after_guard_fires(native):
    runtime, fake, _ = native
    fake.hooks.append(("netops-write", lambda: fake.advance(200)))
    result = approved(runtime, request("vlan", "create", VLAN))
    assert result["result"] == "rejected", result.get("reason_codes")
    assert result["reason_codes"] == ["linux_guard_expired"]
    assert fake.read(result["plan"]["file"]) is None
    assert all(fake.read(path) is None for path in result["plan"].get("extra_files", {}))
    clean(fake)


def test_pve_bridge_port_is_protected(tmp_path, monkeypatch):
    fake = FakeLinux(tmp_path / "device")
    fake.install(monkeypatch)
    fake.native("ifupdown2")
    path = fake.path("/etc/network/interfaces")
    path.write_text(path.read_text() + "auto vmbr0\niface vmbr0 inet manual\n  bridge-ports eth1\n")
    fake.update(extra_ifquery=[{"name": "vmbr0", "auto": True, "addr_method": "manual",
                               "config": {"bridge-ports": "eth1"}}])
    runtime = make_runtime(tmp_path, fake)
    assert enrollment.run(runtime, DEVICE, None)["self_test"] == "reverted"
    fake.log.clear()
    with pytest.raises(Rejected) as exc:
        execute.preview(runtime, DEVICE, request("vlan", "create", VLAN))
    assert exc.value.reason_codes == ["linux_management_interface"]
    assert not device_writes(fake)


def test_native_edit_of_other_files_after_the_plan_is_not_reloaded(native):
    # the native families: networkctl reload and ifreload read other files too; the write step
    # checks their digest under the safeguard lock and writes nothing after an edit made since the plan
    runtime, fake, backend = native
    item = request("ip-address", "create", ADDRESS)
    preview = execute.preview(runtime, DEVICE, item)
    assert len(preview["plan"]["other_files_sha256"]) == 64
    target = ("/etc/systemd/network/30-extra.network" if backend == "networkd"
              else "/etc/network/interfaces.d/extra")
    fake.hooks.append(("netops-write", lambda: fake.path(target).write_text("# administrator edit\n")))
    reloads = len(fake.state["restarts"])
    record = execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "rejected" and record["reason_codes"] == ["plan_changed"], record
    assert fake.read(preview["plan"]["file"]) is None
    assert len(fake.state["restarts"]) == reloads, "the family was not reloaded"
    clean(fake)


@pytest.mark.parametrize("native", ["networkd"], indirect=True)
def test_networkd_vlan_another_netdev_defines_is_not_deleted(native):
    # networkd: a foreign .netdev file defines the NetOps VLAN as well; the write step never
    # deletes that link, the delete fails as a reload and the safeguard returns the NetOps files
    runtime, fake, _backend = native
    created = approved(runtime, request("vlan", "create", VLAN))
    assert created["result"] == "confirmed", created.get("reason_codes")
    fake.path("/etc/systemd/network/40-site.netdev").write_text(
        "[NetDev]\nName=%s\nKind=vlan\n\n[VLAN]\nId=42\n" % VLAN)
    # the administrator loaded it (an unloaded file is refused before the plan, see below)
    fake.linux_command("sudo -n networkctl reload")
    preview = execute.preview_undo(runtime, created["change_id"], "Return the VLAN", issue=True, endpoint_impact=VLAN)
    undone = execute.undo(runtime, created["change_id"], "Return the VLAN", expected_plan_sha256=preview["plan_sha256"],
                          endpoint_impact=VLAN)
    assert undone["result"] == "reverted" and undone["reason_codes"] == ["linux_reload_failed"], undone
    assert VLAN in fake.kernel_links()
    assert all(fake.read(path) is not None for path in created["plan"]["extra_files"])
    clean(fake)


@pytest.mark.parametrize("native", ["networkd"], indirect=True)
def test_networkd_edits_that_are_not_loaded_refuse_the_plan(native):
    # family finding 2: networkctl reload activates every changed .network/.netdev file and drop-in; a foreign edit of
    # the management interface's file that networkd has not loaded yet would take effect with the change and survive
    # its return, so the plan is refused (like linux_netplan_pending) until it is loaded or reverted
    runtime, fake, _backend = native
    item = request("ip-address", "create", ADDRESS)
    assert execute.preview(runtime, DEVICE, item)["result"] == "ready"
    fake.path("/etc/systemd/network/20_eth0.network").write_text("[Match]\nName=eth0\n[Network]\nMTUBytes=9000\n")
    dropin = fake.path("/etc/systemd/network/20_eth2.network.d/10-site.conf")
    dropin.parent.mkdir()
    dropin.write_text("[Network]\nDNS=192.0.2.53\n")
    fake.log.clear()
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, item)
    assert refused.value.reason_codes == ["linux_networkd_pending"]
    assert refused.value.reasons == [
        "the systemd-networkd files have changes that are not loaded (/etc/systemd/network/20_eth0.network changed; "
        "/etc/systemd/network/20_eth2.network.d/10-site.conf changed); "
        'load them with "networkctl reload" (systemd before 253: restart systemd-networkd) or revert them first']
    assert "9000" not in refused.value.reasons[0] and not device_writes(fake)
    fake.linux_command("sudo -n networkctl reload")
    record = approved(runtime, item)
    assert record["result"] == "confirmed", record.get("reason_codes")
    # NetOps' own files changed with its own reload: the undo is not refused by them
    preview = execute.preview_undo(runtime, record["change_id"], "return it", issue=True, endpoint_impact=ADDRESS)
    assert execute.undo(runtime, record["change_id"], "return it", preview["plan_sha256"],
                        endpoint_impact=ADDRESS)["result"] == "confirmed"
    clean(fake)


@pytest.mark.parametrize("native", ["networkd"], indirect=True)
def test_networkd_file_in_use_that_was_removed_refuses_the_plan(native):
    # a file networkd loaded for a link (NetworkFile, NetworkFileDropins) that is gone: a reload would unconfigure it
    runtime, fake, _backend = native
    fake.update(networkd_override={"eth2": {"Name": "eth2", "Index": 4, "AdministrativeState": "configured",
                                            "NetworkFile": "/etc/systemd/network/20_eth2.network",
                                            "NetworkFileDropins": ["/etc/systemd/network/20_eth2.network.d/9.conf"]}})
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", ADDRESS))
    assert refused.value.reason_codes == ["linux_networkd_pending"]
    assert "/etc/systemd/network/20_eth2.network.d/9.conf removed" in refused.value.reasons[0]
    assert "20_eth2.network removed" not in refused.value.reasons[0]


@pytest.mark.parametrize("native", ["networkd"], indirect=True)
def test_networkd_edit_returned_with_its_older_modification_time_is_still_pending(native):
    # measured live (Debian 13.7): a foreign edit loaded with networkctl reload and then returned with cp -p of the
    # older copy keeps the old modification time, so a check of the modification time took the unloaded return for
    # loaded; networkd still ran the edit and the next global reload would activate the return with the change.
    # The status change time (ctime) cannot be set back.
    runtime, fake, _backend = native
    item = request("ip-address", "create", ADDRESS)
    target = fake.path("/etc/systemd/network/20_eth0.network")
    original = target.read_text()
    old = target.stat()
    target.write_text(original + "[Link]\nRequiredForOnline=no\n")
    fake.linux_command("sudo -n networkctl reload")
    assert execute.preview(runtime, DEVICE, item)["result"] == "ready"
    time.sleep(0.05)  # file times come from the kernel's coarse clock, the fake's load time from time.time()
    target.write_text(original)
    os.utime(target, ns=(old.st_atime_ns, old.st_mtime_ns))
    assert target.stat().st_mtime_ns == old.st_mtime_ns
    fake.log.clear()
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, item)
    assert refused.value.reason_codes == ["linux_networkd_pending"]
    assert "/etc/systemd/network/20_eth0.network changed" in refused.value.reasons[0]
    assert not device_writes(fake)
    fake.linux_command("sudo -n networkctl reload")
    assert execute.preview(runtime, DEVICE, item)["result"] == "ready"


def test_networkd_files_read_of_a_returned_copy_measured_live_is_pending():
    # captured on Debian 13.7: the file read after cp -p of an older copy without a reload; the file's ctime is after
    # the load time while its modification time (1796364079.514407) is before it
    class Shell:
        def run(self, command):
            assert "stat -c %.6Z" in command and "%.6Y" not in command
            return 0, (FIXTURES / "networkd-files-ctime-restored-copy").read_text(), ""

    rows = {"ens18": {"NetworkFile": "/etc/systemd/network/10-mgmt.network", "NetworkFileDropins": []},
            "dport0": {"NetworkFile": "/etc/systemd/network/20-dport0.network", "NetworkFileDropins": []}}
    assert linux_network_io.networkd_pending(Shell(), rows) == ["/etc/systemd/network/20-dport0.network changed"]


def test_networkd_files_read_parses_the_load_time_and_the_files():
    class Shell:
        def __init__(self, out):
            self.out = out

        def run(self, command):
            assert "StateChangeTimestamp" in command and "stat -c %.6Z" in command
            return 0, self.out, ""

    rows = {"eth1": {"NetworkFile": "/lib/systemd/network/80-x.network", "NetworkFileDropins": []}}
    out = ("t 1796337600500000\n1796337600.400000 /usr/lib/systemd/network/80-x.network\n"
           "1796337600.600000 /etc/systemd/network/99-default.link\n"
           "1796337600.600001 /etc/systemd/network/30-new.netdev\n"
           "1796337601.000000 /etc/systemd/network/50-netops-eth1.42.network\n")
    assert linux_network_io.networkd_pending(Shell(out), rows) == ["/etc/systemd/network/30-new.netdev changed"]
    with pytest.raises(Rejected) as refused:
        linux_network_io.networkd_pending(Shell("t 0\n"), rows)
    assert refused.value.reason_codes == ["linux_read_incomplete"]
