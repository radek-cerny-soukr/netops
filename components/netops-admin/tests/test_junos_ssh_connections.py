"""Count new SSH transports for Admin operations using the existing device fixtures."""
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
import socket
import subprocess
from types import SimpleNamespace

import pytest

from conftest import watch_export_status  # noqa: F401 (fixture)
from enrollment_helpers import certify
from fake_eos import FakeEos
from fake_fortios import FakeFortiOS
from fake_ios import FakeIos
from fake_junos import FakeJunos
from fortinet_ssh_fixture import BLOB, PUBLIC_KEY
from legacy_cycle import legacy_cycle  # noqa: F401 (fixture)
from netops_admin import access, eos_cycle, exec_junos, execute, ios_cycle, junos, junos_cycle
from netops_core import hostkey, session, ssh
from netops_core.vault import Credential
from test_cisco_routing_profiles import RoutingIos, request as routing_request
from test_eos import make_runtime as eos_runtime, request as eos_request
from test_execute import request as fortios_request
from test_fortios_tables_registry import runtime_for, ssh_sessions  # noqa: F401 (fixture)
from test_ios import make_runtime as ios_runtime, request as ios_request
from test_ios_ios_system_services import ServiceIos, save_request as ios_save_request
from test_ios_xe_port_maintenance import PORT as IOS_PORT, Switch as IosSwitch, bounce as ios_bounce
from test_junos import NAME, make_runtime as junos_runtime, request as junos_request
from test_eos_eos_port_maintenance import PORT, bounce, poe_cycle
from test_eos_eos_system_services import ServiceDevice, save_request
from test_junos_admin_profiles import Cluster, Switch
from test_junos_junos_port_maintenance import cycle_request as junos_cycle_request
from test_junos_junos_targeted_clear import CLEARED, NEVER, PORT as JUNOS_PORT, device_for, request as clear_request


class Transport:
    def __init__(self, monkeypatch, device):
        self.device = device
        self.events = []
        self.channels = []
        self.failure = b""
        self.fail_query = lambda _command: b""
        self.refuse_channel = False
        self.sockets = set()
        self.dead = set()
        self.writes = []
        self.written_commands = []
        self.master_options = []
        self.real_shell = session.Session
        self.lose_before_shell = False
        monkeypatch.setattr(ssh, "_capped_runner", lambda *_args, **_kwargs: self.run)
        monkeypatch.setattr(ssh, "_run_capped", self.control)
        monkeypatch.setattr(session, "Session", self.shell)
        monkeypatch.setattr(hostkey, "scan", self.scan)
        self.credentials = {"rw": Credential("rw", "password", "fixture", device.credential.login),
                            "ro": Credential("ro", "password", "fixture", "netops-ro")}
        monkeypatch.setattr(access.vault, "load", lambda *_a, **_kw: SimpleNamespace(
            credential=self.credentials.__getitem__))

    def scan(self, address, port, *_args, **_kwargs):
        self.events.append("host-key-probe")
        return hostkey.pinned_line(address, port, hostkey.fingerprint_of(BLOB), PUBLIC_KEY)

    def connect(self, login, options, *, failed=False):
        self.channels.append(login)
        if "-S" in options:
            path = Path(options[options.index("-S") + 1])
            if "ControlMaster=yes" not in options:
                assert path.is_socket() and "ProxyCommand=/bin/false" in options
                return
            self.master_options.append(options)
            if not failed:
                with socket.socket(socket.AF_UNIX) as control:
                    control.bind(str(path))
                self.sockets.add(path)
        self.events.append(login)

    def control(self, args, *_args, **_kwargs):
        path = Path(args[args.index("-S") + 1])
        command = args[args.index("-O") + 1]
        if command == "exit":
            path.unlink()
            self.sockets.remove(path)
        else:
            assert command == "check"
        return subprocess.CompletedProcess(args, int(path in self.dead), b"", b"")

    def run(self, args, **_kwargs):
        login = args[args.index("-p") + 2].split("@", 1)[0]
        failure = self.failure or self.fail_query(args[-1])
        self.connect(login, args, failed=bool(failure))
        if self.refuse_channel and "-S" in args and "ControlMaster=yes" not in args:
            self.refuse_channel = False
            Path(args[args.index("-E") + 1]).write_text(
                "mux_client_request_session: session request failed: Session open refused by peer\n")
            return subprocess.CompletedProcess(args, 255, b"", b"")
        if failure:
            if "-E" in args:
                Path(args[args.index("-E") + 1]).write_bytes(failure)
                return subprocess.CompletedProcess(args, 255, b"", b"")
            return subprocess.CompletedProcess(args, 255, b"", failure)
        checked = login == self.credentials["ro"].login
        status_query = getattr(self.device, "check_query_status" if checked else "query_status", None)
        if checked and isinstance(self.device, RoutingIos) and not args[-1].startswith("show ip bgp neighbors "):
            status_query = None
        if args[-1].startswith("request chassis cluster failover "):
            rc, text = self.device.query_status(args[-1])
            self.writes.append(len(self.events))
        elif status_query and not isinstance(self.device, Cluster):
            rc, text = status_query(args[-1])
        else:
            reader = self.device.check_query if checked else self.device.query
            rc, text = 0, reader(args[-1])
        return subprocess.CompletedProcess(args, rc, text.encode(), b"")

    @contextmanager
    def shell(self, address, port, _login, credential, key, *, legacy_ssh, timeout_seconds, session=None):
        if session is not None and self.lose_before_shell:
            session.socket.unlink()
            with self.real_shell(address, port, _login, credential, key, legacy_ssh=legacy_ssh,
                                 timeout_seconds=timeout_seconds, session=session) as terminal:
                yield terminal
            return
        options = session.options(address, port, credential.login, key, legacy_ssh, credential) if session else []
        self.connect(credential.login, options)
        yield

    def apply(self, target, lines, spec):
        with target._session():
            for field in ("line_guard", "line_sent", "line_answered"):
                setattr(self.device, field, getattr(target, field))
            accepted = self.device.apply(lines, spec)
            self.writes.append(len(self.events))
            self.written_commands.append(lines)
            return accepted

    def count(self):
        assert not any(path.exists() for path in self.sockets)
        events, channels = self.events[:], self.channels[:]
        self.events.clear()
        self.channels.clear()
        return len(events), len(channels), events.count("host-key-probe")


def wire(tmp_path, monkeypatch, platform, device=None, *, seconds=180, **device_fields):
    if platform == "junos":
        device = device or Switch()
        runtime, name = junos_runtime(tmp_path, device, simulate_unmeasured_profiles=True), NAME
        item = junos_request(table="storm-control-port", key="ge-0/0/6", changes={"profile": "sample-storm"})
    elif platform == "ios":
        device = device or FakeIos("iosv")
        runtime, name = ios_runtime(tmp_path, device, seconds=seconds, simulate_unmeasured_profiles=True), "lab-ios"
        item = ios_request(device)
    else:
        device = device or FakeEos()
        runtime, name = eos_runtime(tmp_path, device, simulate_unmeasured_profiles=True), "lab-ceos"
        item = eos_request()
    runtime.config.devices[name] = replace(runtime.config.devices[name], host_key_fingerprint=hostkey.fingerprint_of(BLOB),
                                           host_key=PUBLIC_KEY, **device_fields)
    certify(runtime, device, name)
    transport = Transport(monkeypatch, device)

    class FixtureAccess(access.DeviceAccess):
        @property
        def last_answers(self):
            return getattr(device, "last_answers", ())

        def apply(self, lines, spec):
            return transport.apply(self, lines, spec)

    runtime.access_factory = FixtureAccess
    return runtime, name, item, transport


def series(runtime, name, item, count):
    result = {}
    preview = execute.preview(runtime, name, item)
    assert preview["result"] == "ready", preview
    result["preview"] = count()
    applied = execute.apply(runtime, name, item, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", applied.get("reason")
    result["apply"] = count()
    restored_preview = execute.preview_undo(runtime, applied["change_id"], "restore", issue=True)
    assert restored_preview["result"] == "ready", restored_preview
    result["undo_preview"] = count()
    restored = execute.undo(runtime, applied["change_id"], "restore", restored_preview["plan_sha256"])
    assert restored["result"] == "confirmed", restored.get("reason")
    result["undo"] = count()
    return result


@pytest.mark.parametrize("platform", ["junos", "ios", "eos"])
def test_connections_per_operation(tmp_path, monkeypatch, platform):
    runtime, name, item, transport = wire(tmp_path, monkeypatch, platform)
    before = transport.device.snapshot()
    counts = series(runtime, name, item, transport.count)
    assert transport.device.snapshot() == before
    print(platform, "SSH (new transports, command/shell channels, key probes)", counts)
    if platform == "ios":
        # IOS and IOS XE close the transport after the first exec channel: every read has its own connection
        assert all(channels == new and probes == 0 for new, channels, probes in counts.values())
        return
    assert {operation: new for operation, (new, _, _) in counts.items()} == {
        "preview": 2, "apply": 4, "undo_preview": 2, "undo": 4,
    }
    assert all(channels > new and probes == 0 for new, channels, probes in counts.values())


def test_fortios_connections_per_operation(tmp_path, runtime_for):
    runtime = runtime_for(tmp_path, FakeFortiOS())
    before = runtime.lab.device.snapshot()
    counts = series(runtime, "lab", fortios_request(), lambda: len(ssh_sessions(runtime)))
    assert runtime.lab.device.snapshot() == before
    print("fortios", "SSH (new transports)", counts)
    assert set(counts.values()) == {2}


def test_eos_can_read_when_the_server_refuses_an_extra_channel(tmp_path, monkeypatch):
    runtime, name, item, transport = wire(tmp_path, monkeypatch, "eos")
    transport.refuse_channel = True
    result = execute.preview(runtime, name, item)
    assert result["result"] == "ready", result
    assert not transport.refuse_channel
    assert transport.count()[2] == 0


def test_junos_can_replace_three_lost_masters_without_replaying_commands(tmp_path, monkeypatch):
    runtime, name, _, transport = wire(tmp_path, monkeypatch, "junos")
    target = runtime.access_factory(runtime.config.devices[name])
    with target.operation():
        for loss in range(4):
            previous = set(transport.sockets)
            assert target.query("show version")
            lost, = transport.sockets - previous
            if loss == 0:
                transport.dead.add(lost)  # The socket path survives its master.
            else:
                lost.unlink()
        with pytest.raises(access.AccessError, match="SSH command session closed"):
            target.query("show version")
    assert transport.count() == (4, 4, 0)


def test_fresh_readback_discards_live_connections_and_reopen_state(tmp_path, monkeypatch):
    runtime, name, _, transport = wire(tmp_path, monkeypatch, "eos")
    target = runtime.access_factory(runtime.config.devices[name])
    with target.operation():
        reads = ((target.query, "show privilege"), (target.check_query, "show vlan id 1"))
        for read, command in reads:
            assert read(command)
        previous = set(transport.sockets)
        assert len(target._ssh_reopen) == 2 and all(path.is_socket() for path in previous)
        target.fresh_ssh_readback()
        assert not target._ssh_connections and not target._ssh_reopen
        assert not any(path.exists() for path in previous)
        for read, command in reads:
            assert read(command)
        assert len(transport.sockets) == 2 and previous.isdisjoint(transport.sockets)
    assert transport.count() == (4, 4, 0)


def test_admin_master_has_a_short_idle_limit_and_keepalive(tmp_path, monkeypatch):
    runtime, name, _, transport = wire(tmp_path, monkeypatch, "junos")
    target = runtime.access_factory(runtime.config.devices[name])
    with target.operation():
        target.query("show version")
    options, = transport.master_options
    assert {"ControlPersist=20", "ServerAliveInterval=15", "ServerAliveCountMax=13"} <= set(options)


@pytest.mark.parametrize("platform", ["junos", "eos", "ios"])
def test_query_after_initial_banner_timeout_can_open_a_master(tmp_path, monkeypatch, platform):
    runtime, name, _, transport = wire(tmp_path, monkeypatch, platform)
    target = runtime.access_factory(runtime.config.devices[name])
    with target.operation():
        transport.failure = b"Connection timed out during banner exchange\n"
        with pytest.raises(access.AccessError, match="timed out"):
            target.query("show version")
        transport.failure = b""
        assert target.query("show version")
        assert target.query("show version")
    # IOS opens a connection for every read, the others a new master after the failed one
    assert transport.count() == ((3, 3, 0) if platform == "ios" else (2, 3, 0))


def test_interactive_apply_reports_master_lost_before_spawn(tmp_path, monkeypatch):
    runtime, name, _, transport = wire(tmp_path, monkeypatch, "junos")
    target = access.DeviceAccess(runtime.config.devices[name])
    with target.operation():
        target.query("show version")
        transport.lose_before_shell = True
        spec = exec_junos.prompt_spec(transport.device.hostname)
        with pytest.raises(access.AccessError, match="after 0 lines: SSH command session closed") as error:
            access.DeviceAccess.apply(target, [junos.SCREEN], spec)
        assert error.value.accepted_lines == 0


@pytest.mark.parametrize("case", ["clear", "save", "ios-save", "bgp-refresh", "failover"])
def test_both_accounts_open_fresh_after_the_command(tmp_path, monkeypatch, case):
    if case == "clear":
        fake = device_for("port-counters", JUNOS_PORT, NEVER, CLEARED)
        runtime, name, _, transport = wire(tmp_path, monkeypatch, "junos", fake)
        request = clear_request("port-counters", JUNOS_PORT)
    elif case == "failover":
        runtime, name, _, transport = wire(tmp_path, monkeypatch, "junos", Cluster(), check_address="192.0.2.57")
        request = junos_request(op="failover", table=junos.srx.FAILOVER, key="1", changes={"node": 1},
                                endpoint_impact="1")
    elif case == "ios-save":
        fake = ServiceIos()
        fake.lines[-1:-1] = ["logging host 192.0.2.123"]
        runtime, name, _, transport = wire(tmp_path, monkeypatch, "ios", fake)
        request = ios_save_request(fake)
    elif case == "bgp-refresh":
        runtime, name, _, transport = wire(tmp_path, monkeypatch, "ios", RoutingIos())
        request = routing_request("bgp-neighbor-refresh", "198.51.100.6", {"mode": "soft-in"}, op="clear", impact=True)
    else:
        runtime, name, _, transport = wire(tmp_path, monkeypatch, "eos", ServiceDevice())
        request = save_request()
    before = transport.device.snapshot()
    preview = execute.preview(runtime, name, request)
    assert preview["result"] == "ready", preview
    result = execute.apply(runtime, name, request, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == ("refresh-sent" if case == "bgp-refresh" else "confirmed"), result.get("reason")
    marker, = transport.writes
    logins = [credential.login for credential in transport.credentials.values()]
    if case in ("ios-save", "bgp-refresh"):
        # every IOS read after the command has its own connection (the device closes it after the channel)
        assert set(transport.events[marker:]) == set(logins)
    else:
        assert sorted(transport.events[marker:]) == sorted(logins)
    assert transport.device.snapshot() == before
    if case == "ios-save":
        assert fake.check_privilege == 1 and "show privilege" in fake.check_queries
        assert fake.saved == fake.lines and fake.sent_lines == ["write memory"]
    if case == "bgp-refresh":
        assert result["readback"]["refresh-sent"] == 1
        assert transport.device.clear_commands == ["clear ip bgp 198.51.100.6 soft in"]


@pytest.mark.parametrize("action,make_request", [(eos_cycle.BOUNCE, bounce), (eos_cycle.POE, poe_cycle)])
@pytest.mark.parametrize("cleanup_raises", [False, True])
def test_oneshot_reads_each_phase_through_fresh_connections(tmp_path, monkeypatch, caplog,
                                                            action, make_request, cleanup_raises):
    fake = FakeEos()
    fake.poe_ports[PORT] = "powered"
    runtime, name, _, transport = wire(tmp_path, monkeypatch, "eos", fake)
    request = make_request(endpoint_impact=PORT)
    before = transport.device.snapshot()
    preview = eos_cycle.preview(runtime, name, action, request)
    assert preview["result"] == "ready", preview
    steps_at_reset = []
    if cleanup_raises:
        reset = access.DeviceAccess.fresh_ssh_readback

        def fail_reset(target):
            record, = runtime.store.records()
            steps_at_reset.append(record["steps"][-1]["step"])
            reset(target)
            raise RuntimeError("private cleanup details")

        monkeypatch.setattr(access.DeviceAccess, "fresh_ssh_readback", fail_reset)
    result = eos_cycle.apply(runtime, name, action, request, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed", result.get("reason")
    if cleanup_raises:
        assert steps_at_reset == ["off_sent", "on_sent"]
        assert "SSH readback reset failed (RuntimeError)" in caplog.text
        assert "private cleanup details" not in caplog.text
        record, = runtime.store.records()
        assert record["status"] == "finished" and record["result"] == "confirmed"
    off, on = transport.writes
    assert transport.credentials["ro"].login in transport.events[off:on]
    assert sorted(transport.events[on:]) == sorted(credential.login for credential in transport.credentials.values())
    assert transport.device.snapshot() == before


def test_cleanup_failure_records_result_and_leaves_commit_answer_time_intact(tmp_path, monkeypatch, caplog):
    runtime, name, request, transport = wire(tmp_path, monkeypatch, "junos")
    preview = execute.preview(runtime, name, request)
    assert preview["result"] == "ready", preview
    cleanup_started, answered_at = [], []
    close = ssh._CommandSession.close
    restarted_end = execute._restarted_end

    def fail_cleanup(master, **kwargs):
        close(master, **kwargs)
        if not cleanup_started:
            cleanup_started.append(runtime.monotonic())
            runtime.sleep(5)
            raise OSError("private workspace details")

    def capture_answer(adapter, device, record, requested, sent, answered):
        answered_at.append(answered)
        return restarted_end(adapter, device, record, requested, sent, answered)

    monkeypatch.setattr(ssh._CommandSession, "close", fail_cleanup)
    monkeypatch.setattr(execute, "_restarted_end", capture_answer)
    result = execute.apply(runtime, name, request, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed", result["steps"]
    assert answered_at == cleanup_started
    record, = runtime.store.records()
    assert record["status"] == "finished" and record["result"] == "confirmed"
    assert "SSH connection cleanup failed (OSError)" in caplog.text
    assert "private workspace details" not in caplog.text
    assert transport.count()[0] == 6  # preview and apply, two new accounts after the write


@pytest.mark.parametrize("platform", ["junos", "eos", "ios"])
def test_timed_cycle_reports_refusal_and_reads_rollback_with_fresh_ssh(tmp_path, monkeypatch, legacy_cycle, platform):
    if platform == "junos":
        cycle, fake = junos_cycle, FakeJunos()
        request = junos_cycle_request(cycle.BOUNCE)
        disabled = "set interfaces ge-0/0/9 disable"
        postcheck = exec_junos.QUERY_COMMITS  # the first command on the new write connection
    elif platform == "eos":
        cycle, fake = eos_cycle, FakeEos()
        request = bounce(endpoint_impact=PORT)
        disabled, postcheck = "shutdown", access.EOS_SNAPSHOT
    else:
        cycle, fake = ios_cycle, IosSwitch()
        request = ios_bounce(impact=IOS_PORT)
        disabled, postcheck = "shutdown", access.IOS_SNAPSHOT
        fake.query_override["show vlan brief"] = (
            Path(__file__).parent / "fixtures" / "ios_xe_switchports" / "vlan-brief-before.txt"
        ).read_text()
    runtime, name, _, transport = wire(tmp_path, monkeypatch, platform, fake, seconds=300)
    before = fake.snapshot()
    preview = cycle.preview(runtime, name, cycle.BOUNCE, request)
    assert preview["result"] == "ready", preview
    refusals = []

    def refuse_postcheck(command):
        if command == postcheck and not refusals and any(disabled in lines for lines in transport.written_commands):
            refusals.append(command)
            return b"ssh: connect to host 192.0.2.56 port 22: Connection refused\n"
        return b""

    transport.fail_query = refuse_postcheck
    result = cycle.apply(runtime, name, cycle.BOUNCE, request, expected_plan_sha256=preview["plan_sha256"])
    assert refusals and result["result"] == "reverted", result
    assert result["reason_codes"] == ["ssh_connection_refused"]
    assert fake.snapshot() == before
    if platform != "eos":
        rollback, = (marker for marker, lines in zip(transport.writes, transport.written_commands)
                     if any("-revert" in line or line == "configure revert now" for line in lines))
        assert transport.events[rollback] == transport.credentials["rw"].login


@pytest.mark.parametrize("terminal", [False, True])
def test_only_causal_connection_refusal_sets_the_result_code(tmp_path, monkeypatch, terminal):
    runtime, name, item, transport = wire(tmp_path, monkeypatch, "junos")
    preview = execute.preview(runtime, name, item)
    assert preview["result"] == "ready", preview
    refusals = []
    path = junos.ADMIN_PROFILES[item.table].path(item.key)
    scoped = f"show configuration {path} | display set | no-more"
    prior = transport.device.query(scoped)
    baseline = transport.device.snapshot()

    def fail_query(command):
        if refusals:
            return b""
        if terminal and command == scoped and transport.device.snapshot() != baseline:
            refusals.append(command)
        elif not terminal and command == exec_junos.QUERY_USERS:
            refusals.append(command)
        else:
            return b""
        return b"ssh: connect to host 192.0.2.56 port 22: Connection refused\n"

    transport.fail_query = fail_query
    if not terminal:
        # An ancillary query refuses a fresh connection, then the actual postcheck sees the old state.
        original = access.DeviceAccess.query

        def ancillary(target, command):
            if command == exec_junos.QUERY_USERS:
                return target._query(target.credential, command, address="192.0.2.99")
            return original(target, command)

        monkeypatch.setattr(access.DeviceAccess, "query", ancillary)
        transport.device.fault = lambda command: prior if command == scoped else None
    result = execute.apply(runtime, name, item, expected_plan_sha256=preview["plan_sha256"])
    assert refusals and result["result"] == "reverted", result["steps"]
    assert result["reason"] == ("check identity unavailable" if terminal else "check identity mismatch")
    assert ("ssh_connection_refused" in result.get("reason_codes", [])) is terminal


@pytest.mark.parametrize("diagnostic,code", [
    (b"ssh: connect to host 192.0.2.56 port 22: Connection refused\n", "ssh_connection_refused"),
    (b"kex_exchange_identification: Connection closed by remote host\nConnection closed by 192.0.2.56 port 22\n",
     "ssh_connection_refused"),
    (b"Connection timed out during banner exchange\n", "junos_profile_read_timeout"),
])
def test_connection_refusal_is_distinct_from_timeout(tmp_path, monkeypatch, diagnostic, code):
    runtime, name, item, transport = wire(tmp_path, monkeypatch, "junos")
    transport.failure = diagnostic
    refused = execute.preview(runtime, name, item)
    assert refused["result"] == "rejected" and refused["reason_codes"] == [code]
    assert transport.count() == (1, 1, 0)
    assert not runtime.store.records()


@pytest.mark.parametrize("diagnostic", [None, ""])
def test_fingerprint_only_inventory_classifies_a_refused_probe(tmp_path, monkeypatch, diagnostic):
    runtime, name, item, _ = wire(tmp_path, monkeypatch, "junos")
    runtime.config.devices[name] = replace(runtime.config.devices[name], host_key=None)

    def unavailable(*_args, **_kwargs):
        raise hostkey.HostKeyUnavailable("no host key was offered", diagnostic=diagnostic)

    monkeypatch.setattr(hostkey, "scan", unavailable)
    monkeypatch.setattr(hostkey, "unavailable_said", lambda *_args, **_kwargs: "Connection closed by remote host")
    result = execute.preview(runtime, name, item)
    assert result["result"] == "rejected" and result["reason_codes"] == ["ssh_connection_refused"]


def test_fingerprint_scan_refusal_needs_no_diagnostic_connection(tmp_path, monkeypatch):
    real_scan = hostkey.scan
    runtime, name, item, _ = wire(tmp_path, monkeypatch, "junos")
    runtime.config.devices[name] = replace(runtime.config.devices[name], host_key=None)
    monkeypatch.setattr(hostkey, "scan", real_scan)

    def scan_without_key(args, **_kwargs):
        assert Path(args[0]).name == "ssh-keyscan"
        return subprocess.CompletedProcess(args, 1, b"", b"Connection refused\n")

    monkeypatch.setattr(ssh, "_capped_runner", lambda *_args, **_kwargs: scan_without_key)
    result = execute.preview(runtime, name, item)
    assert result["result"] == "rejected" and result["reason_codes"] == ["ssh_connection_refused"]
