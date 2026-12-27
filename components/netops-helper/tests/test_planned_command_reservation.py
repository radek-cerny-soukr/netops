"""The commands that the proxy reserves for a planned read against the commands that the device gets.

Every step of history_capture and live topology is planned by the real proxy and read by the real engine with a
raised limit, so a missing reservation shows as a number. Only the device session is replaced. Most replies of the
comparison are synthetic: they decide which reads follow, their tables are not under test. The FortiGate `port_vlan`
snapshot replays the captured 60F 7.6.8 output.
"""

from collections import defaultdict
from contextlib import contextmanager
import json
import sys
import time
from threading import Event
from types import SimpleNamespace

import pytest

from conftest import FIXTURE_NAMES, FORTIADC_STATUS, FORTIOS_STATUS, HOST_KEY_BLOB, HOST_KEY_PIN
from history_support import fortigate, FG80F_ANSWERS, history, structured  # noqa: F401 (pytest fixture)
from netops_core import ssh as core_ssh
from netops_core.plugins.ft.identity import dialog as fortinet_dialog
from netops_core.plugins.ft.read import wifi_rest
from netops_core.plugins.xt.identity import fabric_engine_ssh
from netops_core.plugins.xt.read.query_catalog.catalog_fabric_engine import PRIVILEGED_QUERIES
from netops_core.session import SessionError
from netops_helper import engine, sources
from netops_helper.audit import AuditPostOperationError
from netops_helper.auth import TargetAuth
from netops_helper.history import capture, kinds, store
from netops_helper.query_catalog import READ_QUERIES
from netops_helper.query_catalog.model import DEVICE_TYPES
from test_fabric_engine_public import HOST_KEY, PIN, VM, Switch
from test_firewall_routing_r2 import LIVE
from test_fortilink_h7 import bundle
from test_network_overview import device, setup  # noqa: F401 (pytest fixture)
from test_network_overview_eos import enrolled
from test_network_overview_fortinet import MonitorEndpoint
from test_network_overview_linux import FIXTURES

SWITCH_PLATFORMS = ("arista_eos", "cisco_ios", "cisco_nxos", "cisco_xe", "exos", "juniper_junos", "juniper_junos_els",
                    "linux")
VDOM_STATUS = FORTIOS_STATUS.replace("configuration: disable", "configuration: multiple\nCurrent virtual domain: root")
ARP_HEADER = "Address           Age(min)   Hardware Addr      Interface\n"
VLANS = "VLAN Name                             Status    Ports\n1    default                          active    Gi0/1\n"
# What the device answers to every command that is not a proof of its identity or context.
MACS = "v10   00:00:5e:00:53:01   D   -   ge-0/0/1.0   0   0\n"
SERIALS, FORTILINK = bundle("fos80")
SERIAL = SERIALS[1]
REPLIES = {"text": "x\n", "empty": "", "invalid": "% Invalid input detected at '^' marker.\n",
           "denied": "% Permission denied for the role\n", "vlans": VLANS, "macs": MACS,
           "fortilink": None}  # the captured answers of a FortiGate about its FortiSwitch
LIMIT = 200
# One call names at most 16 kinds.
CALLS = (("history_capture", {"kinds": list(kinds.KINDS)[::2]}), ("history_capture", {"kinds": list(kinds.KINDS)[1::2]}),
         ("topology", {"source": "live"}))


class Terminal:
    """One held Fortinet terminal; `admin` is a per-VDOM administrator, whom the device refuses `config vdom`.

    The device disconnects during its reply to the command `lost`; a closed terminal takes no command, as in Core."""

    _closed = False

    def __init__(self, sent, status, reply, admin=False, lost=None):
        self.sent, self.status, self.reply, self.admin, self.lost = sent, status, reply, admin, lost
        self._last_prompt = b"sample # "

    def answer(self, command):
        self.sent.append(command)
        if command == self.lost:
            raise SessionError("the device disconnected", code="disconnected")
        if command == "get system status":
            return self.status
        if command == "config vdom":
            if self.admin:
                return "Unknown action 0\n\nCommand fail. Return code -1\n"
            self._last_prompt = b"sample (vdom) # "
            return ""
        if command == "config global":
            self._last_prompt = b"sample (global) # "
            return ""
        if command == "edit root":
            self._last_prompt = b"sample (root) # "
            return "current vf=root:0\n"
        if command == "end":
            self._last_prompt = b"sample # "
            return ""
        if command == "get system arp" and self.admin:
            return ARP_HEADER
        return self.reply(command)

    def run(self, command, **options):
        return fortinet_dialog.FortinetResult(0, self.answer(command).encode(), "", "", "")

    def send(self, command):
        if self._closed:
            raise SessionError("the session is already closed")
        self.command = command

    def expect(self, prompts, timeout):
        text = self.answer(self.command)
        return 0, f"{self.command}\n{text}".encode() + self._last_prompt

    def close(self):
        self._closed = True


class Unleashed:
    """The Ruckus Unleashed login and its privileged CLI; the login itself is not a command of a read."""

    identity = (FIXTURES / "ruckus_wireless_path/ruckus-show_sysinfo.out").read_text().removeprefix("show sysinfo")

    def __init__(self, sent, reply):
        self.sent, self.reply, self.command = sent, reply, None

    def expect(self, prompts, timeout):
        if self.command is None:
            return 0, b"ruckus>"
        text = self.identity if self.command == "show sysinfo" else self.reply(self.command)
        return 0, f"{self.command}\r\n{text}\r\nruckus# ".encode()

    def send(self, line):
        if self.command is not None or line.startswith("show "):
            self.sent.append(line)
            self.command = line

    def discard(self, seen):
        pass

    def close(self):
        pass


class Fabric(Switch):
    def __init__(self, sent, reply):
        super().__init__(login="reader")
        self.evidence["show cli username reader"] = VM["account_self"]["text"].replace("observer", "reader  ")
        self.commands, self.answer = sent, reply

    def reply(self, command):
        return self.evidence[command] if command in self.evidence else self.answer(command)


@pytest.fixture(autouse=True, scope="module")
def ruckus_transport():
    """Its session class derives from the one that a test here replaces, so it is imported before."""
    from netops_core.plugins.ru.identity import ruckus_zoneflex_ssh
    return ruckus_zoneflex_ssh


def target(platform, vdoms=False):
    """A target with every catalogue query that a read-only account can have and the inventory of its scoped reads."""
    privileged = {"fabric_engine": PRIVILEGED_QUERIES}.get(platform, ())
    queries = tuple(name for name in READ_QUERIES[platform] if name not in privileged)
    if platform in ("fabric_engine", "ruckus_zoneflex"):
        result = enrolled("sample", 10, platform, queries, requests=60, types=DEVICE_TYPES)
        result.update(host_key=HOST_KEY, host_key_fingerprint=PIN)
        return result
    if platform not in ("fortinet", "fortiadc"):
        result = enrolled("sample", 10, platform, queries, requests=60, types=DEVICE_TYPES)
        if platform == "exos":
            result["helper"]["read_inventory"]["vlans"] = ["one", "two"]
        return result
    result = device("sample", 10, enabled=queries, types=DEVICE_TYPES, requests=60)
    name = "fortios" if platform == "fortinet" else platform
    result.update(platform=name, host_key_fingerprint=HOST_KEY_PIN, host_key="ssh-ed25519 " + HOST_KEY_BLOB)
    result["helper"].update(ssh_platform=name, read_inventory={"interfaces": ["port1", "port2"]})
    if platform == "fortinet":
        result["helper"].update(
            fortios_output_standard_verified=True, account_role="admin-bounded", role_boundary="catalogue",
            fortios_rest_credential="monitor", fortios_rest_certificate_sha256="c" * 64,
            read_inventory={"interfaces": ["port1", "port2"], "switches": ["internal"], "managed_switches": [SERIAL],
                            "managed_switch_trunks": ["trunk-1", "trunk-2"],
                            "managed_switch_trunk_bindings": [f"{SERIAL}:trunk-1", f"{SERIAL}:trunk-2"],
                            **({"diagnostic_vdoms": ["root"]} if vdoms else {})})
        result["helper"]["egress"]["tcp_ports"].append(443)
    return result


def steps(setup, tool, arguments):  # noqa: F811
    """The planned steps of one call, with those that the per-target limit leaves out."""
    arguments = {"targets": ["sample"], **arguments}
    request = {"jsonrpc": "2.0", "id": "prepare", "method": "tools/call", "params": {"name": tool, "arguments": arguments}}
    setup.bridge.proxy.rate_history.clear()
    setup.bridge.proxy.triage_history.clear()
    answer = setup.bridge.proxy.request(json.dumps(request).encode())
    assert answer is not None, setup.bridge.proxy.emitted
    planned = json.loads(answer)
    setup.bridge.proxy._clear_pending("prepare")
    row, = planned["params"]["arguments"]["overview_plan"]["rows"]
    if row["context"] is None:
        # The tool has no read at all for this platform, or none of the selected kinds.
        assert row["reason"] == "unsupported_platform", row
        return None, {}, set()
    refused = {step["spec"]["id"] for step in row["steps"] if step["reason"] == "policy_scope"}
    return TargetAuth.decode("sample", row["context"]), {
        step["spec"]["id"]: step["spec"] for step in row["steps"] if step["reason"] != "policy_scope"}, refused


def spent(auth, spec, sent):
    """(commands that the engine counted, commands that the device got) of one step without a tight limit."""
    del sent[:]
    try:
        count = engine.read_planned_step(auth, {**spec, "cost": LIMIT}, Event(), time.monotonic() + 30)["commands"]
    except Exception as error:
        count = getattr(error, "planned_commands", None)
        assert count is not None, repr(error)
    return count, len(sent)


@pytest.mark.parametrize("case", [*SWITCH_PLATFORMS, "fabric_engine", "fortiadc", "fortinet", "fortinet-vdom",
                                  "fortinet-vdom-admin", "ruckus_unleashed", "ruckus_zoneflex"])
def test_no_planned_step_sends_more_than_it_reserves(setup, monkeypatch, case):  # noqa: F811
    platform, _, variant = case.partition("-")
    sent, current = [], {}
    # The pause between the connections of one target is not under test.
    monkeypatch.setattr(engine, "_paced_connection", lambda *args: contextmanager(lambda: (yield))())

    def reply(command):
        text = REPLIES[current["reply"]]
        return FORTILINK.get(command, "x\n") if text is None else text

    if platform == "fabric_engine":
        monkeypatch.setattr(fabric_engine_ssh, "_Terminal", Fabric(sent, reply).terminal)
    elif platform in ("fortinet", "fortiadc"):
        status = FORTIADC_STATUS if platform == "fortiadc" else VDOM_STATUS if variant else FORTIOS_STATUS

        @contextmanager
        def terminal(*args, **options):
            yield Terminal(sent, status, reply, admin=variant == "vdom-admin")

        def get(auth, endpoint, **options):
            sent.append("GET " + endpoint)
            return {"records": [], "unparsed_rows": 0, "content_sha256": "0" * 64}

        monkeypatch.setattr(engine.core_session, "fortinet_session", terminal)
        monkeypatch.setattr(engine, "fortios_wifi_get", get)
    elif platform == "ruckus_unleashed":
        monkeypatch.setattr(engine.core_session, "Session", type("Session", (Unleashed,), {
            "__init__": lambda self, *args, **options: Unleashed.__init__(self, sent, reply)}))
        monkeypatch.setattr(engine, "host_key_line", lambda *args: "test-pinned-key")
    elif platform in SWITCH_PLATFORMS:
        identity = (FIXTURES / "identity" / f"{FIXTURE_NAMES.get(platform, platform)}.txt").read_text()
        version = READ_QUERIES[platform]["version" if platform != "linux" else "kernel"].command

        def run(command, timeout):
            sent.append(command)
            return identity if command == version else reply(command)
        setup.handlers["192.0.2.10"] = run

    setup.configure(target(platform, vdoms=bool(variant)), extra_credentials={
        "monitor": {"kind": "api-token", "value": "synthetic-monitor-material"}} if platform == "fortinet" else {})
    table = []
    for tool, arguments in CALLS:
        auth, planned, refused = steps(setup, tool, arguments)
        most = defaultdict(int)
        for name, spec in planned.items():
            for current["reply"] in REPLIES:
                counted, device_got = spent(auth, spec, sent)
                assert counted == device_got, (name, current["reply"], counted, sent)
                most[name] = max(most[name], counted)
        table += [(case, tool, name, planned[name]["cost"], count) for name, count in most.items()]
        table += [(case, tool, name, "policy_scope", 0) for name in sorted(refused)]
    for row in table:
        print("RESERVATION", *row)
    assert table or platform == "ruckus_zoneflex", "no step was planned"
    assert [row for row in table if row[3] != "policy_scope" and row[3] < row[4]] == []
    if platform == "fabric_engine":
        # Every read is the same session, so the reservation is exact and the version read is not added to it.
        assert {row[3:] for row in table} == {(7, 7)}


# ---- FortiGate port_vlan: the local switch read adds `get system interface`

SWITCH, INTERFACES = LIVE["60f"]["virtual-switch"], LIVE["60f"]["switch-interfaces"]
MEMBERS = [f"internal{index}" for index in range(1, 6)]
PLAIN = ["get system status", "show system virtual-switch", "get system status", "get system interface"]
CONTEXT = ["get system status", "config vdom", "edit root", "show system virtual-switch", "end",
           "get system status", "config vdom", "edit root", "get system interface", "end"]


@pytest.fixture
def firewall(history, monkeypatch):  # noqa: F811
    """A FortiGate with a hardware switch, in the VDOM mode that `enroll` selects."""
    sent = []
    answers = {"show system virtual-switch": SWITCH, "get system interface": INTERFACES,
               "get system arp": FG80F_ANSWERS["get system arp"]}
    mode = {}

    @contextmanager
    def terminal(*args, **options):
        yield Terminal(sent, mode["status"], answers.__getitem__, lost=mode.get("lost"))

    monkeypatch.setattr(engine.core_session, "fortinet_session", terminal)

    def enroll(vdoms=None, **options):
        mode["status"] = VDOM_STATUS if vdoms else FORTIOS_STATUS
        history.configure(fortigate("gate", 21, enabled=("system_status", "local_switch_vlans", "arp_table"), vdoms=vdoms, **options))

    history.enroll, history.sent, history.answers, history.mode = enroll, sent, answers, mode
    return history


def captured(firewall, kind="port_vlan"):
    del firewall.sent[:]
    result = structured(firewall.call("history_capture", {
        "targets": ["gate"], "kinds": [kind], "managed_switches": []}))
    device, = result["devices"]
    unit, = device["units"]
    read, = unit["reads"]
    return result["status"], unit, read


def test_fortigate_port_vlan_is_a_complete_snapshot(firewall):
    firewall.enroll()
    status, unit, read = captured(firewall)
    assert (status, unit["status"], unit["row_count"]) == ("complete", "ok", len(MEMBERS)), unit
    assert firewall.sent == PLAIN
    assert (read["commands"], read["sessions"]) == (len(PLAIN), 1)


def test_fortigate_port_vlan_with_vdoms_ends_with_the_ownership_refusal(firewall):
    """The whole read fits its reservation; its rows name no VDOM, so the ownership rule withholds them."""
    firewall.enroll(["root"])
    status, unit, read = captured(firewall)
    assert (status, unit["reason"], unit["row_count"]) == ("partial", "vdom_membership_unverified", 0), unit
    assert firewall.sent == CONTEXT
    assert (read["commands"], read["sessions"]) == (len(CONTEXT), 1)


def test_history_changes_compares_two_fortigate_port_vlan_snapshots(firewall):
    firewall.enroll()
    start = firewall.clock.now
    # Derived: the switch of the capture gets VLAN 20 before the third snapshot.
    for text in (SWITCH, SWITCH, SWITCH.replace('set physical-switch "sw0"', 'set physical-switch "sw0"\n        set vlan 20')):
        firewall.answers["show system virtual-switch"] = text
        assert captured(firewall)[0] == "complete"
        firewall.clock.advance(600)

    def report(until):
        return structured(firewall.call("history_changes", {
            "targets": ["gate"], "kinds": ["port_vlan"], "since": store.utc_text(start), "until": store.utc_text(until)}))

    same = report(start + 900)
    assert same["changes"] == []
    # The enrolled FortiSwitch has no enabled port_vlan read.
    assert [item for item in same["unknown"] if item.get("managed_switch") is None] == []
    coverage, = [item for item in same["coverage"] if item.get("managed_switch") is None]
    assert coverage["state"] == "unchanged"
    changed = report(start + 1500)
    assert [(item["key"], item["before"]["access_vlan"], item["after"]["access_vlan"]) for item in changed["changes"]] == [
        ({"port": port}, None, 20) for port in MEMBERS]


# ---- what a refused step reports

def test_a_missing_required_source_reports_the_commands_and_the_session(firewall, monkeypatch):
    firewall.enroll()
    check = engine._check_planned_source
    # Simulate a reader that sends the identity read and leaves no evidence of it.
    monkeypatch.setattr(engine, "_check_planned_source", lambda platform, query, *args, **options: (
        None if query == "system_status" else check(platform, query, *args, **options)))
    status, unit, read = captured(firewall, "arp4")
    assert (status, unit["reason"]) == ("partial", "policy_scope")
    assert firewall.sent == ["get system status", "get system arp"]
    assert (read["commands"], read["sessions"]) == (2, 1)


def test_a_spent_reservation_reports_the_commands_and_the_session(firewall, monkeypatch):
    firewall.enroll()
    commands = sources.commands
    # Simulate an underestimated cost: the last command must not leave.
    monkeypatch.setattr(sources, "commands", lambda item, inventory:
                        0 if item["query"] == "system_status" else commands(item, inventory))
    _, unit, read = captured(firewall, "arp4")
    assert unit["reason"] == "source_limit" and firewall.sent == ["get system status"]
    assert (read["commands"], read["sessions"]) == (1, 1)


def test_a_lost_vdom_session_reports_no_end(firewall):
    """The closed session takes no `end`, so the leave of the VDOM context sends and counts nothing."""
    firewall.enroll(["root"])
    firewall.mode["lost"] = "edit root"
    _, unit, read = captured(firewall)
    assert unit["status"] == "failed"
    assert firewall.sent == ["get system status", "config vdom", "edit root"]
    assert (read["commands"], read["sessions"]) == (3, 1)


# ---- a connection that did not open

REAL_RUN_COMMAND = core_ssh.run_command
MONITOR = {"monitor": {"kind": "api-token", "value": "synthetic-monitor-material"}}


def measured(auth, spec):
    """(commands, sessions) that history_capture stores for one step, which must fail."""
    result, read, cause = capture._read(auth, spec, Event(), time.monotonic() + 30)
    assert cause is not None or not result.get("ok"), result
    return read["commands"], read["sessions"]


def planned(setup, platform, kind):  # noqa: F811
    auth, found, _ = steps(setup, "history_capture", {"kinds": [kind]})
    return auth, next(spec for name, spec in found.items() if name.split(":")[0] == kind)


def test_a_refused_fortigate_connection_is_no_session_and_is_not_repeated(firewall, monkeypatch):
    attempts = []

    def refused(*args, **options):
        attempts.append(1)
        raise SessionError("the device refused the connection", code="disconnected")

    monkeypatch.setattr(engine.core_session, "fortinet_session", refused)
    firewall.enroll()
    result = structured(firewall.call("history_capture", {
        "targets": ["gate"], "kinds": ["port_vlan", "arp4"], "managed_switches": []}))
    units = result["devices"][0]["units"]
    assert [(unit["status"], unit["reads"][0]["commands"], unit["reads"][0]["sessions"]) for unit in units] == [
        ("failed", 0, 0)] * 2
    assert len(attempts) == 1


@pytest.mark.parametrize(("closing", "count"), [
    (None, (0, 0)),  # the client did not start
    # The stderr that the client shares with the remote command proves nothing, so the command counts.
    ("ssh: connect to host 192.0.2.10 port 22: Connection refused", (1, 1)),
    ("reader@192.0.2.10: Permission denied (password).", (1, 1)),
    ("service: Connection refused", (1, 1)),
    ("Connection to 192.0.2.10 closed by remote host.", (1, 1)),
])
def test_an_exec_read_counts_what_its_ssh_client_reached(setup, monkeypatch, tmp_path, closing, count):  # noqa: F811
    client = tmp_path / "ssh"
    if closing is not None:
        client.write_text(f"#!{sys.executable}\nimport sys\nprint({closing!r}, file=sys.stderr)\nsys.exit(255)\n")
        client.chmod(0o700)
    monkeypatch.setattr(core_ssh, "SSH_BINARY", str(client))
    monkeypatch.setattr(engine.core_ssh, "run_command", REAL_RUN_COMMAND)
    monkeypatch.setattr(engine, "_paced_connection", lambda *args: contextmanager(lambda: (yield))())
    setup.configure(target("arista_eos"))
    got = measured(*planned(setup, "arista_eos", "arp4"))
    assert got == count


@pytest.mark.parametrize(("opened", "count"), [(False, (0, 0)), (True, (0, 1))])
def test_an_unleashed_login_is_a_session_from_its_first_prompt(setup, monkeypatch, opened, count):  # noqa: F811
    class Lost(Unleashed):
        def __init__(self, *args, **options):
            super().__init__([], None)
            self.prompts = int(opened)

        def expect(self, prompts, timeout):
            if not self.prompts:
                raise SessionError("the device disconnected", code="disconnected")
            self.prompts -= 1
            return super().expect(prompts, timeout)

    monkeypatch.setattr(engine.core_session, "Session", Lost)
    monkeypatch.setattr(engine, "host_key_line", lambda *args: "test-pinned-key")
    monkeypatch.setattr(engine, "_paced_connection", lambda *args: contextmanager(lambda: (yield))())
    setup.configure(target("ruckus_unleashed"))
    got = measured(*planned(setup, "ruckus_unleashed", "wifi_clients"))
    assert got == count


def rest_target(certificate="c" * 64):
    result = target("fortinet")
    result.update(address="192.0.2.21")
    result["helper"]["egress"]["addresses"] = ["192.0.2.21"]
    result["helper"]["fortios_rest_certificate_sha256"] = certificate
    return result


def test_a_refused_rest_connection_is_no_command_and_no_session(setup, monkeypatch):  # noqa: F811
    attempts = []

    def refused(*args, **options):
        attempts.append(1)
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(wifi_rest.socket, "create_connection", refused)
    monkeypatch.setattr(wifi_rest.rest_rate, "rates", {})
    setup.configure(rest_target(), extra_credentials=MONITOR)
    got = measured(*planned(setup, "fortinet", "wifi_clients"))
    assert got == (0, 0) and len(attempts) == 1


@pytest.mark.parametrize(("stage", "count"), [("pin", (0, 0)), ("request", (0, 1)), ("answer", (1, 1))])
def test_a_rest_read_counts_the_stage_it_reached(setup, monkeypatch, tmp_path, stage, count):  # noqa: F811
    endpoint = MonitorEndpoint(monkeypatch, tmp_path, {})  # it knows no client path and closes after the request
    try:
        if stage == "request":
            def broken(*args, **options):
                raise BrokenPipeError("closed")
            monkeypatch.setattr(wifi_rest.http.client.HTTPSConnection, "request", broken)
        setup.configure(rest_target("0" * 64 if stage == "pin" else endpoint.pin), extra_credentials=MONITOR)
        got = measured(*planned(setup, "fortinet", "wifi_clients"))
    finally:
        endpoint.close()
    assert got == count


# ---- the audit fails after the read

def failing_audit(monkeypatch, event, *, phase):
    record = engine.record

    def write(name, **fields):
        if name == event and (fields["status"] == "started") == (phase == "preflight"):
            raise OSError("no space left on the audit volume")
        return record(name, **fields)

    monkeypatch.setattr(engine, "record", write)


def test_a_failed_audit_preflight_of_a_get_reports_nothing(setup, monkeypatch):  # noqa: F811
    def connected(*args, **options):
        pytest.fail("the GET must not start")

    monkeypatch.setattr(wifi_rest.socket, "create_connection", connected)
    monkeypatch.setattr(wifi_rest.rest_rate, "rates", {})
    setup.configure(rest_target(), extra_credentials=MONITOR)
    auth, spec = planned(setup, "fortinet", "wifi_clients")
    failing_audit(monkeypatch, "fortios_wifi_get", phase="preflight")
    assert measured(auth, spec) == (0, 0)


def test_a_failed_audit_completion_keeps_the_counts_of_the_read(firewall, monkeypatch):
    firewall.enroll()
    failing_audit(monkeypatch, "_execute_planned_read", phase="completion")
    status, unit, read = captured(firewall)
    assert (status, unit["status"], unit["reason"]) == ("partial", "failed", "internal_error")
    assert firewall.sent == PLAIN and (read["commands"], read["sessions"]) == (len(PLAIN), 1)


def test_a_failed_audit_of_a_refused_step_keeps_its_counts(firewall, monkeypatch):
    firewall.enroll()
    commands = sources.commands
    monkeypatch.setattr(sources, "commands", lambda item, inventory:
                        0 if item["query"] == "system_status" else commands(item, inventory))
    failing_audit(monkeypatch, "_execute_planned_read", phase="completion")
    _, unit, read = captured(firewall, "arp4")
    assert unit["reason"] == "internal_error" and firewall.sent == ["get system status"]
    assert (read["commands"], read["sessions"]) == (1, 1)


def test_a_refused_audit_preflight_reports_nothing_of_the_step_before(firewall, monkeypatch):
    firewall.enroll()
    record, started = engine.record, []

    def write(name, **fields):
        if name == "_execute_planned_read" and fields["status"] == "started":
            started.append(name)
            if len(started) == 2:
                raise OSError("no space left on the audit volume")
        return record(name, **fields)

    monkeypatch.setattr(engine, "record", write)
    result = structured(firewall.call("history_capture", {
        "targets": ["gate"], "kinds": ["port_vlan", "arp4"], "managed_switches": []}))
    counts = [(unit["reads"][0]["commands"], unit["reads"][0]["sessions"]) for unit in result["devices"][0]["units"]]
    assert sorted(counts) == [(0, 0), (len(firewall.sent), 1)] and firewall.sent


def test_a_failed_audit_completion_is_reported_as_before(setup, monkeypatch):  # noqa: F811
    monkeypatch.setattr(engine, "_paced_connection", lambda *args: contextmanager(lambda: (yield))())
    identity = (FIXTURES / "identity/arista_eos.txt").read_text()
    setup.handlers["192.0.2.10"] = lambda command, timeout: identity if command == "show version" else "x\n"
    setup.configure(target("arista_eos"))
    auth, spec = planned(setup, "arista_eos", "arp4")
    failing_audit(monkeypatch, "_execute_planned_read", phase="completion")
    with pytest.raises(AuditPostOperationError) as caught:
        engine.read_planned_step(auth, spec, Event(), time.monotonic() + 30)
    assert type(caught.value) is AuditPostOperationError
    assert str(caught.value) == "mandatory audit completion failed after the operation started"
    assert (caught.value.planned_commands, caught.value.planned_sessions) == (2, 2)
