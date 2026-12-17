"""Junos overview through the real bridge, with transport captures."""

from collections import Counter
import math
from pathlib import Path
import re
import time
from types import SimpleNamespace

import pytest

from netops_core import ssh
from netops_core.read import overview as core_overview
from netops_helper import engine, proxy, server
from netops_helper.overview import model, runner
from test_network_overview import setup  # noqa: F401
from test_network_overview_eos import enrolled, overview

FIXTURES = Path(__file__).parent / "fixtures"
BASE = FIXTURES / "real/juniper_junos_els/vjunosswitch_26.2R1.7"
ELS = "juniper_junos_els"
CLASSIC = "juniper_junos"
PORT = "ge-0/0/0"
PORT_COMMAND = f"show interfaces {PORT} extensive | no-more"
JUNOS_QUERIES = {
    "show version | no-more": "version",
    "show chassis routing-engine | no-more": "routing_engine",
    "show interfaces terse | no-more": "interfaces",
    "show chassis environment | no-more": "environment",
    "show poe controller | no-more": "poe_controller",
    "show system license | no-more": "licenses",
    "show system uptime | no-more": "uptime",
    "show virtual-chassis status | no-more": "virtual_chassis",
    "show virtual-chassis vc-port | no-more": "virtual_chassis_ports",
    PORT_COMMAND: "interface_details",
}


def junos_output(command):
    return (BASE / (JUNOS_QUERIES[command] + ".txt")).read_text()


def test_junos_els_enrolled_physical_scope_and_explicit_absence(setup):
    setup.configure(enrolled("switch", 11, ELS, JUNOS_QUERIES.values(), interfaces=(PORT, PORT + ".0")))
    setup.handlers["192.0.2.11"] = lambda cmd, _: junos_output(cmd)
    row, = overview(setup)
    assert (row["model"], row["version"], row["uptime_seconds"]) == ("ex9214", "26.2R1.7", 10034)
    assert row["cpu"] == {"used_pct": 100, "sample_seconds": 300}
    assert row["memory"] == {"used_pct": 29, "used_bytes": None, "total_bytes": None}
    assert row["licenses"] == []
    assert row["poe"] is None
    assert {"field": "poe", "reason": "not_applicable", "read_id": "poe_controller"} in row["missing"]
    interfaces = row["interfaces"]
    assert interfaces["scope"] == "enrolled_interfaces"
    assert [item["name"] for item in interfaces["admin_up_down"]] == [f"ge-0/0/{n}" for n in range(1, 10)]
    assert all(finding["code"] != "interface_errors_present" for finding in row["findings"])
    assert interfaces["with_errors"] == []
    assert setup.calls.count(("192.0.2.11", PORT_COMMAND)) == 1
    assert all("show interfaces extensive" not in command for _, command in setup.calls)


def test_vjunos_identity_and_reads_with_real_answers_are_complete(setup):
    """vJunos-switch 26.2R1.7 as read live: a stopped VC control process and an empty chassis environment are the
    device's valid answers on this standalone virtual switch, so no field is unparsed."""
    setup.configure(enrolled("switch", 11, ELS, JUNOS_QUERIES.values(), interfaces=(PORT,)))
    setup.handlers["192.0.2.11"] = lambda cmd, _: junos_output(cmd)
    row, = overview(setup)
    states = {item["id"]: item["status"] for item in row["reads"]}
    assert states["version"] == "ok" and row["version"] == "26.2R1.7"
    assert states["virtual_chassis"] == states["environment"] == "empty"
    assert states["virtual_chassis_ports"] == "not_run"
    # Junos reads error counters of enrolled interfaces only: the scope limit is the one remaining gap.
    assert [(entry["field"], entry["reason"]) for entry in row["missing"] if entry["reason"] != "not_applicable"] == [
        ("interfaces.with_errors", "source_limit")]
    assert {"field": "redundancy", "reason": "not_applicable", "read_id": "virtual_chassis_ports"} in row["missing"]
    for field in ("temperatures", "fans", "power"):
        assert {"field": field, "reason": "not_applicable", "read_id": "environment"} in row["missing"]


def test_vjunos_virtual_chassis_with_unexpected_exit_code_stays_unparsed(setup):
    setup.configure(enrolled("switch", 11, ELS, JUNOS_QUERIES.values(), interfaces=(PORT,)))

    def with_failed_virtual_chassis(command, _):
        return (1 if JUNOS_QUERIES[command] == "virtual_chassis" else 0), junos_output(command)

    setup.handlers["192.0.2.11"] = with_failed_virtual_chassis
    row, = overview(setup)
    states = {item["id"]: item["status"] for item in row["reads"]}
    assert states["virtual_chassis"] == "incomplete"
    assert states["virtual_chassis_ports"] == "not_run"
    for read_id in ("virtual_chassis", "virtual_chassis_ports"):
        assert {"field": "redundancy", "reason": "unparsed", "read_id": read_id} in row["missing"]
    assert row["status"] == "partial"


def test_empty_environment_of_a_physical_identity_stays_unparsed(setup):
    setup.configure(enrolled("switch", 11, ELS, JUNOS_QUERIES.values(), interfaces=(PORT,)))
    physical = "\n".join(line for line in junos_output("show version | no-more").splitlines()
                         if not line.startswith("JUNOS Simulation"))
    setup.handlers["192.0.2.11"] = lambda cmd, _: physical if cmd == "show version | no-more" else (
        "error: the virtual-chassis-control subsystem is busy\n" if cmd == "show virtual-chassis status | no-more"
        else junos_output(cmd))
    row, = overview(setup)
    reasons = {(entry["field"], entry["reason"], entry.get("read_id")) for entry in row["missing"]}
    assert ("temperatures", "unparsed", "environment") in reasons
    assert ("redundancy", "unparsed", "virtual_chassis") in reasons
    assert row["status"] == "partial"


def test_stopped_vc_process_of_a_physical_identity_stays_unparsed(setup):
    """The vJunos answer on a physical identity can be a stopped VC
    process of a configured stack; neither the stack nor its ports become `not_applicable`."""
    setup.configure(enrolled("switch", 11, ELS, JUNOS_QUERIES.values(), interfaces=(PORT,)))
    physical = "\n".join(line for line in junos_output("show version | no-more").splitlines()
                         if not line.startswith("JUNOS Simulation"))
    stopped = junos_output("show virtual-chassis status | no-more")
    assert stopped.strip() == "error: the virtual-chassis-control subsystem is not running"
    setup.handlers["192.0.2.11"] = lambda cmd, _: physical if cmd == "show version | no-more" else junos_output(cmd)
    row, = overview(setup)
    states = {item["id"]: item["status"] for item in row["reads"]}
    assert states["version"] == "ok" and states["virtual_chassis"] == "incomplete"
    redundancy = {(entry["reason"], entry.get("read_id")) for entry in row["missing"] if entry["field"] == "redundancy"}
    assert ("unparsed", "virtual_chassis") in redundancy
    assert all(reason != "not_applicable" for reason, _ in redundancy)
    assert row["status"] == "partial"


def test_vjunos_failed_environment_read_with_empty_stdout_stays_unparsed(setup, monkeypatch):
    """Only the measured exit 0 with empty output is the vJunos environment answer. A
    refused read (exit 1, empty stdout, refusal on stderr) is not a confirmed absence of sensors."""
    setup.configure(enrolled("switch", 11, ELS, JUNOS_QUERIES.values(), interfaces=(PORT,)))
    setup.handlers["192.0.2.11"] = lambda cmd, _: junos_output(cmd)
    transport = engine.core_ssh.run_command

    def refusing(host, port, login, credential, pin, command, **options):
        if command == "show chassis environment | no-more":
            return ssh.Result(1, b"", "", "", "", stderr=b"error: permission denied\n")
        return transport(host, port, login, credential, pin, command, **options)

    monkeypatch.setattr(engine.core_ssh, "run_command", refusing)
    row, = overview(setup)
    states = {item["id"]: item["status"] for item in row["reads"]}
    assert states["version"] == "ok" and states["virtual_chassis"] == "empty"
    assert states["environment"] == "incomplete"
    for field in ("temperatures", "fans", "power"):
        assert {"field": field, "reason": "unparsed", "read_id": "environment"} in row["missing"]
        assert {"field": field, "reason": "not_applicable", "read_id": "environment"} not in row["missing"]
    assert row["status"] == "partial"


@pytest.mark.parametrize("rx_errors", [0, 2])
def test_junos_els_drops_are_excluded_from_interface_errors(setup, rx_errors):
    setup.configure(enrolled("switch", 11, ELS, JUNOS_QUERIES.values(), interfaces=(PORT,)))
    details = junos_output(PORT_COMMAND).replace(
        "Errors: 0, Drops: 0, Framing errors:", f"Errors: {rx_errors}, Drops: 7, Framing errors:",
    ).replace("Errors: 0, Drops: 0, Collisions:", "Errors: 0, Drops: 11, Collisions:")
    setup.handlers["192.0.2.11"] = lambda cmd, _: details if cmd == PORT_COMMAND else junos_output(cmd)

    row, = overview(setup)
    error_findings = [finding for finding in row["findings"] if finding["code"] == "interface_errors_present"]
    assert len(error_findings) == int(bool(rx_errors))
    assert row["interfaces"]["with_errors"] == ([{
        "name": PORT,
        "counters": {"rx_errors": rx_errors, "tx_errors": 0, "crc": 0},
        "counter_kind": "cumulative",
        "read_ids": ["interface_details:1"],
    }] if rx_errors else [])


def test_junos_active_member_is_explicit_and_ambiguity_keeps_other_fields(setup):
    setup.configure(enrolled("ambiguous", 11, ELS, JUNOS_QUERIES.values()),
                    enrolled("master-known", 12, ELS, JUNOS_QUERIES.values()))
    version = (FIXTURES / "identity/synthetic_juniper_junos_vc_mixed.txt").read_text()
    active = junos_output("show chassis routing-engine | no-more")
    standby = active.replace("Current state                  Master", "Current state                  Backup")
    for host, engines in (("192.0.2.11", active), ("192.0.2.12", standby)):
        responses = {"version": version, "routing_engine": f"fpc0:\n{engines}\nfpc1:\n{active}"}
        setup.handlers[host] = lambda cmd, _, responses=responses: (
            responses[JUNOS_QUERIES[cmd]] if JUNOS_QUERIES[cmd] in responses else junos_output(cmd)
        )
    ambiguous, known = overview(setup)
    assert ambiguous["model"] is None and ambiguous["cpu"] is None
    assert ambiguous["licenses"] == []
    assert known["model"] == "ex4300-48t"
    assert known["cpu"]["sample_seconds"] == 300


def single_clock(monkeypatch):
    """Freeze one monotonic clock for the call deadline (proxy, server), the runner budgets and the engine lanes.

    The in-process captures have no device latency, so no budget depends on how fast the runner redacts the
    oversized reply. An integral reading keeps every budget sum exact: with a fractional reading below a power
    of two, `(now + 10) - now` rounds to 10.000000000000455 and exceeds the read cap the transport checks.
    """
    now = float(math.ceil(time.monotonic()))
    clock = SimpleNamespace(**{name: getattr(time, name) for name in dir(time) if not name.startswith("_")})
    clock.monotonic = lambda: now
    for module in (proxy, server, runner, core_overview, engine):
        monkeypatch.setattr(module, "time", clock)
    monkeypatch.setattr(engine, "_now", clock.monotonic)
    assert (now + model.READ_SECONDS) - now == model.READ_SECONDS
    return now


def test_junos_refusal_truncation_budget_and_srx_group(setup, monkeypatch):
    single_clock(monkeypatch)
    # The documented global capture cap of every SSH read, not a value lowered for this test.
    capture_max_bytes = engine._SSH_CAPTURE_MAX_BYTES
    assert capture_max_bytes == 2_000_000
    srx = (FIXTURES / "docs/juniper_junos/junos-security/chassis_cluster_status.out").read_text()
    setup.configure(enrolled("bounded", 11, ELS, JUNOS_QUERIES.values(), requests=3, interfaces=(PORT,)),
                    enrolled("firewall", 12, CLASSIC, (*set(JUNOS_QUERIES.values()) - {
                        "poe_controller", "virtual_chassis", "virtual_chassis_ports"}, "chassis_cluster_status"),
                             types=("firewall",)),
                    enrolled("limit", 13, ELS, JUNOS_QUERIES.values(), interfaces=(PORT,)))
    setup.handlers["192.0.2.11"] = lambda cmd, _: junos_output(cmd)
    setup.handlers["192.0.2.12"] = lambda cmd, _: {
        "show version | no-more": junos_output("show version | no-more").replace("ex9214", "srx345"),
        "show chassis cluster status | no-more": srx.replace("secondary      no      no       None",
                                                              "secondary      no      no       IF", 1),
    }.get(cmd) or junos_output(cmd)
    setup.handlers["192.0.2.13"] = lambda cmd, _: (
        "error: permission denied: requires permission\n" if cmd == "show poe controller | no-more" else
        junos_output(cmd).ljust(capture_max_bytes + 1) if cmd == PORT_COMMAND else junos_output(cmd)
    )
    bounded, firewall, limit = overview(setup)
    assert any(entry["reason"] == "read_limit" for entry in bounded["missing"])
    assert [group["state"] for group in firewall["redundancy"]] == ["degraded", "ok"]
    assert [group["group"] for group in firewall["redundancy"]] == [0, 1]
    assert limit["interfaces"]["with_errors"] is None
    assert {(entry.get("read_id"), entry["reason"]) for entry in limit["missing"]} >= {
        ("poe_controller", "permission_denied"), ("interface_details:1", "truncated"),
    }
    assert limit["licenses"] == []
    assert Counter(host for host, _ in setup.calls)["192.0.2.11"] == 3


UPTIME = FIXTURES / "real/juniper_junos_els/vjunosswitch_26.2R1.7_uptime_20261125/uptime.txt"


@pytest.mark.parametrize(("age", "seconds"), [
    (None, 6 * 86400 + 12 * 3600 + 43 * 60),  # the live answer: `6d 12:43`
    ("1w6d 10:00", 13 * 86400 + 10 * 3600),  # week form of the Junos command reference sample
    ("22:54:06", 22 * 3600 + 54 * 60 + 6),  # below one day, with seconds
])
def test_junos_uptime_day_week_and_short_forms(setup, age, seconds):
    live = UPTIME.read_text()
    text = live if age is None else live.replace("(6d 12:43 ago)", f"({age} ago)")
    setup.configure(enrolled("switch", 11, ELS, JUNOS_QUERIES.values(), interfaces=(PORT,)))
    setup.handlers["192.0.2.11"] = lambda cmd, _: text if JUNOS_QUERIES[cmd] == "uptime" else junos_output(cmd)
    row, = overview(setup)
    assert row["uptime_seconds"] == seconds
    assert next(item for item in row["reads"] if item["id"] == "uptime")["status"] == "ok"


def test_junos_unknown_uptime_unit_stays_unparsed(setup):
    text = UPTIME.read_text().replace("(6d 12:43 ago)", "(1y2w 10:00 ago)")  # derived: no such unit in Junos
    setup.configure(enrolled("switch", 11, ELS, JUNOS_QUERIES.values(), interfaces=(PORT,)))
    setup.handlers["192.0.2.11"] = lambda cmd, _: text if JUNOS_QUERIES[cmd] == "uptime" else junos_output(cmd)
    row, = overview(setup)
    assert row["uptime_seconds"] is None
    assert next(item for item in row["reads"] if item["id"] == "uptime")["status"] == "incomplete"


REDUNDANCY = FIXTURES / "docs/juniper_junos/overview-redundancy"
CLUSTER = "show chassis cluster status | no-more"


@pytest.mark.parametrize("answer", ["standalone", "standalone-exit-1", "empty", "denied", "lost", "unavailable", "ineligible"])
def test_srx_cluster_distinguishes_standalone_refusals_and_peer_loss(setup, answer):
    queries = (*set(JUNOS_QUERIES.values()) - {"poe_controller", "virtual_chassis", "virtual_chassis_ports"},
               "chassis_cluster_status")
    setup.configure(enrolled("firewall", 12, CLASSIC, queries, types=("firewall",)))
    version = junos_output("show version | no-more").replace("ex9214", "srx345")
    setup.handlers["192.0.2.12"] = lambda cmd, _: (
        replies[answer] if cmd == CLUSTER else version if cmd == "show version | no-more" else junos_output(cmd)
    )
    cluster = (FIXTURES / "docs/juniper_junos/junos-security/chassis_cluster_status.out").read_text()
    standalone = (REDUNDANCY / "standalone.out").read_text()
    replies = {
        "standalone": standalone,
        "standalone-exit-1": (1, standalone),
        "empty": "",
        "denied": "error: permission denied: requires permission\n",
        **{role: re.sub(r"secondary\s+no", f"{role} no", cluster) for role in ("lost", "unavailable", "ineligible")},
    }
    row, = overview(setup)
    assert row["model"] == "srx345" and row["cpu"] is not None
    read = next(item for item in row["reads"] if item["id"] == "chassis_cluster_status")
    findings = [item for item in row["findings"] if item["code"] == "redundancy_degraded"]
    if answer in {"empty", "denied"}:
        assert row["redundancy"] is None and read["status"] != "ok" and not findings
    elif answer.startswith("standalone"):
        assert row["redundancy"] == [{"kind": "ha", "state": "standalone", "read_ids": ["chassis_cluster_status"]}]
        assert read["status"] == ("ok" if answer == "standalone" else "empty") and not findings
    else:
        assert read["status"] == "ok"
        assert [group["state"] for group in row["redundancy"]] == ["degraded", "degraded"]
        assert all(group["members"][1]["role"] == answer for group in row["redundancy"])
        assert findings


@pytest.mark.parametrize(("port_case", "state", "port_status"), [
    ("up", "ok", "ok"),
    ("down", "degraded", "ok"),
    ("partial", "unknown", "incomplete"),
])
def test_active_virtual_chassis_members_ports_and_resources(setup, port_case, state, port_status):
    setup.configure(enrolled("switch", 11, ELS, JUNOS_QUERIES.values()))
    version = junos_output("show version | no-more").replace("ex9214", "ex4200-48p")
    version = "\n".join(line for line in version.splitlines() if not line.startswith("JUNOS Simulation"))
    version = f"fpc0:\n{version}\nfpc1:\n{version.replace('ex4200-48p', 'ex4200-24t')}"
    active = junos_output("show chassis routing-engine | no-more")
    backup = active.replace("Current state                  Master", "Current state                  Backup")
    ports = (REDUNDANCY / "virtual-chassis-ports.out").read_text()
    if port_case == "down":
        ports = ports.replace("Up      32000     1   vcp-0", "Down    32000", 1)
    elif port_case == "partial":
        ports = ports.split("fpc1:")[0]
    responses = {"version": version, "routing_engine": f"fpc0:\n{active}\nfpc1:\n{backup}",
                 "virtual_chassis": (REDUNDANCY / "virtual-chassis.out").read_text(), "virtual_chassis_ports": ports}
    setup.handlers["192.0.2.11"] = lambda cmd, _: (
        responses[JUNOS_QUERIES[cmd]] if JUNOS_QUERIES[cmd] in responses else junos_output(cmd)
    )
    row, = overview(setup)
    assert row["model"] == "ex4200-48p" and row["cpu"]["sample_seconds"] == 300
    chassis, = row["redundancy"]
    assert chassis["kind"] == "virtual_chassis" and chassis["state"] == state
    assert [(member["name"], member["role"]) for member in chassis["members"]] == [("0", "master"), ("1", "backup")]
    assert chassis["ports"][0]["state"] == ("down" if port_case == "down" else "up")
    reads = {item["id"]: item["status"] for item in row["reads"]}
    assert reads["virtual_chassis"] == "ok" and reads["virtual_chassis_ports"] == port_status
    assert any(item["code"] == "redundancy_degraded" for item in row["findings"]) == (state == "degraded")
