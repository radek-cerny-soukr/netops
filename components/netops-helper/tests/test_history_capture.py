"""history_capture through the HTTPS bridge, the proxy, the server, the engine and the snapshot store.

The SSH transport answers captured device output.
"""

from contextlib import contextmanager
import gzip
import json
from threading import Event

import pytest

from netops_core import session as core_session, ssh as core_ssh
from netops_core.plugins.ft.identity import dialog as fortinet_dialog
from netops_helper import registry
from netops_helper.history import capture, kinds, store
from history_support import (CEOS_COUNTERS, EOS_IDENTITY, EXOS_ANSWERS, FG80F_SERIALS, FIXTURES,  # noqa: F401
                             SECOND_SERIAL, SECRET, SERIAL, eos, error, exos, fortigate, history, structured)
from test_network_overview_linux import overview_device
from test_linux_real_output import IDENTITY as LINUX_IDENTITY
from conftest import IDENTITY_FIXTURES


def records(history_dir):
    found = {}
    for path in sorted(history_dir.glob("targets/*/*/*.json.gz")):
        record = json.loads(gzip.decompress(path.read_bytes()))
        found.setdefault(record["unit"], []).append(record)
    return found


def stored(history_dir):
    """The attempts of every unit: an intent whose completion is stored belongs to that capture."""
    found = {}
    for unit, items in records(history_dir).items():
        listed = {record["snapshot_id"] for record in items}
        found[unit] = sorted((record for record in items if record["status"] in ("ok", "empty")
                              or capture.completion_id(record["snapshot_id"]) not in listed),
                             key=lambda record: record["captured_at"])
    return found


def commands_sent(history, prefix=""):
    return [command for host, command in history.calls if host == "fortinet" and command.startswith(prefix)]


def test_capture_stores_one_snapshot_per_unit_with_measured_reads(history):
    history.configure(exos("exos-a", 10))
    result = structured(history.call("history_capture", {"targets": ["exos-a"]}))
    device, = result["devices"]
    units = {unit["kind"]: unit for unit in device["units"]}
    assert set(units) == {"interface", "counters", "mac", "arp4", "nd6", "lldp"}, device
    assert all(unit["status"] in ("ok", "empty") for unit in units.values()), units
    assert units["mac"]["row_count"] == 7
    # Unavailable default kinds are reported with their reasons.
    assert {item["kind"]: item["reason"] for item in device["missing"]} == {
        "bgp4": "policy_scope", "bgp6": "unsupported_platform",
        "ospf4": "policy_scope", "ospf6": "policy_scope",
        "dhcp_binding": "unsupported_platform"}
    assert result["status"] == "complete" and result["pending"] == []
    assert result["device_output_trust"] == "untrusted"
    with store.global_lock(create=False, shared=True):
        usage = store.usage()
    for key in ("used_bytes", "budget_bytes"):
        assert result["retention"][key] == usage[key]
    files = stored(history.store)
    assert set(files) == set(units)
    counters, = files["counters"]
    # Every port is stored, zero counters included, and unmeasured counters stay None (never 0).
    assert len(counters["rows"]) == 12 and counters["status"] == "ok"
    assert all(row["crc"] == 0 for row in counters["rows"])
    # EXOS rxerrors/txerrors measure no octets: never 0, always None.
    assert all(row["rx_octets"] is None and row["tx_octets"] is None for row in counters["rows"])
    read, = counters["reads"]
    # Identity and counter queries share one connection. Each still counts as its own command.
    assert read["sessions"] == 1 and read["reads"] >= 2 and read["duration_ms"] >= 0
    assert units["counters"]["reads"][0]["commands"] == read["reads"]
    assert counters["step"] == {"id": "counters", "tool": "switch_read", "arguments": {"table": "interface_errors"}}
    assert {source["query"] for source in counters["source_scope"]} >= {"ports_rx_errors", "ports_tx_errors",
                                                                         "version"}
    assert all(source["profile"] == "exos" for source in counters["source_scope"])
    assert SECRET not in json.dumps(files)
    audit = [(row["event"], row["status"]) for row in map(json.loads, history.audit.read_text().splitlines())]
    # One audited operation for the target around the audited planned reads of its units.
    assert audit[0] == ("history_capture", "started") and audit[-1] == ("history_capture", "ok")
    assert {event for event, _ in audit[1:-1]} == {"_execute_planned_read", "normalized_query"}
    # Every read was preceded by its stored intent; the completion carries the derived ID.
    for unit, items in records(history.store).items():
        intent, done = items if items[0]["status"] == "failed" else items[::-1]
        assert intent["missing"] == [{"id": intent["step"]["id"], "reason": "in_progress"}]
        assert done["snapshot_id"] == capture.completion_id(intent["snapshot_id"])


@pytest.mark.parametrize("final, failed_write", [(1400, None), (800, None), (1000, 1), (1000, 4)])
def test_capture_retention_after_reversed_writes(history, monkeypatch, final, failed_write):
    """B finishes before A, but the reply lists A first. Each target stores an intent and a completion."""
    history.configure(exos("exos-a", 10), exos("exos-b", 11))
    b_done = Event()
    writes, events = [], []
    write, lock, clean = store.write_snapshot, store.global_lock, store._clean_staging

    def cleanup(root, files):
        if len(writes) + 1 == failed_write:
            raise OSError("cleanup failed")
        clean(root, files)

    def ordered_write(auth, record):
        if auth.alias == "exos-a":
            assert b_done.wait(timeout=5)
        receipt = write(auth, record)
        writes.append(auth.alias)
        # Distinct cleanup counts and planned sizes make lost or stale receipts visible.
        index = len(writes)
        receipt["retention"].update(expired=index, pruned=1, deleted=index + 1, used_bytes=1000, budget_bytes=2000)
        if auth.alias == "exos-b" and record["status"] == "ok":
            b_done.set()
        return receipt

    @contextmanager
    def observed_lock(*, create=True, shared=False):
        with lock(create=create, shared=shared) as root:
            if shared:
                events.append(("lock", create, len(writes)))
            yield root
        if shared:
            events.append("unlock")

    def usage():
        events.append("usage")
        return {"used_bytes": final, "budget_bytes": 2100}

    monkeypatch.setattr(store, "_clean_staging", cleanup)
    monkeypatch.setattr(store, "write_snapshot", ordered_write)
    monkeypatch.setattr(store, "global_lock", observed_lock)
    monkeypatch.setattr(store, "usage", usage)
    result = structured(history.call("history_capture", {"targets": ["exos-a", "exos-b"], "kinds": ["mac"]}))
    assert result["status"] == "complete"
    assert [device["target"] for device in result["devices"]] == ["exos-a", "exos-b"]
    assert writes == ["exos-b", "exos-b", "exos-a", "exos-a"]
    retention = result["retention"]
    assert (retention["expired"], retention["pruned"], retention["deleted"]) == (10, 4, 14)
    assert retention["used_bytes"] == final
    assert retention["ok"] is (failed_write is None)
    assert retention["budget_bytes"] == 2100
    assert events == [("lock", False, 4), "usage", "unlock"]


@pytest.mark.parametrize("failure", ["lock", "usage"])
def test_capture_retention_measurement_failure_keeps_the_snapshot(history, monkeypatch, failure):
    history.configure(exos("exos-a", 10))
    lock = store.global_lock

    def failing_lock(*, create=True, shared=False):
        if shared:
            raise OSError("lock unavailable")
        return lock(create=create, shared=shared)

    def unreadable():
        raise store.StoreError("store_unreadable")

    if failure == "lock":
        monkeypatch.setattr(store, "global_lock", failing_lock)
    else:
        monkeypatch.setattr(store, "usage", unreadable)
    result = structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["mac"]}))
    snapshot, = stored(history.store)["mac"]
    assert result["status"] == "complete"
    assert result["devices"][0]["units"][0]["snapshot_id"] == snapshot["snapshot_id"]
    assert result["retention"]["used_bytes"] is None
    assert result["retention"]["budget_bytes"] is None
    assert result["retention"]["ok"] is False


def test_capture_retention_without_writes_skips_measurement(history, monkeypatch):
    history.configure(exos("exos-a", 10))

    def unexpected(*args, **kwargs):
        pytest.fail("nothing was stored")

    monkeypatch.setattr(store, "global_lock", unexpected)
    monkeypatch.setattr(store, "usage", unexpected)
    result = structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["poe"]}))
    assert result["devices"][0]["units"] == []
    assert result["retention"] == {"expired": 0, "pruned": 0, "deleted": 0, "used_bytes": None, "budget_bytes": None}


@pytest.mark.parametrize("patch", [14, 15])
def test_history_capture_warns_for_observed_firmware_without_storing_the_warning(history, patch):
    history.configure(exos("switch-a", 10))
    rc, version = history.answers["show version"]
    release = f"33.6.1.{patch}"
    history.answers["show version"] = rc, version.replace("33.6.1.14", release)
    result = structured(history.call("history_capture", {"targets": ["switch-a"], "kinds": ["arp4"]}))
    assert result["status"] == "complete"
    [snapshot] = stored(history.store)["arp4"]
    assert snapshot["status"] in {"ok", "empty"} and "warnings" not in snapshot
    if patch == 14:
        assert "warnings" not in result
    else:
        [warning] = result["warnings"]
        assert (warning["code"], warning["target"], warning["device_version"]) == (
            "firmware_untested", "switch-a", release,
        )


@pytest.mark.parametrize("capture_name, addresses", [
    ("exos-vm-nd", set()),
    ("x440g2-nd", set()),
    ("exos-vm-nd-populated", {"2001:db8:1::2", "fe80::10"}),
])
def test_exos_nd6_captures_neighbor_table(history, capture_name, addresses):
    history.configure(exos("switch-a", 10))
    command = "show neighbor-discovery cache ipv6"
    fixture = FIXTURES / "real/exos/history-topology-20261127" / f"{capture_name}.out"
    history.answers[command] = (0, fixture.read_text())
    status = "ok" if addresses else "empty"

    reply = structured(history.call("switch_read", {"target": "switch-a", "table": "neighbor_l3",
                                                    "address_family": "ipv6"}))
    assert reply["status"] == status and reply["coverage"]["complete"], reply
    assert {row["ip"] for row in reply["records"]} == addresses
    assert all(row["mac"] == "00:00:5e:00:53:01" and row["interface"] == "4" for row in reply["records"])
    result = structured(history.call("history_capture", {"targets": ["switch-a"], "kinds": ["nd6"]}))

    assert result["status"] == "complete", result
    device, = result["devices"]
    unit, = device["units"]
    assert (unit["kind"], unit["status"], unit["row_count"]) == ("nd6", status, len(addresses))
    snapshot, = stored(history.store)["nd6"]
    assert {row["ip"] for row in snapshot["rows"]} == addresses
    assert command in [read for _, read in history.calls]


def test_linux_history_and_inventory_from_static_fdb(history):
    directory = FIXTURES / "real/linux_history_20261127"
    commands = {
        "ip -brief link": "links",
        "/usr/sbin/bridge fdb show": "fdb",
        "ip neigh show": "neighbors",
        "ip route show": "routes",
    }
    target = "ubuntu"
    history.configure(overview_device("linux", ("kernel", "links", "bridge_fdb", "neighbors", "routes"),
                                      name=target))
    history.answers.update({command: (0, (directory / f"{fixture}.out").read_text())
                            for command, fixture in commands.items()})
    history.answers["uname -a"] = (0, LINUX_IDENTITY)

    result = structured(history.call("history_capture", {
        "targets": [target], "kinds": ["interface", "mac", "arp4", "route4", "lldp"],
    }))
    device, = result["devices"]
    assert {unit["kind"]: (unit["status"], unit["row_count"]) for unit in device["units"]} == {
        "interface": ("ok", 2), "mac": ("partial", 3), "arp4": ("ok", 1), "route4": ("ok", 2),
    }
    assert device["missing"] == [{"kind": "lldp", "reason": "unsupported_platform", "required": True}]
    fdb, = stored(history.store)["mac"]
    assert {row["port"] for row in fdb["rows"]} == {"if1"}
    assert all(row["vlan_id"] is None for row in fdb["rows"])

    history.calls.clear()
    args = {"targets": [target]}
    topology = structured(history.call("topology", {**args, "source": "snapshot"}))
    assert topology["status"] == "partial" and not topology["edges"]
    inventory = structured(history.call("client_inventory", {
        **args, "as_of": store.utc_text(history.clock.now),
    }))
    client, = inventory["clients"]
    assert inventory["status"] == "partial"
    assert client["currently_attached"] == "unknown"
    assert client["attachments"] == []
    assert [(entry["ip"], entry["interface"]) for entry in client["ips"]] == [("192.0.2.1", "if1")]
    assert history.calls == []


def test_a_disabled_query_is_policy_scope_and_not_an_attempt(history):
    enabled = [name for name in exos("x", 1)["helper"]["enabled_queries"] if name != "mac_table"]
    history.configure(exos("exos-a", 10, enabled=enabled))
    device, = structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["mac", "lldp"]}))["devices"]
    assert [unit["kind"] for unit in device["units"]] == ["lldp"]
    assert device["missing"] == [{"kind": "mac", "reason": "policy_scope", "required": True}]
    # The kind was asked for explicitly: the target is partial.
    assert device["status"] == "partial"
    assert set(stored(history.store)) == {"lldp"}
    assert not any(command == "show fdb" for _, command in history.calls)


def test_unknown_kind_is_an_argument_error_before_any_read(history):
    history.configure(exos("exos-a", 10))
    assert "kinds" in error(history.call("history_capture", {"kinds": ["errors"]}))
    assert history.calls == []


def test_cap_and_rate_limit_leave_failed_attempts_and_exact_pending_units(history):
    # interface costs 4 commands on EXOS (identity, ports and two joins): a budget of 4 runs it and stops the rest.
    history.configure(exos("exos-a", 10, requests=4))
    result = structured(history.call("history_capture", {"targets": ["exos-a"],
                                                        "kinds": ["interface", "counters", "mac", "lldp"]}))
    device, = result["devices"]
    statuses = [(unit["kind"], unit["status"], unit.get("reason")) for unit in device["units"]]
    # The reserved prefix runs (the target budget of 2 slots), every later unit stops before its read.
    assert statuses[0] == ("interface", "ok", None)
    stopped = [kind for kind, status, reason in statuses if status == "failed"]
    assert stopped and stopped == [kind for kind, _, _ in statuses][-len(stopped):]
    assert {reason for kind, status, reason in statuses if status == "failed"} <= {"rate_limited", "read_limit"}
    assert [(item["target"], item["kind"]) for item in result["pending"]] == [("exos-a", kind) for kind in stopped]
    assert all(0 < item["retry_after_seconds"] <= 60 for item in result["pending"] if "retry_after_seconds" in item)
    assert result["status"] == "partial"
    # The unstarted units are stored as failed attempts: a later report never calls their end "unchanged".
    files = stored(history.store)
    assert [record["status"] for record in files["mac"]] == ["failed"]
    assert files["mac"][0]["rows"] == [] and files["mac"][0]["reads"][0]["sessions"] == 0
    # An unstarted unit has no intent: it never reached the device.
    assert len(records(history.store)["mac"]) == 1
    assert not any(command in ("show fdb", "show lldp neighbors detailed") for _, command in history.calls)


def test_deadline_stops_starting_units(history, monkeypatch):
    history.configure(exos("exos-a", 10))
    monkeypatch.setattr(capture, "MIN_READ_SECONDS", 10_000)
    result = structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["mac"],
                                                        "timeout_seconds": 5}))
    assert result["pending"] == [{"target": "exos-a", "kind": "mac", "reason": "timeout"}]
    assert [record["status"] for record in stored(history.store)["mac"]] == ["failed"]
    assert history.calls == []


def test_fortilink_two_switches_one_session_and_one_pending(history):
    # A FortiLink counters step costs two commands (port statistics and the FortiOS identity proof): a target
    # budget of three runs the first switch and stops the second before its read.
    history.configure(fortigate("fg-lab", 20, serials=(SERIAL, SECOND_SERIAL), requests=3))
    result = structured(history.call("history_capture", {"targets": ["fg-lab"], "kinds": ["counters"]}))
    device, = result["devices"]
    units = {unit.get("managed_switch"): unit for unit in device["units"]}
    assert units[SERIAL]["status"] == "ok" and units[SERIAL]["row_count"] == 11
    # Over the target's budget: never started, pending by its exact serial.
    assert units[SECOND_SERIAL]["status"] == "failed" and units[SECOND_SERIAL]["reason"] == "read_limit"
    assert result["pending"][0]["managed_switch"] == SECOND_SERIAL and result["pending"][0]["kind"] == "counters"
    # The FortiGate-local counters need one interface per read: reported, not stored; the kind is measured per
    # FortiLink switch, so this is not a missing explicit kind.
    assert {"kind": "counters", "reason": "source_limit"} in device["missing"]
    # One held FortiOS session for the whole target.
    assert history.sessions == ["open", "close"]
    files = stored(history.store)
    record, = files["counters@" + SERIAL]
    assert record["reads"][0]["sessions"] == 1
    # The executed sources as the engine recorded them at the call boundary: the port statistics of exactly this
    # serial and the identity proof, each with the output scope of its FortiOS read (no-VDOM device).
    scopes = {source["query"]: source for source in record["source_scope"]}
    assert scopes["managed_switch_port_stats"]["parameters"] == {"managed_switch": SERIAL}
    assert scopes["managed_switch_port_stats"]["data_scope"]["vdom_mode"] == "disable"
    assert all(source["profile"] == "fortinet" for source in record["source_scope"])
    port1 = next(row for row in record["rows"] if row["port"] == "port1")
    # FortiSwitch port statistics: errors and drops measured, zero kept.
    assert port1["rx_errors"] == 0 and port1["discards_in"] == 4672
    # The CLI continues exactly with the pending unit (no local unit, no other serial).
    retry = structured(history.call("history_capture", {"targets": ["fg-lab"], "kinds": ["counters"],
                                                       "managed_switches": [SECOND_SERIAL]}))
    assert [unit.get("managed_switch") for unit in retry["devices"][0]["units"]] == [SECOND_SERIAL]
    # Only that unit is selected (no local unit, no other serial); its outcome depends on the remaining budget.
    assert retry["devices"][0]["missing"] == []


EIGHT = tuple("S108ENTQ0000001%d" % index for index in range(8))


def eight_switches(history):
    """Derived: the real port statistics of the FortiSwitch under eight synthetic serials (as in the review)."""
    for serial in EIGHT:
        history.fortinet[f"diagnose switch-controller switch-info port-stats {serial}"] = \
            history.fortinet[f"diagnose switch-controller switch-info port-stats {SERIAL}"].replace(SERIAL, serial)
    history.configure(fortigate("fg-lab", 20, serials=EIGHT))


def test_eight_fortilink_switches_never_send_more_than_sixteen_commands(history):
    """Finding 6 (RED before: 32 commands): interface and counters of eight switches stop at the 16-command cap."""
    eight_switches(history)
    result = structured(history.call("history_capture", {"targets": ["fg-lab"], "kinds": ["interface", "counters"]}))
    device, = result["devices"]
    sent = commands_sent(history)
    assert 0 < len(sent) <= 16, sent
    done = [unit for unit in device["units"] if unit["status"] in ("ok", "empty")]
    stopped = [unit for unit in device["units"] if unit["status"] == "failed"]
    assert done and stopped and {unit["reason"] for unit in stopped} == {"read_limit"}
    assert sum(unit["reads"][0]["commands"] for unit in device["units"]) == len(sent)
    # Units are never split: every started unit finished, every other one is a stored unstarted attempt.
    assert [(item["kind"], item["managed_switch"]) for item in result["pending"]] == [
        (unit["kind"], unit["managed_switch"]) for unit in stopped]
    assert all(len(stored(history.store)[f"{unit['kind']}@{unit['managed_switch']}"]) == 1 for unit in stopped)
    assert result["status"] == "partial"


def test_a_step_cannot_send_more_commands_than_its_reserved_cost(history, monkeypatch):
    """Finding 6: the cost of the concrete plan is enforced on the executed reads (here the plan under-counts)."""
    from netops_helper import sources
    eight_switches(history)
    real = sources.commands
    # An under-estimated plan: the identity proof is not counted, so each FortiLink step reserves one command.
    monkeypatch.setattr(sources, "commands", lambda item, inventory: 0 if item["query"] == "system_status"
                        else real(item, inventory))
    result = structured(history.call("history_capture", {"targets": ["fg-lab"], "kinds": ["counters"]}))
    device, = result["devices"]
    sent = commands_sent(history)
    reserved = len(EIGHT)
    assert len(sent) <= reserved, sent
    refused = [unit for unit in device["units"] if unit.get("reason") == "source_limit"]
    assert refused, device
    # The refused step was stopped before its extra command and stored as a failed attempt, never as data.
    for unit in refused:
        assert unit["status"] == "failed" and unit["reads"][0]["commands"] <= 1
        attempt, = stored(history.store)[f"counters@{unit['managed_switch']}"]
        assert attempt["status"] == "failed" and attempt["rows"] == []
    assert result["status"] == "partial"


def _multi_vdom_replay(monkeypatch, *names, override=None):
    """The measured 60F 7.6.8 multi-VDOM sessions (test_fortios_multivdom) behind the real Fortinet reader.

    The replay records every command line that reaches the terminal, whether it is run (the identity status) or
    sent (the context sequence and the read), in one list: the device's view of the traffic.
    """
    from netops_helper import engine
    from test_fortios_multivdom import ROOT_STATUS, Device, _Session

    class Counting(_Session):
        def run(self, command, **options):
            self.device.sent.append(command)
            assert command == "get system status", command
            return fortinet_dialog.FortinetResult(0, ROOT_STATUS.encode(), "", "", "")

    class Replay(Device):
        def session(self, *args, **kwargs):
            return Counting(self)

    replay = Replay(*names, override=override)
    monkeypatch.setattr(engine.core_session, "fortinet_session", replay.session)
    return replay


MULTI_VDOM_QUERIES = ("system_status", "arp_table", "routing_table", "ipv6_routing_table", "bgp_summary",
                      "ospf_neighbors")


def _empty_context_answers():
    """Derived: empty answers of the other per-VDOM reads in the measured root context (as in the review)."""
    from netops_helper import engine
    context = "FortiGate-60F (root) # "
    return {(context, engine.READ_QUERIES["fortinet"][query].command): ("", context)
            for query in MULTI_VDOM_QUERIES[2:]}


def test_multi_vdom_units_never_send_more_than_sixteen_commands_with_their_context_sequences(history,
                                                                                           monkeypatch):
    """H2-r2 finding 6 (review reproduction; RED: 20 commands sent, 8 reported): every multi-VDOM unit sends the
    identity, `config vdom`, `edit root`, its read and `end`; the device sees at most 16 commands per target."""
    replay = _multi_vdom_replay(monkeypatch, "512-A-root-arp", override=_empty_context_answers())
    history.configure(fortigate("fg-vdom", 22, serials=(), enabled=MULTI_VDOM_QUERIES, vdoms=("root",)))
    result = structured(history.call("history_capture", {
        "targets": ["fg-vdom"], "kinds": ["arp4", "route4", "route6", "bgp4", "ospf4"]}))
    device, = result["devices"]
    assert replay.unexpected == [], replay.unexpected
    assert 0 < len(replay.sent) <= 16, replay.sent
    # The response reports exactly what the device received.
    assert sum(unit["reads"][0]["commands"] for unit in device["units"] if unit["reads"]) == len(replay.sent)
    assert replay.sent[:5] == ["get system status", "config vdom", "edit root", "get system arp", "end"]
    started = [unit for unit in device["units"] if unit["reads"] and unit["reads"][0]["commands"]]
    assert started and all(unit["reads"][0]["commands"] == 5 for unit in started)
    arp = next(unit for unit in device["units"] if unit["kind"] == "arp4")
    assert arp["status"] == "ok" and arp["row_count"] == 5
    # The units beyond the reservation are pending, never split and never sent.
    assert result["pending"] and {item["reason"] for item in result["pending"]} == {"read_limit"}
    assert result["status"] == "partial"


def test_an_under_reserved_multi_vdom_step_stops_before_the_extra_context_command(history, monkeypatch):
    """The engine charges the rendered context sequence command by command against the step's reservation."""
    from netops_helper import sources
    replay = _multi_vdom_replay(monkeypatch, "512-A-root-arp", override=_empty_context_answers())
    history.configure(fortigate("fg-vdom", 22, serials=(), enabled=MULTI_VDOM_QUERIES, vdoms=("root",)))
    real = sources.commands
    # An under-estimated plan (the review's r2 cost): one command fewer than the context sequence sends.
    monkeypatch.setattr(sources, "commands", lambda item, inventory: (
        0 if item["query"] == "system_status" else real(item, inventory)))
    result = structured(history.call("history_capture", {"targets": ["fg-vdom"], "kinds": ["arp4"]}))
    device, = result["devices"]
    unit, = device["units"]
    assert unit["status"] == "failed" and unit["reason"] == "source_limit", unit
    assert unit["reads"][0]["commands"] == len(replay.sent) == 4
    # Stopped before `end`: the context was not left by a command, so the session was closed instead.
    assert replay.sent == ["get system status", "config vdom", "edit root", "get system arp"]
    attempt, = stored(history.store)["arp4"]
    assert attempt["status"] == "failed" and attempt["rows"] == []


def test_fortigate_80f_local_tables_and_fortilink_lldp_of_two_switches(history):
    enabled = ("system_status", "arp_table", "routing_table", "lldp_summary", "managed_switch_lldp")
    history.configure(fortigate("fg-kufr", 21, serials=FG80F_SERIALS, enabled=enabled))
    result = structured(history.call("history_capture", {"targets": ["fg-kufr"],
                                                        "kinds": ["arp4", "route4", "lldp"]}))
    device, = result["devices"]
    units = {(unit["kind"], unit.get("managed_switch")): unit for unit in device["units"]}
    assert set(units) == {("arp4", None), ("route4", None), ("lldp", None),
                          ("lldp", FG80F_SERIALS[0]), ("lldp", FG80F_SERIALS[1])}, device
    assert all(unit["status"] in ("ok", "empty") for unit in units.values()), {
        key: (unit["status"], unit.get("reason")) for key, unit in units.items()}
    assert units[("arp4", None)]["row_count"] >= 10 and units[("lldp", None)]["row_count"] == 2
    files = stored(history.store)
    arp, = files["arp4"]
    assert {source["query"] for source in arp["source_scope"]} >= {"arp_table"}
    # A no-VDOM FortiGate labels the read (source scope), not each row: the rows are in the default scope.
    assert {row["scope"] for row in arp["rows"]} == {"default"}
    assert {source["data_scope"]["vdom_mode"] for source in arp["source_scope"]
            if source["query"] != "system_status"} == {"disable"}
    assert all(set(row) == {"scope", "ip", "mac", "interface"} for row in arp["rows"])
    assert history.sessions == ["open", "close"]
    assert sum(unit["reads"][0]["sessions"] for unit in units.values()) == 1


def test_ceos_counters_store_every_port_with_zero(history):
    history.configure(eos("ceos", 30))
    history.answers.update({"show version": (0, EOS_IDENTITY),
                            "show interfaces counters errors": (0, CEOS_COUNTERS)})
    device, = structured(history.call("history_capture", {"targets": ["ceos"], "kinds": ["counters"]}))["devices"]
    unit, = device["units"]
    assert unit["status"] == "ok", device
    record, = stored(history.store)["counters"]
    # Every port of the real table (Ethernet and Management), all zero.
    assert len(record["rows"]) == len(CEOS_COUNTERS.strip().splitlines()) - 1
    assert {row["crc"] for row in record["rows"]} == {0} and {row["tx_errors"] for row in record["rows"]} == {0}


@pytest.mark.parametrize("profile, suffix", [("arista_eos", ""), ("juniper_junos_els", " | no-more")])
def test_capture_records_confirmed_disabled_bgp_as_empty(history, profile, suffix):
    device = eos("switch", 30, enabled=("version", "bgp_summary"))
    device["platform"] = device["helper"]["ssh_platform"] = profile
    history.configure(device)
    summary = "show ip bgp summary" if profile == "arista_eos" else "show bgp summary"
    version = (FIXTURES / "identity" / IDENTITY_FIXTURES.get(profile, f"{profile}.txt")).read_text()
    answer = (FIXTURES / "real" / profile / "qualification_20261127" / "bgp_summary.out").read_text()
    history.answers.update({f"show version{suffix}": (0, version), f"{summary}{suffix}": (0, answer)})

    arguments = {"targets": ["switch"], "kinds": ["bgp4"]}
    response = structured(history.call("history_capture", arguments))
    unit, = response["devices"][0]["units"]
    assert (unit["status"], unit["row_count"]) == ("empty", 0)
    record, = stored(history.store)["bgp4"]
    assert record["status"] == "empty" and record["rows"] == []

    history.answers[f"{summary}{suffix}"] = (0, answer + "Unrecognized output\n")
    response = structured(history.call("history_capture", arguments))
    assert response["devices"][0]["units"][0]["status"] != "empty"


def test_rows_are_redacted_before_they_are_stored(history):
    # The credential equals a value of the real LLDP capture (system name host04): it never reaches the store.
    history.configure(exos("exos-a", 10), secret="host04")
    device, = structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["lldp"]}))["devices"]
    assert device["units"][0]["status"] == "ok", device
    raw = b"".join(gzip.decompress(path.read_bytes()) for path in history.store.glob("targets/*/*/*.json.gz"))
    assert b"host04" not in raw and raw


def test_without_a_recorded_attempt_the_unit_is_not_read(history, monkeypatch):
    """Finding 1: when not even the intent can be stored, the unit is never read (no unrecorded read)."""
    history.configure(exos("exos-a", 10))

    def full(*args, **kwargs):
        raise store.StoreError("history_capacity")

    monkeypatch.setattr(store, "write_snapshot", full)
    device, = structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["mac"]}))["devices"]
    assert device["units"][0]["status"] == "failed" and device["units"][0]["reason"] == "history_capacity"
    assert device["status"] == "partial"
    assert not any(command == "show fdb" for _, command in history.calls)


def test_a_failed_final_write_keeps_the_intent_as_the_last_attempt(history, monkeypatch):
    """Finding 1: the read ran, its completion could not be stored: the intent remains as a failed attempt."""
    history.configure(exos("exos-a", 10))
    real = store.write_snapshot
    writes = []

    def second_fails(auth, record, **options):
        writes.append(record["status"])
        if len(writes) == 2:
            raise store.StoreError("history_capacity")
        return real(auth, record, **options)

    monkeypatch.setattr(store, "write_snapshot", second_fails)
    device, = structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["mac"]}))["devices"]
    assert device["units"][0]["status"] == "failed" and device["units"][0]["reason"] == "history_capacity"
    intent, = stored(history.store)["mac"]
    assert intent["status"] == "failed" and intent["missing"][0]["reason"] == "in_progress"


def test_an_explicit_kind_without_a_source_is_missing_with_its_reason(history):
    """Finding 2 (RED before: complete): kinds=[mac, poe] on EXOS stores mac and reports poe as required."""
    history.configure(exos("exos-a", 10))
    result = structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["mac", "poe"]}))
    device, = result["devices"]
    assert [unit["kind"] for unit in device["units"]] == ["mac"] and device["units"][0]["status"] == "ok"
    assert device["missing"] == [{"kind": "poe", "reason": "source_limit", "required": True}]
    assert device["status"] == "partial" and result["status"] == "partial"
    # An unsupported default kind, such as dhcp_binding on EXOS, does not degrade the target.
    default = structured(history.call("history_capture", {"targets": ["exos-a"]}))
    assert default["devices"][0]["status"] == "complete", default["devices"][0]
    assert not any(item.get("required") for item in default["devices"][0]["missing"])


def test_an_unparsed_line_is_never_a_complete_snapshot(history):
    """Finding 3: a derived FDB with one line the parser does not understand is stored as partial."""
    history.configure(exos("exos-a", 10))
    rc, text = EXOS_ANSWERS["show fdb"]
    anchor = "00:00:5e:00:53:04"
    assert anchor in text
    history.answers["show fdb"] = (rc, text.replace(anchor, "zz:zz:5e:00:53:04", 1))
    device, = structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["mac"]}))["devices"]
    unit, = device["units"]
    assert unit["status"] == "partial" and unit["reason"] in ("unparsed", "incomplete"), unit
    assert device["status"] == "partial"


def test_a_redacted_key_is_never_a_complete_snapshot(history):
    """Finding 3: the credential equals a stored MAC: redaction would merge keys, so the snapshot is partial."""
    history.configure(exos("exos-a", 10), secret="00:00:5e:00:53:04")
    device, = structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["mac"]}))["devices"]
    unit, = device["units"]
    # The engine redacts the device text first (the line no longer parses); either way the snapshot is partial.
    assert unit["status"] == "partial" and unit["reason"] in ("redacted_key", "unparsed"), unit
    raw = b"".join(gzip.decompress(path.read_bytes()) for path in history.store.glob("targets/*/*/*.json.gz"))
    assert b"00:00:5e:00:53:04" not in raw


def test_a_timeout_during_a_started_read_is_pending(history, monkeypatch):
    """Finding 8: the deadline that ends an already started read makes the unit pending by its real cause."""
    from netops_helper import engine
    history.configure(exos("exos-a", 10))
    real = engine.read_planned_step

    def slow(auth, spec, cancelled, deadline):
        raise TimeoutError("overview deadline elapsed")

    monkeypatch.setattr(engine, "read_planned_step", slow)
    result = structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["mac"]}))
    assert result["pending"] == [{"target": "exos-a", "kind": "mac", "reason": "timeout"}]
    unit, = result["devices"][0]["units"]
    assert unit["status"] == "failed" and unit["reason"] == "timeout"
    monkeypatch.setattr(engine, "read_planned_step", real)


def test_registered_planner_and_tools():
    from netops_helper import history as package
    assert package.PLANNERS["history_capture"] is kinds.plan
    assert {"history_capture", "history_changes"} <= registry.published()


def test_an_explicit_kind_alone_without_any_plan_is_missing_and_required(history):
    """H2-r2 finding 2 (RED: empty missing with unsupported_platform): kinds=[poe] alone on EXOS."""
    history.configure(exos("exos-a", 10))
    result = structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["poe"]}))
    device, = result["devices"]
    assert device["missing"] == [{"kind": "poe", "reason": "source_limit", "required": True}], device
    assert device["units"] == [] and device["status"] == "partial" and "reason" not in device
    assert result["status"] == "partial"
    assert not list(history.store.glob("targets/*/poe*/*"))
    # The same unit in a mixed selection is reported the same way.
    mixed = structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["mac", "poe"]}))
    assert mixed["devices"][0]["missing"] == device["missing"]


@pytest.mark.parametrize("platform", ["exos", "arista_eos", "fortinet"])
def test_a_refused_login_does_not_name_the_identity_read_as_used(history, monkeypatch, platform):
    """The identity read precedes the table on these platforms; without a login neither reached the device."""
    device, unit, main = {
        "exos": (exos("switch", 10), "mac", "mac_table"),
        "arista_eos": (eos("switch", 10), "counters", "interfaces_counters_errors"),
        "fortinet": (fortigate("switch", 10), "counters@" + SERIAL, "managed_switch_port_stats"),
    }[platform]
    history.configure(device)
    request = {"targets": ["switch"], "kinds": [unit.partition("@")[0]]}

    def refused(*_args, **_options):
        if platform == "fortinet":
            raise core_session.SessionError("the device refused the SSH credential", code="credential_refused")
        raise core_ssh.SshError("ssh failed", 255, final="Permission denied (password).")

    with monkeypatch.context() as patch:
        patch.setattr(core_session, "fortinet_session", refused)
        patch.setattr(core_ssh, "run_command", refused)
        assert structured(history.call("history_capture", request))["status"] == "partial"
    record, = [item for item in records(history.store)[unit] if item["missing"][0]["reason"] != "in_progress"]
    assert record["status"] == "failed"
    assert [source["query"] for source in record["source_scope"]] == [main]
