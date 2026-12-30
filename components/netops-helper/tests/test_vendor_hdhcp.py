"""FortiOS range usage via the Helper's audited, scoped page path. No network access."""

import asyncio
from contextlib import contextmanager
from datetime import datetime
import json
from types import SimpleNamespace

import pytest

from conftest import FORTIOS_STATUS
from netops_core.plugins.ft.read import commands, dhcp_capacity, fortios_monitoring, page_fortinet
from netops_helper import engine, proxy, read_visibility
from test_fortios_multivdom import ROOT_STATUS, VD1, VD1_STATUS, device, fortigate  # noqa: F401

QUERY = "dhcp_range_usage"
ENABLED = (QUERY, "dhcp_reservations", "dhcp_leases_all")
SHOW, LEASES = "show system dhcp server", "execute dhcp lease-list"
NOW = datetime(2026, 12, 29, 10)
CLOCK = "System time: Tue Dec 29 10:00:00 2026\n"
STATUS = FORTIOS_STATUS + CLOCK
# Paired anonymised captures. Command echoes are removed by the transport.
CONFIG = """config system dhcp server
    edit 6
        set dns-service default
        set wifi-ac-service local
        set default-gateway 192.0.2.1
        set netmask 255.255.255.0
        set interface "host01"
        config ip-range
            edit 1
                set start-ip 192.0.2.2
                set end-ip 192.0.2.254
            next
        end
        config reserved-address
            edit 1
                set ip 192.0.2.10
                set mac 00:00:5e:00:53:01
                set description "port-desc-01"
            next
        end
    next
end
"""
HEADER = ("host01\n  IP\t\tMAC-Address\t\tHostname            VCI                 SSID                "
          "AP                  SERVER-ID           Expiry\n")
LIST = HEADER + (
    "  192.0.2.3\t00:00:5e:00:53:02\thost02              host03                                                      "
    "6                   Tue Jan  5 10:02:55 2027\n"
    "  192.0.2.2\t00:00:5e:00:53:03\thost02              host03                                                      "
    "6                   Tue Jan  5 10:07:51 2027\n"
)


def _leases(*hosts):
    return HEADER + "".join(
        f"  192.0.2.{host}\t00:00:5e:00:53:{host:02x}\t{'client':80}{6:<20}Tue Jan  5 10:00:00 2027\n"
        for host in hosts)


def _table(name, ranges):
    entries = "".join(f"edit {i}\nset start-ip 192.0.2.{low}\nset end-ip 192.0.2.{high}\nnext\n"
                      for i, (low, high) in enumerate(ranges, 1))
    return f"config {name}\n{entries}end\n"


def _config(ranges, exclusions=(), actions=()):
    rules = ""
    for i, (ip, action) in enumerate(actions, 1):
        rules += f"edit {i}\nset mac 00:00:5e:00:53:{i:02x}\n"
        if ip is not None:
            rules += f"set ip 192.0.2.{ip}\n"
        if action:
            rules += f"set action {action}\n"
        rules += "next\n"
    return ('config system dhcp server\nedit 6\nset interface "host01"\n' +
            _table("ip-range", ranges) + _table("exclude-range", exclusions)
            + "config reserved-address\n" + rules + "end\nnext\nend\n")


def _wire(monkeypatch, configuration=CONFIG, leases=LIST, *, statuses=(STATUS, STATUS)):
    calls = []
    identities = iter(statuses)

    def reply(auth, platform, command, **options):
        calls.append(command)
        if command == engine._IDENTITY_COMMAND:
            return 0, next(identities)
        return 0, {SHOW: configuration, LEASES: leases}[command]

    monkeypatch.setattr(engine, "read_from_device", reply)
    monkeypatch.setattr(engine, "record", lambda *args, **fields: None)
    engine._SSH_PAGE_CACHE.clear()
    return calls


def _read(auth=None, offset=0, size=16000, digest=None):
    target = auth or fortigate(*ENABLED)
    return read_visibility.ssh_read(target, target.alias, "fortinet", QUERY, None, offset, size, digest)


@pytest.mark.parametrize("hour", ["05", "15"])
def test_device_clock_decides_lease_expiry(monkeypatch, hour):
    # Freeze the Helper clock used by the former implementation at 10:00.
    monkeypatch.setattr(page_fortinet, "datetime", SimpleNamespace(now=lambda: NOW), raising=False)
    status = STATUS.replace("10:00:00", f"{hour}:00:00")
    leases = LIST.replace("Tue Jan  5 10:02:55 2027", f"Tue Dec 29 {hour}:00:01 2026").replace(
        "Tue Jan  5 10:07:51 2027", f"Tue Dec 29 {hour}:00:00 2026")
    calls = _wire(monkeypatch, _config([(2, 2), (3, 3)]), leases, statuses=(status, status))
    result = _read()
    assert result["complete"] and result["status"] == "ok"
    assert [(r["active_leases"], r["free_dynamic"]) for r in result[QUERY]] == [(0, 1), (1, 0)]
    assert calls == [engine._IDENTITY_COMMAND, SHOW, engine._IDENTITY_COMMAND, LEASES]


@pytest.mark.parametrize("clock", [
    "", "System time: unreadable\n", CLOCK.replace("Dec 29", "Feb 30"),
    CLOCK.replace("Tue", "Wed"), CLOCK + CLOCK.replace("10:00", "11:00"), CLOCK + "System time: truncated\n",
], ids=["missing", "malformed", "invalid-date", "weekday", "conflict", "partial-duplicate"])
def test_unusable_device_clock_omits_estimates(monkeypatch, clock):
    _wire(monkeypatch, statuses=(STATUS, FORTIOS_STATUS + clock))
    result = _read()
    assert result["status"] == "incomplete" and not result["complete"]
    assert result["error_code"] == "device_time_unverified" and "System time" in result["error"]
    assert "free_dynamic" not in json.dumps(result) and "usage_percent" not in json.dumps(result)
    assert "untrusted_device_output" not in result


def test_missing_device_clock_in_first_status(monkeypatch):
    _wire(monkeypatch, statuses=(FORTIOS_STATUS, STATUS))
    result = _read()
    assert result["status"] == "incomplete" and not result["complete"]
    assert result["error_code"] == "device_time_unverified" and QUERY not in result


def test_device_clock_uses_lease_probe_and_accepts_matching_duplicates(monkeypatch):
    clock = CLOCK.replace("10:00:00", "10:00:01")
    leases = _leases(2).replace("Tue Jan  5 10:00:00 2027", "Tue Dec 29 10:00:01 2026")
    _wire(monkeypatch, leases=leases, statuses=(STATUS, FORTIOS_STATUS + clock * 2))
    result = _read()
    assert result["complete"] and result[QUERY][0]["active_leases"] == 0


def test_server_audits_one_composition_and_returns_only_counts(monkeypatch):
    from netops_helper import disclosure, server

    monkeypatch.setattr(disclosure, "DEFAULT", disclosure.Input())

    calls = _wire(monkeypatch, leases=LIST + LIST.splitlines(keepends=True)[2])
    auth = fortigate(*ENABLED)
    audit = []
    monkeypatch.setattr(server, "_paged_auth", lambda *args: auth)
    monkeypatch.setattr(engine, "record", lambda event, **fields: audit.append((event, fields)))
    response = asyncio.run(server.mcp.call_tool("ssh_read", {
        "target": auth.alias, "platform": "fortinet", "query": QUERY}))
    assert not response.is_error
    result = response.structured_content
    assert result["ok"] and result["complete"] and result["strict_coverage"] == "facts"
    assert calls == [engine._IDENTITY_COMMAND, SHOW, engine._IDENTITY_COMMAND, LEASES]
    assert len(audit) == 2 and all(event == "ssh_read" and fields["query"] == QUERY for event, fields in audit)
    row, = result[QUERY]
    assert row == json.loads(result["untrusted_device_output"])
    assert (row["vdom"], row["server_id"], row["interface"]) == ("root", 6, "host01")
    assert (row["size"], row["active_leases"], row["reserved"], row["active_reservations"],
            row["excluded"], row["free_dynamic"]) == (253, 2, 1, 0, 0, 250)
    for private in ("host02", "host03", "00:00:5e", "port-desc-01", "set interface"):
        assert private not in json.dumps([result, audit])


def test_server_six_after_range_split_and_exclusion(monkeypatch):
    # Paired post-change captures, scoped to server 6 before replay.
    configuration = """config system dhcp server
    edit 6
        set dns-service default
        set wifi-ac-service local
        set default-gateway 192.0.2.1
        set netmask 255.255.255.0
        set interface "host01"
        config ip-range
            edit 1
                set start-ip 192.0.2.2
                set end-ip 192.0.2.2
            next
            edit 2
                set start-ip 192.0.2.3
                set end-ip 192.0.2.254
            next
        end
        config exclude-range
            edit 1
                set start-ip 192.0.2.20
                set end-ip 192.0.2.21
            next
        end
        config reserved-address
            edit 1
                set ip 192.0.2.10
                set mac 00:00:5e:00:53:01
                set description "port-desc-01"
            next
        end
    next
end
"""
    leases = HEADER + (
        "  192.0.2.3\t00:00:5e:00:53:03\thost02              host03                                                      "
        "6                   Tue Jan  5 10:02:55 2027\n"
        "  192.0.2.2\t00:00:5e:00:53:04\thost02              host03                                                      "
        "6                   Tue Jan  5 10:07:51 2027\n"
    )
    _wire(monkeypatch, configuration, leases)
    result = _read()
    assert result["complete"]
    # The single address is leased. The second pool has 254 - 3 + 1 addresses,
    # minus two exclusions, one idle reservation and one dynamic lease.
    assert [(r["server_id"], r["range_id"], r["start_ip"], r["end_ip"], r["size"], r["excluded"],
             r["reserved"], r["active_leases"], r["active_reservations"], r["free_dynamic"])
            for r in result[QUERY]] == [
        (6, 1, "192.0.2.2", "192.0.2.2", 1, 0, 0, 1, 0, 0),
        (6, 2, "192.0.2.3", "192.0.2.254", 252, 2, 1, 1, 0, 248),
    ]


def test_two_synthetic_ranges_count_the_union_and_ignore_outside_addresses(monkeypatch):
    config = _config([(1, 10), (21, 25)], [(1, 2), (2, 2), (19, 21)],
                     [(3, None), (3, "reserved"), (7, "block"), (8, "assign"), (21, "reserved"),
                      (22, "reserved"), (38, "reserved"), (None, "block"), (None, "assign")])
    _wire(monkeypatch, config, _leases(3, 4, 4, 5, 6, 21, 25, 39))
    a, b = _read()[QUERY]
    assert (a["size"], a["active_leases"], a["active_reservations"], a["reserved"], a["excluded"],
            a["free_dynamic"], a["usage_percent"]) == (10, 4, 1, 1, 2, 4, 60)
    assert (a["block"], a["assign"], a["server_block"], a["server_assign"]) == (1, 1, 1, 1)
    assert (b["size"], b["active_leases"], b["reserved"], b["excluded"], b["free_dynamic"]) == (5, 2, 2, 1, 2)
    assert (b["block"], b["assign"]) == (0, 0)


def test_no_address_rules_do_not_change_the_reservations_read():
    config = _config([(1, 10)], actions=[(None, "block")])
    text, meta = fortios_monitoring.project("dhcp_reservations", config)
    assert meta["status"] == "unparsed" and json.loads(text)["reservations"] == 0


@pytest.mark.parametrize("leases", ["", HEADER, LIST.replace("2027", "2025")])
def test_empty_or_expired_leases(monkeypatch, leases):
    _wire(monkeypatch, leases=leases)
    result = _read()
    assert result["complete"] and result[QUERY][0]["free_dynamic"] == 252


def test_empty_configuration_and_cut_capture_differ(monkeypatch):
    _wire(monkeypatch, "config system dhcp server\nend\n", "")
    result = _read()
    assert result["complete"] and result["status"] == "empty" and result[QUERY] == []
    _wire(monkeypatch, "", "")
    result = _read()
    assert not result["complete"] and result["status"] == "incomplete"


@pytest.mark.parametrize("config,leases", [
    (CONFIG[:-4], LIST), (CONFIG, LIST[:-8]), (CONFIG, LIST.replace("Jan", "Xxx")),
    (CONFIG, LIST.replace("10:02", "25:02")), (CONFIG, LIST.replace("host01", "port2")),
    (CONFIG, LIST.replace("6    ", "8    ")), (_config([(1, 6), (6, 8)]), LIST),
    (_config([(9, 2)]), LIST), (_config([(1, 10)], [(7, 5)]), LIST),
    (_config([(1, 10)], actions=[(3, "other")]), LIST),
])
def test_ambiguous_ranges_have_no_estimate(monkeypatch, config, leases):
    _wire(monkeypatch, config, leases)
    result = _read()
    assert result["status"] == "incomplete" and not result["complete"]
    assert result[QUERY] and all("free_dynamic" not in row and "usage_percent" not in row for row in result[QUERY])


def test_disabled_and_large_ranges():
    disabled = CONFIG.replace("edit 6", "edit 6\nset status disable")
    rows, complete = dhcp_capacity._project(disabled, "", "root", NOW)
    assert complete and rows[0]["status"] == "disabled"
    assert not {"free_dynamic", "usage_percent"} & rows[0].keys()
    large = CONFIG.replace("192.0.2.2\n", "0.0.0.0\n").replace("192.0.2.254", "255.255.255.255")
    rows, complete = dhcp_capacity._project(large, LIST, "root", NOW)
    assert complete and rows[0]["free_dynamic"] == 2**32 - 3


def test_pages_reuse_only_the_aggregate(monkeypatch):
    calls = _wire(monkeypatch, _config([(ip, ip) for ip in range(1, 18)]))
    result = _read(size=1000)
    assert not result["complete"] and result["next_offset"]
    seen = []
    while True:
        assert result[QUERY] == [json.loads(line) for line in result["untrusted_device_output"].splitlines()]
        seen.extend(row["range_id"] for row in result[QUERY])
        if not result["next_offset"]:
            break
        assert "host02" not in str(engine._SSH_PAGE_CACHE)
        result = _read(offset=result["next_offset"], size=1000, digest=result["content_sha256"])
        assert result["pagination_source"] == "cached"
    assert seen == list(range(1, 18)) and result["complete"] and len(calls) == 4


def test_enrolled_second_vdom_uses_one_session(device):  # noqa: F811
    prompt = f"FortiGate-60F ({VD1}) # "
    replay = device("521-A-vd1-arp", status=VD1_STATUS, override={
        (prompt, SHOW): (CONFIG, prompt), (prompt, LEASES): (LIST, prompt)})
    result = _read(fortigate(*ENABLED, vdoms=(VD1,)))
    assert result["complete"] and result[QUERY][0]["vdom"] == VD1 and result["vdom_index"] == 3
    assert replay.sessions == 1 and not replay.unexpected
    assert replay.sent == ["config vdom", "edit " + VD1, SHOW, "end", "config vdom", "edit " + VD1, LEASES, "end"]


def test_changed_vdom_never_joins(monkeypatch):
    _wire(monkeypatch, statuses=(ROOT_STATUS, VD1_STATUS))
    scopes = []

    def capture(auth, platform, found, commands):
        scopes.append(found["vdom"])
        return 0, {(SHOW,): CONFIG, (LEASES,): LIST}[commands]

    monkeypatch.setattr(engine, "_context_read", capture)
    result = _read(fortigate(*ENABLED, vdoms=("root", VD1)))
    assert scopes == ["root", VD1]
    assert not result["ok"] and result["error_code"] == "vdom_unverified" and QUERY not in result


def _policy(enabled):
    scope = SimpleNamespace(egress={"tcp_ports": [22], "tcp_port_ranges": []}, ssh_platform="fortinet",
                            catalog_platform=lambda: "fortinet", enabled_queries=enabled, read_inventory={})
    args = proxy.Proxy._validate_tool_arguments("ssh_read", {"target": "wire-test", "platform": "fortinet",
                                                             "query": QUERY})
    proxy.Proxy._authorize_tool("ssh_read", args, SimpleNamespace(port=22), scope)
    return scope, args


@pytest.mark.parametrize("missing", ENABLED)
def test_all_three_permissions_are_required_before_connecting(monkeypatch, missing):
    calls = _wire(monkeypatch)
    enabled = tuple(name for name in ENABLED if name != missing)
    with pytest.raises(proxy.PolicyScopeError):
        _policy(enabled)
    with pytest.raises(engine.PolicyScopeError):
        _read(fortigate(*enabled))
    assert not calls


def test_cost_and_no_generic_sequence():
    scope, args = _policy(ENABLED)
    assert proxy.Proxy._rate_cost("ssh_read", None, scope, args) == 2
    for name in ENABLED[1:]:
        assert proxy.Proxy._rate_cost("ssh_read", None, scope, {**args, "query": name}) == 1
    with pytest.raises(ValueError):
        commands.require_fortinet_sequence((SHOW, LEASES))


@pytest.mark.parametrize("source", (SHOW, LEASES))
def test_refusal_does_not_echo_either_capture(monkeypatch, source):
    refused = "Command fail. Return code -61\n"
    calls = _wire(monkeypatch, refused if source == SHOW else CONFIG, refused if source == LEASES else LIST)
    result = _read()
    assert not result["ok"] and not result["complete"] and calls[-1] == source
    assert "untrusted_device_output" not in result and QUERY not in result


@pytest.mark.parametrize("phase", ["preflight", "identity", "config", "leases", "cleanup", "parse", "postflight"])
def test_one_deadline_including_cleanup(monkeypatch, phase):
    _wire(monkeypatch)
    clock = [0.0]
    timeouts = []
    monkeypatch.setattr(engine.time, "monotonic", lambda: clock[0])
    operation = engine._fortinet_operation
    project = dhcp_capacity._project

    def advance(step):
        if step == phase:
            clock[0] = 55.0

    @contextmanager
    def controlled(auth, *, finish=False):
        outermost = engine._FORTINET_READER.get() is None
        with operation(auth, finish=finish) as reader:
            if finish:
                advance("preflight")
            yield reader
        if finish:
            advance("cleanup")
        if outermost:
            advance("postflight")

    def reply(auth, platform, command):
        timeouts.append(engine._read_timeout(60))
        clock[0] += 5
        advance({engine._IDENTITY_COMMAND: "identity", SHOW: "config", LEASES: "leases"}[command])
        return 0, {engine._IDENTITY_COMMAND: STATUS, SHOW: CONFIG, LEASES: LIST}[command]

    def parse(*args):
        advance("parse")
        return project(*args)

    monkeypatch.setattr(engine, "_fortinet_operation", controlled)
    monkeypatch.setattr(engine, "read_from_device", reply)
    monkeypatch.setattr(dhcp_capacity, "_project", parse)
    result = _read()
    assert not result["ok"] and not result["complete"] and result["status"] == "incomplete"
    expected = {"preflight": 0, "identity": 1, "config": 2}.get(phase, 4)
    assert timeouts == [52, 47, 42, 37][:expected]
    assert engine._OVERVIEW_BUDGET.get() is None and page_fortinet.CAPACITY_READER.get() is None


@pytest.mark.parametrize("phase", ["spacing", "login", "second_identity", "success"])
def test_real_transport_budget_reaches_pacing_login_and_each_command(monkeypatch, phase):
    from support.virtual_clock import Clock, install

    clock = Clock(100)
    install(monkeypatch, clock)
    monkeypatch.setattr(engine.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(engine, "record", lambda *args, **fields: None)
    auth = fortigate(*ENABLED)
    events = []
    with engine._paced_connection(auth.host, auth.port, "fortinet"):
        pass

    def sleep(seconds):
        clock.sleep(seconds)
        if phase == "spacing":
            clock.advance(47)

    def run(command, *, timeout_seconds, **options):
        events.append((command, timeout_seconds))
        if phase == "second_identity" and len(events) == 4:
            clock.advance(timeout_seconds)
            raise TimeoutError
        clock.advance(3)
        text = {engine._IDENTITY_COMMAND: STATUS, SHOW: CONFIG, LEASES: LIST}[command]
        return SimpleNamespace(rc=0, stdout=text.encode(), continuation=False)

    @contextmanager
    def session(*args, connect_timeout_seconds, **kwargs):
        events.append(("login", connect_timeout_seconds))
        if phase == "login":
            raise TimeoutError
        clock.advance(10)
        try:
            yield SimpleNamespace(run=run)
        finally:
            events.append(("close", clock.now))

    monkeypatch.setattr(engine, "_sleep", sleep)
    monkeypatch.setattr(engine.core_session, "fortinet_session", session)
    result = _read(auth)
    assert clock.sleeps == [5]
    if phase == "success":
        assert result["complete"] and result[QUERY][0]["free_dynamic"] == 250
        assert events == [("login", 20), (engine._IDENTITY_COMMAND, 37), (SHOW, 34),
                          (engine._IDENTITY_COMMAND, 31), (LEASES, 28), ("close", 127)]
    else:
        assert not result["ok"] and not result["complete"] and result["status"] == "incomplete"
        assert not any(command == LEASES for command, _ in events)
        if phase == "spacing":
            assert not events
        elif phase == "login":
            assert events == [("login", 20)]
        else:
            assert events[-1] == ("close", 152)


def test_interface_does_not_carry_client_identifiers(monkeypatch):
    _wire(monkeypatch, CONFIG.replace("host01", "00:00:5e:00:53:01"), "")
    result = _read()
    assert not result["complete"] and "00:00:5e" not in json.dumps(result)


def test_unbound_engine_call_cannot_fall_back_to_server_configuration(monkeypatch):
    calls = _wire(monkeypatch)
    result = engine.ssh_read(fortigate(*ENABLED), "fortinet", QUERY, None, 0, 16000)
    assert not calls and not result["ok"] and not result["complete"] and "untrusted_device_output" not in result


def test_servers_with_the_same_range_id_keep_separate_counts(monkeypatch):
    first = _config([(1, 10)], actions=[(3, "reserved")])
    second = _config([(21, 30)], [(22, 23)]).replace("edit 6", "edit 7").replace("host01", "port2")
    config = first.removesuffix("end\n") + second.removeprefix("config system dhcp server\n")
    leases = _leases(3, 5) + _leases(24).replace("host01", "port2").replace("6    ", "7    ")
    _wire(monkeypatch, config, leases)
    result = _read()
    assert result["complete"]
    assert [(r["server_id"], r["interface"], r["range_id"], r["active_leases"], r["reserved"],
             r["excluded"], r["free_dynamic"]) for r in result[QUERY]] == [
        (6, "host01", 1, 2, 1, 0, 8), (7, "port2", 1, 1, 0, 2, 7)]
