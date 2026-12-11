"""DHCP server reservations of a FortiGate: ssh_read dhcp_reservations.

Real read-only captures of a FortiGate-60F, FortiOS 7.6.9 build3752 (anonymised, see the README next to the
fixtures). The SSH transport is faked; the captured text goes through the proxy argument checks, the real engine and
the parser. Variants made by cutting or editing a capture are marked as derived.
"""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import FORTIOS_STATUS, PASSWORD, _target
from netops_core import security_modes
from netops_helper import disclosure, engine, fortios_monitoring, proxy, read_visibility
from netops_helper.query_catalog.fortinet import QUERIES
from netops_helper.read_policy import _validate_query_command
from test_fortios_multivdom import device, fortigate  # noqa: F401  (pytest fixture and target helper)

QUERY = "dhcp_reservations"
COMMAND = "show system dhcp server"
REAL = Path(__file__).parent / "fixtures/real/fortinet/fortigate60f_7.6.9_dhcp_reservations"
RESERVED = (REAL / "show_reserved.txt").read_text()
BEFORE = (REAL / "show_before.txt").read_text()
LEASES = (REAL / "lease_list_reserved.txt").read_text()
REFUSED = (REAL / "show_refused_derived.txt").read_text()
STANDARD = disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "standard"})
STRICT = disclosure.Input({"schema": security_modes.SCHEMA})


def _fake(monkeypatch, body, rc=0):
    sent = []

    def fake_read(auth, platform, command, **_):
        sent.append(command)
        if command == engine._IDENTITY_COMMAND:
            return 0, FORTIOS_STATUS
        return rc, body[command] if isinstance(body, dict) else body

    monkeypatch.setattr(engine, "read_from_device", fake_read)
    monkeypatch.setattr(engine, "record", lambda event, **fields: None)
    return sent


def _read(query=QUERY, offset=0, max_bytes=16_000, digest=None, mode=STANDARD):
    """The public path: proxy argument validation and authorization, then the Helper read in a disclosure mode."""
    if not offset:
        engine._SSH_PAGE_CACHE.clear()
    auth = replace(_target("fortinet", query), enabled_queries=(query,))
    scope = SimpleNamespace(egress={"tcp_ports": [22], "tcp_port_ranges": []}, ssh_platform="fortinet",
                            catalog_platform=lambda: "fortinet", enabled_queries=(query,), read_inventory={})
    args = proxy.Proxy._validate_tool_arguments("ssh_read", {"target": auth.alias, "platform": "fortinet",
                                                             "query": query})
    proxy.Proxy._authorize_tool("ssh_read", args, SimpleNamespace(port=22), scope)
    with disclosure.use(mode):
        return read_visibility.ssh_read(auth, "wire-test", "fortinet", args["query"], None, offset, max_bytes, digest)


def _records(result):
    return [json.loads(line) for line in result["untrusted_device_output"].splitlines()]


def test_catalogue_entry_is_a_fixed_read_only_template_registered_in_the_proxy():
    query = QUERIES[QUERY]
    assert (query.command, dict(query.slots), query.high_volume, query.empty_allowed, query.visibility) == (
        COMMAND, {}, True, False, "facts")
    _validate_query_command("fortinet", query.command)
    assert QUERY in proxy.READ_QUERY_NAMES["fortinet"]
    assert QUERY not in proxy.READ_QUERY_SLOTS["fortinet"]
    assert QUERY in fortios_monitoring.QUERIES
    # Leases and the ARP table stay queries of their own.
    assert {"dhcp_leases", "dhcp_leases_all", "arp_table"} <= set(QUERIES)
    for command in ("show system dhcp server 1", "show full-configuration system dhcp server",
                    "config system dhcp server"):
        with pytest.raises(RuntimeError):
            _validate_query_command("fortinet", command)


def test_servers_pools_and_reservations_are_whole_json_records_without_configuration_text(monkeypatch):
    sent = _fake(monkeypatch, RESERVED)
    result = _read()
    assert sent == [engine._IDENTITY_COMMAND, COMMAND]
    assert result["ok"] is True and result["complete"] is True and result["status"] == "ok"
    assert result["coverage"]["complete"] and result["coverage"]["unparsed_entries"] == 0
    text = result["untrusted_device_output"]
    assert "config " not in text and "set " not in text and "dns-service" not in text
    records = _records(result)
    servers = [row for row in records if row["record"] == "server"]
    reservations = [row for row in records if row["record"] == "reservation"]
    assert result["coverage"]["parsed_records"] == len(records) == 8
    assert [row["server_id"] for row in servers] == [1, 2, 3, 4, 5, 6]
    assert [row["interface"] for row in servers] == [
        "internal", "fortilink", "quarantine", "rspan", "nac_segment", "_default"]
    # Two pools on one server, the configured gateway and netmask, defaults that `show` does not print.
    rspan = servers[3]
    assert rspan == {
        "record": "server", "server_id": 4, "interface": "rspan", "status": "enable", "netmask": "255.255.255.0",
        "default_gateway": "203.0.113.253",
        "ip_ranges": [{"id": 1, "start_ip": "203.0.113.252", "end_ip": "203.0.113.243"},
                      {"id": 2, "start_ip": "203.0.113.242", "end_ip": "203.0.113.251"}],
        "exclude_ranges": [], "reservations": 1}
    # Servers without a reservation are listed with a count of zero.
    assert [row["reservations"] for row in servers] == [0, 0, 0, 1, 0, 1]
    assert reservations == [
        {"record": "reservation", "server_id": 4, "interface": "rspan", "id": 1, "ip": "203.0.113.241",
         "mac": "00:00:5e:00:53:02", "action": "reserved", "description": "netops temporary reservation"},
        {"record": "reservation", "server_id": 6, "interface": "_default", "id": 1, "ip": "203.0.113.244",
         "mac": "00:00:5e:00:53:01", "action": "reserved", "description": "port-desc-01"},
    ]
    # Each record follows its server.
    assert records.index(reservations[0]) == records.index(rspan) + 1
    assert PASSWORD not in json.dumps(result)


def test_a_reservation_without_a_lease_is_listed_and_the_lease_read_is_unchanged(monkeypatch):
    _fake(monkeypatch, {COMMAND: RESERVED, "execute dhcp lease-list": LEASES})
    reservations = [row for row in _records(_read()) if row["record"] == "reservation"]
    leases = _read("dhcp_leases_all")
    assert leases["ok"] is True and leases["dhcp_leases"]["state"] == "ok"
    leased = {(row["ip"], row["mac"]) for row in leases["dhcp_leases"]["leases"]}
    assert leased == {("198.51.100.2", "00:00:5e:00:53:03")}
    assert all((row["ip"], row["mac"]) not in leased for row in reservations) and len(reservations) == 2
    assert "dhcp_leases" not in _read()


def test_the_state_before_the_test_reservation_has_one_pool_per_server(monkeypatch):
    _fake(monkeypatch, BEFORE)
    result = _read()
    assert result["ok"] and result["complete"] and result["status"] == "ok"
    records = _records(result)
    assert [len(row["ip_ranges"]) for row in records if row["record"] == "server"] == [1] * 6
    assert [(row["server_id"], row["ip"]) for row in records if row["record"] == "reservation"] == [
        (6, "203.0.113.244")]


def test_the_default_strict_mode_returns_the_same_records(monkeypatch):
    _fake(monkeypatch, RESERVED)
    standard = _read()
    # A security-modes document without a disclosure value: the default mode, strict.
    strict = _read(mode=STRICT)
    assert strict["strict_coverage"] == "facts"
    assert strict["untrusted_device_output"] == standard["untrusted_device_output"]
    assert strict["coverage"] == standard["coverage"] and strict["complete"] is True


def test_a_page_limit_returns_whole_records_and_marks_the_page_incomplete(monkeypatch):
    _fake(monkeypatch, RESERVED)
    whole = _records(_read())
    pages, offset, digest = [], 0, None
    while True:
        page = _read(offset=offset, max_bytes=1_000, digest=digest)
        pages.append(page)
        assert page["untrusted_device_output"].endswith("\n")
        if page["next_offset"] is None:
            break
        assert page["complete"] is False
        offset, digest = page["next_offset"], page["content_sha256"]
    assert len(pages) > 1 and pages[-1]["complete"] is True
    assert [row for page in pages for row in _records(page)] == whole


def test_a_reply_cut_short_returns_only_whole_servers_as_incomplete(monkeypatch):
    # Derived: the real capture cut inside server 5 (its pool table is not closed and the final `end` is missing).
    lines = RESERVED.splitlines(keepends=True)
    cut = "".join(lines[:lines.index("    edit 5\n") + 8])
    _fake(monkeypatch, cut)
    result = _read()
    assert result["ok"] is True and result["complete"] is False and result["status"] == "unparsed"
    records = _records(result)
    assert [row["server_id"] for row in records if row["record"] == "server"] == [1, 2, 3, 4]
    assert all(row["server_id"] != 5 for row in records)
    assert "config " not in result["untrusted_device_output"]


def test_an_unrecognized_reservation_field_drops_that_reservation_and_marks_it_incomplete(monkeypatch):
    # Derived: the real reservation of server 6 with an option-82 type instead of a MAC reservation.
    edited = RESERVED.replace('                set mac 00:00:5e:00:53:01\n',
                              '                set type option82\n')
    _fake(monkeypatch, edited)
    result = _read()
    assert result["complete"] is False and result["status"] == "unparsed"
    assert [line.strip() for line in result["coverage"]["unparsed_lines_text"]] == ["edit 1", "set type option82"]
    reservations = [row for row in _records(result) if row["record"] == "reservation"]
    assert [row["server_id"] for row in reservations] == [4]


def test_an_empty_server_table_is_empty_and_an_empty_reply_is_not(monkeypatch):
    # Derived: the header and the closing `end` of the real capture without its servers.
    _fake(monkeypatch, "config system dhcp server\nend\n")
    result = _read()
    assert result["ok"] is True and result["complete"] is True and result["status"] == "empty"
    assert result["untrusted_device_output"] == ""
    _fake(monkeypatch, "")
    result = _read()
    assert result["complete"] is False and result["status"] == "unparsed"


def test_a_refused_read_is_a_permission_refusal_not_an_empty_table(monkeypatch):
    _fake(monkeypatch, REFUSED)
    result = _read()
    assert result["ok"] is False and result["complete"] is False
    assert result["error_code"] in {"permission_denied", "device_cli_error"}
    assert "untrusted_device_output" not in result


def test_a_multi_vdom_read_runs_in_the_verified_vdom_context(device):  # noqa: F811
    prompt = "FortiGate-60F (root) # "
    replay = device("512-A-root-arp", override={(prompt, COMMAND): (RESERVED, prompt)})
    result = engine.ssh_read(fortigate(QUERY), "fortinet", QUERY, None, 0, 16000)
    assert result["ok"] is True and result["complete"] is True, result
    assert (result["vdom_mode"], result["vdom"], result["data_scope"]) == ("multiple", "root", "vdom")
    assert replay.sent == ["config vdom", "edit root", COMMAND, "end"] and replay.unexpected == []
    assert len(_records(result)) == 8
