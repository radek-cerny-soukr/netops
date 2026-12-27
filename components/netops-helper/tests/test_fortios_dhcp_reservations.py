"""DHCP server reservations of a FortiGate: ssh_read dhcp_reservations.

Real read-only captures of a FortiGate-60F, FortiOS 7.6.9 build3752 (anonymised, see the README next to the
fixtures). The SSH transport is faked; the captured text goes through the proxy argument checks, the real engine and
the parser. Variants made by cutting or editing a capture are marked as derived.
"""
from __future__ import annotations

from dataclasses import replace
import ipaddress
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import FORTIOS_STATUS, PASSWORD, _target
from netops_core import security_modes
from netops_core.plugins.ft.read import fortios_monitoring
from netops_helper import disclosure, engine, proxy, read_visibility
from netops_core.plugins.ft.read.query_catalog.fortinet import QUERIES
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


def _config(servers):
    """Synthetic `show system dhcp server` text. A server is (id, interface, [(start, end)], [(ip, mac)])."""
    lines = ["config system dhcp server"]
    for server_id, interface, ranges, reservations in servers:
        lines += [f"    edit {server_id}", "        set default-gateway 192.0.2.1", "        set netmask 255.255.255.0",
                  f'        set interface "{interface}"', "        config ip-range"]
        for number, (start, end) in enumerate(ranges, 1):
            lines += [f"            edit {number}", f"                set start-ip {start}",
                      f"                set end-ip {end}", "            next"]
        lines.append("        end")
        if reservations:
            lines.append("        config reserved-address")
            for number, (ip, mac) in enumerate(reservations, 1):
                lines += [f"            edit {number}", f"                set ip {ip}", f"                set mac {mac}",
                          "            next"]
            lines.append("        end")
        lines.append("    next")
    return "\n".join([*lines, "end"]) + "\n"


def _ranges(count):
    return [(f"192.0.2.{40 + 2 * number}", f"192.0.2.{41 + 2 * number}") for number in range(1, count + 1)]


def _padded_config(line_bytes, filler="x"):
    """Two servers; the JSON line of the first one is exactly `line_bytes` long including its LF."""
    for size in range(1, 400):
        for extra in ("", "x"):
            text = _config([(1, filler * size + extra, _ranges(12), []), (2, "second", _ranges(1), [])])
            first = fortios_monitoring.project(QUERY, text)[0].split("\n")[0]
            if len(first.encode()) + 1 == line_bytes:
                return text
    raise AssertionError("no padding gives the line length")


def _walk(fetch, max_pages, total_bytes):
    """All pages of one text. Ends within `max_pages` and never beyond `total_bytes`, otherwise the test fails."""
    pages, offset, digest = [], 0, None
    for _ in range(max_pages):
        page = fetch(offset, digest)
        pages.append(page)
        next_offset = page["next_offset"]
        if next_offset is None:
            return pages
        assert type(next_offset) is int
        assert next_offset == offset + page["returned_bytes"] > offset
        assert next_offset <= total_bytes, f"paging runs past the end of the text ({total_bytes} bytes)"
        offset, digest = next_offset, page["content_sha256"]
    pytest.fail(f"paging did not end within {max_pages} pages (the whole text has {total_bytes} bytes)")


def _pages(max_bytes):
    # A page holds at least one whole line, so the whole text has at most as many pages as lines.
    whole = _read(max_bytes=48_000)
    return _walk(lambda offset, digest: _read(offset=offset, max_bytes=max_bytes, digest=digest),
                 whole["untrusted_device_output"].count("\n"), whole["total_bytes"])


def test_the_page_walk_fails_explicitly_when_the_paging_never_ends():
    # An endless pager: every page returns 10 bytes and names a next offset, there is never a last page.
    def endless(offset, digest):
        return {"returned_bytes": 10, "next_offset": offset + 10, "content_sha256": "x"}

    with pytest.raises(pytest.fail.Exception, match="did not end within 5 pages"):
        _walk(endless, 5, 1_000_000)
    # A pager that stays within the text but has no end is stopped by the page limit; one that runs past the end by the offset check.
    with pytest.raises(AssertionError, match="runs past the end of the text"):
        _walk(endless, 500, 50)


@pytest.mark.parametrize("continuations", [(0,), (1, 0), ("1",), (1.0,), (True,)])
def test_the_page_walk_rejects_an_invalid_offset_before_fetching_again(continuations):
    offsets = iter(continuations)

    def fetch(offset, digest):
        return {"returned_bytes": 1, "next_offset": next(offsets), "content_sha256": "x"}

    with pytest.raises(AssertionError):
        _walk(fetch, 3, 3)


@pytest.mark.parametrize("count", [12, 16])
def test_ranges_of_a_server_are_paged_in_whole_lines_or_refused_never_cut(monkeypatch, count):
    text = _config([(1, "internal", _ranges(count), [("192.0.2.9", "00:00:5e:00:53:09")]), (2, "dmz", _ranges(2), [])])
    _fake(monkeypatch, text)
    whole = _read(max_bytes=48_000)
    full = whole["untrusted_device_output"]
    first_line = len(full.split("\n")[0].encode()) + 1
    if first_line > 1_000:
        # The server line does not fit one page: refused with its offset, not returned as a piece of JSON.
        with pytest.raises(ValueError, match=r"record at offset 0 is longer than max_bytes"):
            _read(max_bytes=1_000)
        return
    pages = _pages(1_000)
    assert len(pages) > 1
    assert "".join(page["untrusted_device_output"] for page in pages) == full
    assert {page["content_sha256"] for page in pages} == {whole["content_sha256"]}
    assert pages[-1]["complete"] is True and pages[-1]["next_offset"] is None
    assert sum(page["returned_bytes"] for page in pages) == whole["total_bytes"]
    for page in pages:
        assert page["untrusted_device_output"].endswith("\n")
        _records(page)  # every page is whole JSON lines


@pytest.mark.parametrize(("delta", "fits"), [(-1, True), (0, True), (1, False)])
def test_a_record_ending_one_byte_inside_or_outside_the_page_limit(monkeypatch, delta, fits):
    # The first JSON line plus its LF is 1000 bytes (-1, +1): the LF is the last byte of the page, inside or outside.
    _fake(monkeypatch, _padded_config(1_000 + delta))
    if not fits:
        with pytest.raises(ValueError, match="longer than max_bytes"):
            _read(max_bytes=1_000)
        return
    pages = _pages(1_000)
    assert pages[0]["returned_bytes"] == 1_000 + delta and pages[0]["next_offset"] == 1_000 + delta
    assert [row["server_id"] for page in pages for row in _records(page) if row["record"] == "server"] == [1, 2]


def test_multibyte_text_is_paged_in_whole_lines_and_a_multibyte_line_over_the_limit_is_refused(monkeypatch):
    # Derived: "ž" and "ů" are two bytes each.
    _fake(monkeypatch, _padded_config(1_002, filler="ž"))
    with pytest.raises(ValueError, match="longer than max_bytes"):
        _read(max_bytes=1_000)
    reservations = [(f"192.0.2.{number}", f"00:00:5e:00:53:{number:02x}") for number in range(1, 30)]
    text = _config([(1, "internal", _ranges(2), reservations)]).replace(
        "set mac ", 'set description "žluťoučký kůň"\n                set mac ')
    _fake(monkeypatch, text)
    full = _read(max_bytes=48_000)["untrusted_device_output"]
    pages = _pages(1_000)
    assert len(pages) > 2 and "".join(page["untrusted_device_output"] for page in pages) == full
    assert all(page["untrusted_device_output"].endswith("\n") and len(page["untrusted_device_output"].encode())
               <= 1_000 for page in pages)


def test_an_offset_inside_a_record_is_refused(monkeypatch):
    _fake(monkeypatch, _config([(1, "internal", _ranges(6), []), (2, "dmz", _ranges(6), []),
                                (3, "wan", _ranges(6), [])]))
    first = _read(max_bytes=1_000)
    assert first["next_offset"] is not None
    for offset in (first["next_offset"] - 1, first["next_offset"] + 3):
        with pytest.raises(ValueError, match="not a record boundary"):
            _read(offset=offset, max_bytes=1_000, digest=first["content_sha256"])
    second = _read(offset=first["next_offset"], max_bytes=1_000, digest=first["content_sha256"])
    assert _records(second)[0]["record"] in {"server", "reservation"}


def test_a_page_limit_returns_whole_records_and_marks_the_page_incomplete(monkeypatch):
    _fake(monkeypatch, RESERVED)
    whole = _records(_read())
    pages = _pages(1_000)
    assert len(pages) > 1 and pages[-1]["complete"] is True
    assert all(page["untrusted_device_output"].endswith("\n") for page in pages)
    assert all(page["complete"] is False for page in pages[:-1])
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


def _server_with(block, count):
    """One synthetic server with `count` copies of the named block (ip-range, exclude-range, reserved-address)."""
    text = _config([(1, "internal", _ranges(1), [("192.0.2.9", "00:00:5e:00:53:09")]), (2, "dmz", _ranges(1), [])])
    lines = text.splitlines()
    if block == "exclude-range":
        end = lines.index("        end", lines.index("        config ip-range"))
        lines[end + 1:end + 1] = ["        config exclude-range", "            edit 1",
                                  "                set start-ip 192.0.2.50", "                set end-ip 192.0.2.60",
                                  "            next", "        end"]
    first = lines.index("        config " + block)
    stop = lines.index("        end", first)
    copy = lines[first:stop + 1]
    return "\n".join([*lines[:first], *copy * count, *lines[stop + 1:]]) + "\n"


@pytest.mark.parametrize("block", ["ip-range", "exclude-range", "reserved-address"])
def test_a_repeated_block_of_a_server_is_incomplete_and_not_merged(monkeypatch, block):
    _fake(monkeypatch, _server_with(block, 1))
    one = _read()
    assert one["complete"] is True and one["status"] == "ok" and one["coverage"]["unparsed_entries"] == 0
    assert [row["server_id"] for row in _records(one) if row["record"] == "server"] == [1, 2]
    _fake(monkeypatch, _server_with(block, 2))
    two = _read()
    assert two["complete"] is False and two["status"] == "unparsed" and two["coverage"]["unparsed_entries"] >= 1
    # The server with the repeated block is not returned, whole or merged; the other server is.
    assert [row["server_id"] for row in _records(two) if row["record"] == "server"] == [2]
    assert all(row["server_id"] != 1 for row in _records(two))
    assert [line.strip() for line in two["coverage"]["unparsed_lines_text"]].count("config " + block) >= 1


def test_a_repeated_block_that_is_not_projected_stays_ignored(monkeypatch):
    # `options` is not projected; two blocks of it do not make the reply incomplete.
    text = _server_with("ip-range", 1).replace(
        "    next\n    edit 2", "        config options\n            edit 1\n                set code 3\n"
        "            next\n        end\n        config options\n            edit 1\n"
        "                set code 6\n            next\n        end\n    next\n    edit 2", 1)
    _fake(monkeypatch, text)
    result = _read()
    assert result["complete"] is True and [row["server_id"] for row in _records(result)
                                           if row["record"] == "server"] == [1, 2]


def _reservation_variant(edit):
    return edit(_config([(1, "internal", _ranges(1), [("192.0.2.9", "00:00:5e:00:53:09")]),
                         (2, "dmz", _ranges(1), [("192.0.2.10", "00:00:5e:00:53:0a")])]))


@pytest.mark.parametrize("mask", ["0.0.0.0", "255.255.254.0", "255.255.255.0", "255.255.255.254", "255.255.255.255", None])
def test_contiguous_or_omitted_netmask_keeps_the_server_and_reservation(monkeypatch, mask):
    line = "" if mask is None else f"        set netmask {mask}\n"
    _fake(monkeypatch, _reservation_variant(lambda text: text.replace("        set netmask 255.255.255.0\n", line, 1)))
    result = _read()
    assert result["complete"] is True and result["status"] == "ok"
    assert result["coverage"]["complete"] is True and result["coverage"]["parsed_records"] == 4
    server, reservation, _, _ = _records(result)
    assert server["netmask"] == mask and server["reservations"] == 1
    assert server["default_gateway"] == "192.0.2.1" and reservation["ip"] == "192.0.2.9"


@pytest.mark.parametrize("mask", [
    str(ipaddress.IPv4Address(0xFF00FF00)),  # Noncontiguous mask, not a documentation address.
    "0.0.0.255", "255.255.255.256", "255.255.255.00",
])
def test_invalid_netmask_drops_only_its_server_and_reservations(monkeypatch, mask):
    _fake(monkeypatch, _reservation_variant(lambda text: text.replace("255.255.255.0", mask, 1)))
    result = _read()
    assert result["complete"] is False and result["status"] == "unparsed"
    coverage = result["coverage"]
    assert coverage["complete"] is False and coverage["parsed_records"] == 2
    assert [line.strip() for line in coverage["unparsed_lines_text"]] == ["edit 1", f"set netmask {mask}"]
    server, reservation = _records(result)
    assert server["server_id"] == reservation["server_id"] == 2
    assert server["reservations"] == 1 and reservation["ip"] == "192.0.2.10"


@pytest.mark.parametrize("side", ["before", "after"])
def test_unknown_reservation_block_either_side_of_a_page_boundary(monkeypatch, side):
    reservations = [(f"192.0.2.{i}", f"00:00:5e:00:53:{i:02x}") for i in range(1, 16)]
    text = _config([(1, "internal", _ranges(1), reservations)])
    _fake(monkeypatch, text)
    control = _pages(1_000)
    assert control[-1]["complete"] is True
    expected = [row for page in control for row in _records(page)]
    assert [row["id"] for row in expected[1:]] == list(range(1, 16))
    # Locate the boundary on the intact capture before removing a record shifts the page breaks.
    target = _records(control[0])[-1] if side == "before" else _records(control[1])[0]
    mac = f'                set mac {target["mac"]}\n'
    block = ("                config future\n                    edit 1\n"
             "                        config nested\n                            edit 2\n"
             "                            next\n                        end\n                    next\n                end\n")
    _fake(monkeypatch, text.replace(mac, mac + block, 1))
    whole = _read()
    assert whole["status"] == "unparsed" and whole["complete"] is False
    coverage = whole["coverage"]
    assert coverage["complete"] is False and coverage["parsed_records"] == 15
    assert coverage["unparsed_entries"] == 2
    assert [line.strip() for line in coverage["unparsed_lines_text"]] == [f'edit {target["id"]}', "config future"]
    expected.remove(target)
    expected[0]["reservations"] = 14
    assert _records(whole) == expected
    pages = _pages(1_000)
    assert len(pages) > 1 and "".join(page["untrusted_device_output"] for page in pages) == whole["untrusted_device_output"]
    for page in pages:
        assert page["status"] == "unparsed" and page["complete"] is False
        assert page["coverage"] == coverage


def test_unclosed_reservation_block_reports_its_start_and_keeps_only_closed_servers(monkeypatch):
    mac = "                set mac 00:00:5e:00:53:0a\n"
    cut = _reservation_variant(lambda text: text.partition(mac)[0] + mac + "                config future\n")
    _fake(monkeypatch, cut)
    result = _read()
    assert result["status"] == "unparsed" and result["complete"] is False
    coverage = result["coverage"]
    assert coverage["complete"] is False and coverage["parsed_records"] == 2
    assert [line.strip() for line in coverage["unparsed_lines_text"]] == ["config future"]
    server, reservation = _records(result)
    assert server["server_id"] == reservation["server_id"] == 1
    assert server["reservations"] == 1 and reservation["ip"] == "192.0.2.9"


def test_ten_digit_reservation_id_is_accepted_once_per_server(monkeypatch):
    text = _config([(1, "internal", [], [("192.0.2.9", "00:00:5e:00:53:09"), ("192.0.2.10", "00:00:5e:00:53:0a")]),
                    (2, "dmz", [], [("192.0.2.11", "00:00:5e:00:53:0b")])])
    text = text.replace("edit 1\n                set ip", "edit 9999999999\n                set ip")
    _fake(monkeypatch, text)
    control = _read()
    assert control["complete"] is True and control["coverage"]["parsed_records"] == 5
    assert [row["id"] for row in _records(control) if row["record"] == "reservation"] == [9999999999, 2, 9999999999]
    _fake(monkeypatch, text.replace("edit 2\n                set ip", "edit 9999999999\n                set ip"))
    result = _read()
    assert result["status"] == "unparsed" and result["complete"] is False
    assert result["coverage"]["parsed_records"] == 2
    assert _records(result) == _records(control)[-2:]


@pytest.mark.parametrize(("name", "edit", "dropped_lines"), [
    # Each variant damages the reservation of server 1 in one way only; the other server stays whole.
    ("unknown key beside a valid MAC",
     lambda text: text.replace("                set mac 00:00:5e:00:53:09\n",
                               "                set mac 00:00:5e:00:53:09\n                set vci-match enable\n"),
     ["edit 1", "set vci-match enable"]),
    ("missing MAC", lambda text: text.replace("                set mac 00:00:5e:00:53:09\n", ""), ["edit 1"]),
    ("option 82 instead of a MAC",
     lambda text: text.replace("                set mac 00:00:5e:00:53:09\n",
                               "                set type option82\n"), ["edit 1", "set type option82"]),
    ("malformed MAC", lambda text: text.replace("00:00:5e:00:53:09", "00:00:5e:00:53"), ["edit 1", "set mac 00:00:5e:00:53"]),
])
def test_a_reservation_that_is_not_a_plain_mac_reservation_is_dropped_and_named(monkeypatch, name, edit,
                                                                              dropped_lines):
    _fake(monkeypatch, _reservation_variant(edit))
    result = _read()
    assert result["complete"] is False and result["status"] == "unparsed", name
    unparsed = [line.strip() for line in result["coverage"]["unparsed_lines_text"]]
    assert sorted(unparsed) == sorted(dropped_lines), name
    reservations = [row for row in _records(result) if row["record"] == "reservation"]
    assert [(row["server_id"], row["ip"]) for row in reservations] == [(2, "192.0.2.10")], name
    # The count of the server says one reservation less, so the dropped one is not counted as present.
    assert [row["reservations"] for row in _records(result) if row["record"] == "server"] == [0, 1], name


def test_a_mac_reservation_with_its_type_is_complete(monkeypatch):
    _fake(monkeypatch, _reservation_variant(lambda text: text.replace(
        "                set mac 00:00:5e:00:53:09\n", "                set type mac\n                set mac 00:00:5e:00:53:09\n")))
    result = _read()
    assert result["complete"] is True and result["coverage"]["unparsed_entries"] == 0


@pytest.mark.parametrize(("name", "reversed_ranges"), [("show_before.txt", 3), ("show_reserved.txt", 3)])
def test_ranges_of_the_real_captures_are_kept_exactly_as_printed(monkeypatch, name, reversed_ranges):
    # The anonymisation did not keep the order of the addresses of later networks: 6 of the 13 ranges of both
    # captures print the end before the start. They are returned as printed, not swapped or dropped.
    text = (REAL / name).read_text()
    printed = list(zip(re.findall(r"set start-ip (\S+)", text), re.findall(r"set end-ip (\S+)", text)))
    assert sum(ipaddress.ip_address(a) > ipaddress.ip_address(b) for a, b in printed) == reversed_ranges
    _fake(monkeypatch, text)
    result = _read()
    assert result["complete"] is True
    parsed = [(item["start_ip"], item["end_ip"]) for row in _records(result) if row["record"] == "server"
              for item in row["ip_ranges"] + row["exclude_ranges"]]
    assert parsed == printed


def test_servers_ranges_and_reservations_keep_their_printed_order(monkeypatch):
    # Synthetic: identifiers and addresses neither ascending nor sorted; the output follows the device text.
    servers = [(7, "wan", [("192.0.2.90", "192.0.2.99"), ("192.0.2.10", "192.0.2.20"), ("192.0.2.50", "192.0.2.60")],
                [("192.0.2.30", "00:00:5e:00:53:30"), ("192.0.2.5", "00:00:5e:00:53:05")]),
               (2, "lan", [("203.0.113.9", "203.0.113.1")], [])]
    _fake(monkeypatch, _config(servers))
    result = _read()
    records = _records(result)
    assert result["complete"] is True
    assert [(row["record"], row["server_id"]) for row in records] == [
        ("server", 7), ("reservation", 7), ("reservation", 7), ("server", 2)]
    assert [(item["id"], item["start_ip"], item["end_ip"]) for item in records[0]["ip_ranges"]] == [
        (1, "192.0.2.90", "192.0.2.99"), (2, "192.0.2.10", "192.0.2.20"), (3, "192.0.2.50", "192.0.2.60")]
    assert [row["ip"] for row in records if row["record"] == "reservation"] == ["192.0.2.30", "192.0.2.5"]
    assert records[3]["ip_ranges"] == [{"id": 1, "start_ip": "203.0.113.9", "end_ip": "203.0.113.1"}]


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
