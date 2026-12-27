"""Proof of address removal through the Netplan check account and safeguard."""

import json

import pytest

from netops_admin import access
from netops_admin.errors import Rejected
from test_linux_admin import (NETPLAN, Shell, addresses, approved, clean, enrolled, fake, linux_admin,  # noqa: F401
                              linux_netplan, lx_reads, request, runtime, steps, undo_change)  # noqa: F401

IP = "192.0.2.20"
KEY = f"eth1:{IP}/24"
REMOVED = {"kind": "address", "interface": "eth1", "address": f"{IP}/24", "present": False}
V4 = {"family": "inet", "local": IP, "prefixlen": 24}
V6 = {"family": "inet6", "local": "2001:db8::1", "prefixlen": 64}
EMPTY = {"ifname": "eth1", "addr_info": []}
LIVE = {**EMPTY, "addr_info": [V4]}
OTHER = {"ifname": "eth0", "addr_info": [V4]}
FILE_READ = linux_admin.check_file_command(NETPLAN)


@pytest.mark.parametrize("rows", [
    None, {}, [], [None], [{}], [OTHER], [EMPTY, LIVE], [LIVE, EMPTY],
    [{"ifname": "eth1"}], [{**EMPTY, "addr_info": None}], [{**EMPTY, "addr_info": {}}],
])
def test_incomplete_interface_is_not_proof(rows):
    with pytest.raises(Rejected) as exc:
        linux_netplan.observed(REMOVED, {"addresses": rows})
    assert exc.value.reason_codes == ["linux_read_incomplete"]
    shell = Shell({FILE_READ: (0, "absent", ""), lx_reads.ADDRESSES: (0, json.dumps(rows), "")})
    assert linux_admin.checker_for(shell, NETPLAN)(REMOVED, None) is None


@pytest.mark.parametrize("bad", [
    None, {}, {"family": "inet", "prefixlen": 24}, {"family": "inet", "local": IP},
    {"local": IP, "prefixlen": 24}, {**V4, "family": "other"}, {**V4, "family": "inet6"},
    {**V6, "family": "inet"}, {**V4, "local": "bad"}, {**V4, "local": 1}, {**V6, "local": "bad"},
    {**V4, "prefixlen": True}, {**V4, "prefixlen": "24"}, {**V6, "prefixlen": 64.0},
    {**V4, "prefixlen": -1}, {**V4, "prefixlen": 33}, {**V6, "prefixlen": -1}, {**V6, "prefixlen": 129},
])
def test_incomplete_address_invalidates_the_whole_list(bad):
    for first in (V4, V6):
        rows = [{**EMPTY, "addr_info": [first, bad]}]
        with pytest.raises(Rejected) as exc:
            linux_netplan.observed(REMOVED, {"addresses": rows})
        assert exc.value.reason_codes == ["linux_read_incomplete"]


def test_file_and_address_must_both_match():
    rows = [OTHER, {**EMPTY, "addr_info": [{**V4, "prefixlen": 32}, {**V6, "prefixlen": 128}]}]
    shell = Shell({FILE_READ: (0, "absent", ""), lx_reads.ADDRESSES: (0, json.dumps(rows), "")})
    check = linux_admin.checker_for(shell, NETPLAN)
    assert check(REMOVED, None) is True
    assert check({**REMOVED, "present": True}, None) is False
    shell.answers[FILE_READ] = (0, "a" * 64, "")
    assert check(REMOVED, None) is False
    shell.answers[FILE_READ] = (1, "", "")
    assert check(REMOVED, None) is None


@pytest.mark.parametrize(("first", "second", "result", "reason"), [
    pytest.param([], [], "unknown", "linux_recovery_required", id="both-missing"),
    pytest.param([OTHER], None, "reverted", "linux_verification_failed", id="wrong-interface"),
    pytest.param([{"ifname": "eth1"}], None, "reverted", "linux_verification_failed", id="missing-list"),
    pytest.param([LIVE], None, "reverted", "linux_verification_failed", id="old-first"),
    pytest.param([EMPTY], [], "unknown", "linux_recovery_required", id="missing-second"),
    pytest.param([EMPTY], [LIVE], "unknown", "linux_confirm_unverified", id="old-second"),
    pytest.param([EMPTY], [EMPTY], "confirmed", None, id="empty-lists"),
    pytest.param(None, None, "confirmed", None, id="real-reads"),
])
def test_guarded_delete(runtime, fake, monkeypatch, first, second, result, reason):  # noqa: F811
    assert approved(runtime, request("ip-address", "create", KEY))["result"] == "confirmed"
    before = fake.read(NETPLAN)
    assert before and IP in addresses(fake)
    fake.log.clear()
    files = []
    samples = iter((first, second))

    def readback(address, port, login, credential, host_key_line, query, **options):
        reply = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if credential.login == "netops-check" and query == lx_reads.ADDRESSES:
            files.append(fake.read(NETPLAN))
            sample = next(samples)
            if sample is not None:  # Keep the simulated host's actual reply for an unmodified read.
                reply.stdout = json.dumps(sample).encode()
        return reply

    monkeypatch.setattr(access.ssh, "run_command", readback)
    record = approved(runtime, request("ip-address", "delete", KEY, endpoint_impact=KEY))
    assert record["result"] == result
    assert ("linux_confirmed" in steps(record)) == (result == "confirmed")
    if reason:
        assert record["reason_codes"] == [reason]
    returned = first not in (None, [EMPTY])
    assert files == [None, before if returned else None]
    assert fake.read(NETPLAN) == files[-1]
    assert (IP in addresses(fake)) == returned
    assert any("netops-fire" in cmd for cmd in fake.log) == returned
    assert any("netops-confirm" in cmd for cmd in fake.log) == (not returned)
    if returned and result == "unknown":
        assert not record["linux_transaction"]["restored_proven"]
        assert fake.staged()
    else:
        clean(fake)


@pytest.mark.parametrize(("table", "key", "changes", "command"), [
    ("vlan", "eth1.100", {}, lx_reads.LINKS),
    ("static-route", "198.51.100.128/25", {"via": "192.0.2.1", "interface": "eth1"}, lx_reads.ROUTES),
])
@pytest.mark.parametrize("empty_at", [1, 2, None])
def test_netplan_delete_readback(runtime, fake, monkeypatch, table, key, changes, command, empty_at):
    assert approved(runtime, request(table, "create", key, changes))["result"] == "confirmed"
    before = fake.read(NETPLAN)
    fake.log.clear()
    samples = []

    def readback(address, port, login, credential, host_key_line, query, **options):
        reply = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if credential.login == "netops-check" and query == command:
            samples.append(fake.read(NETPLAN))
            if len(samples) == empty_at:
                reply.stdout = b"[]"
        return reply

    monkeypatch.setattr(access.ssh, "run_command", readback)
    record = approved(runtime, request(table, "delete", key, endpoint_impact=key))
    assert record["result"] == {1: "reverted", 2: "unknown", None: "confirmed"}[empty_at]
    assert samples == [None, before if empty_at == 1 else None]
    assert fake.read(NETPLAN) == samples[-1]
    assert any("netops-fire" in cmd for cmd in fake.log) == (empty_at == 1)
    if empty_at == 2:
        assert record["reason_codes"] == ["linux_recovery_required"]
    else:
        if empty_at is None:
            assert undo_change(runtime, record, key)["result"] == "confirmed"
            assert fake.read(NETPLAN) == before
        clean(fake)


@pytest.mark.parametrize(("tables", "verified"), [
    ([], None), ([{}], None), ([{"dst": "default"}], None),
    ([{"dst": "default", "table": "main"}], None),
    ([{"dst": "default", "table": 254}], None),
    ([{"dst": "default", "table": "254"}], None),
    ([{"dst": IP, "table": "local"}, {"dst": "default"}], None),
    ([{"dst": IP, "table": "local"}], True),
])
def test_empty_main_route_table_needs_a_consistent_all_tables_read(tables, verified):
    removed = {"kind": "route", "to": "198.51.100.128/25", "via": "192.0.2.1", "dev": "eth1", "present": False}
    shell = Shell({FILE_READ: (0, "absent", ""), lx_reads.ROUTES: (0, "[]", ""),
                   lx_reads.ALL_ROUTES: (0, json.dumps(tables), "")})
    assert linux_admin.checker_for(shell, NETPLAN)(removed, None) is verified


@pytest.mark.parametrize("links", [[{}], [None], [{"ifname": "eth0"}], [{"ifname": "eth1"}, {}]])
def test_vlan_delete_needs_the_parent_and_complete_link_rows(links):
    removed = {"kind": "vlan", "name": "eth1.100", "link": "eth1", "id": 100, "present": False}
    shell = Shell({FILE_READ: (0, "absent", ""), lx_reads.LINKS: (0, json.dumps(links), "")})
    assert linux_admin.checker_for(shell, NETPLAN)(removed, None) is None
