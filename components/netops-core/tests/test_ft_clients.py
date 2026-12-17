"""Derived from the FortiOS lease and user device formats in Helper's
test_dhcp_dns_dhcp_leases and test_clients. Expected values from the original parsers.
"""

import json
from pathlib import Path

import pytest

from netops_core.plugins.ft.read import clients
from netops_core.plugins.ft.read.query_catalog.fortinet import QUERIES


def decode_fixture(interface, row, width):
    """Supply the role-owned cell decoder's recorded response for each input."""
    assert interface == "lan"
    ip, mac, cells = row.groups()
    assert (ip, mac) == ("192.0.2.1", "00:00:5E:00:53:AB")
    assert width == {124: 20, 144: 30}[len(cells)]
    if "???" in cells:
        return None
    return {"interface": "lan", "ip": "192.0.2.1", "mac": "00:00:5e:00:53:ab",
            "hostname": "café", "vci": None, "ssid": None, "ap": None, "server_id": 1,
            "expiry": "Mon Jan  1 00:00:00 2024"}


CASES = Path(__file__).with_name("ft_clients.jsonl").read_text(encoding="utf-8").splitlines()


@pytest.mark.parametrize("kind,args,expected", [json.loads(line) for line in CASES])
def test_client_snapshot(kind, args, expected):
    if kind == "page":
        assert clients.fortios_leases(*args, decode_lease=decode_fixture) == expected
    elif kind == "selector":
        assert clients.parse_leases(*args, decode_lease=decode_fixture) == tuple(expected)
    elif kind == "devices":
        assert clients.cli_rows(*args) == expected
    else:
        assert kind == "gap"
        assert clients.scope_gap(*args) == expected


def test_lease_scope():
    assert QUERIES["dhcp_leases"].command.endswith("{interface}")
    assert clients.LEASE_SCOPE == ("interfaces", "interface")
