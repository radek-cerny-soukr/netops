"""Pinned Admin responses for synthetic variants of FortiOS 7.6.8 transcripts."""
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from netops_core.api import Rejected
from netops_core.plugins.ft.plan import fortios_ap as ap
from netops_core.plugins.ft.plan import fortios_lease as lease
from netops_core.plugins.ft.plan import fortios_scoped_actions as actions


LEASES = """lan
  IP MAC-Address Hostname VCI SSID AP SERVER-ID Expiry
  192.0.2.5 00:00:5e:00:53:AA client   wifi 1 Mon Jan  5 12:00:00 2026
"""
STATIONS = """---STA 1---
STA mac: 00:00:5e:00:53:AA
bssid: 00:00:5e:00:53:BB
wtp: 0-192.0.2.1:5246,1,0
aId: 7
---Total 1 STAs---
"""
BSS = """bssid ssid intf wtp-id vfid:ip-port rId wId
00:00:5e:00:53:BB Guest WiFi guest FP231KEXAMPLE01 ws (0-192.0.2.1:5246) 1 0
"""
BANS = """src-ip-addr created expires cause
192.0.2.5 Mon Jan  5 12:00:00 2026 Mon Jan  5 12:05:00 2026 Administrative
"""


def test_lease_observation_and_shrinking_range():
    assert lease.observation(LEASES) == {"leases": [
        {"interface": "lan", "ip": "192.0.2.5", "mac": "00:00:5e:00:53:aa", "detail": "client wifi",
         "server_id": "1", "expiry": "Mon Jan 5 12:00:00 2026"}]}
    plan = {"key": "1:2", "op": "update", "predicted": {
        "before": {"start-ip": "192.0.2.2", "end-ip": "192.0.2.5"},
        "after": {"start-ip": "192.0.2.2", "end-ip": "192.0.2.4"}}}
    assert lease.range_leases(plan, LEASES) == (
        {"server": "1", "range": "2", "read": "execute dhcp lease-list", "readable": True,
         "in_range": 1, "outside_after": 1, "already_leased_new": 0},
        "range 2 of DHCP server 1 holds 1 current leases; 1 of them lie outside the range after the change"
        " (execute dhcp lease-list, read for this preview only, not bound into the plan)")
    assert lease.range_leases(plan, LEASES * 2) == (
        {"server": "1", "range": "2", "read": "execute dhcp lease-list", "readable": False},
        "the DHCP lease list (execute dhcp lease-list) could not be read for this preview: "
        "the number of current leases in range 2 of DHCP server 1 is unknown")


@pytest.mark.parametrize(("parser", "args"), [
    (lease.observation, (LEASES * 2,)),
    (ap.stations, (STATIONS.replace("Total 1", "Total 2"),)),
    (ap.bss, (BSS + BSS.splitlines()[1],)),
    (actions.ban_entry, (BANS + BANS.splitlines()[1], "192.0.2.5")),
])
def test_inconsistent_observation_is_unreadable(parser, args):
    with pytest.raises(Rejected) as caught:
        parser(*args)
    assert caught.value.reason_codes == ["clear_readback_unreadable"]


def test_station_on_protected_vap():
    clients, radios = ap.stations(STATIONS), ap.bss(BSS)
    mac, bssid = "00:00:5e:00:53:aa", "00:00:5e:00:53:bb"
    assert clients == {mac: {"mac": mac, "bssid": bssid, "radio": 2, "association_id": 7}}
    assert radios == {bssid: {"vap": "guest", "ap": "FP231KEXAMPLE01", "radio": 2}}
    assert ap.station_scope(clients[mac], radios, {}) == {
        "mac": mac, "bssid": bssid, "radio": 2, "association_id": 7, "vap": "guest", "ap": "FP231KEXAMPLE01"}
    with pytest.raises(Rejected) as caught:
        ap.station_scope(clients[mac], radios, {"wireless-controller vap": ["GUEST"]})
    assert caught.value.reason_codes == ["clear_protected_target"]


def test_arp_next_hop_protection():
    target = SimpleNamespace(interface="lan", address="192.0.2.5")
    assert actions.protect_arp(target, [], "via 192.0.2.1, lan", {}, False) == set()
    with pytest.raises(Rejected) as caught:
        actions.protect_arp(target, [], "via 192.0.2.1, lan\n    via 192.0.2.5, lan", {}, False)
    assert caught.value.reason_codes == ["clear_protected_target"]


def test_ban_expiry_and_readback():
    entry = actions.ban_entry(BANS, "192.0.2.5")
    assert entry == {"created": "2026-01-05T12:00:00", "expires": "2026-01-05T12:05:00", "cause": "ADMIN"}
    assert actions.ban_times(entry, timezone.utc, datetime(2026, 1, 5, 12, 1)) == (300, 240)
    with pytest.raises(Rejected) as caught:
        actions.ban_times(entry, timezone.utc, datetime(2026, 1, 5, 12, 5))
    assert caught.value.reason_codes == ["undo_not_applicable"]
    target = SimpleNamespace(table="banned-ip", expiry=300)
    record = {"plan": {"predicted": {"after": {"cause": "ADMIN", "expiry-seconds": 300}}}}
    sent = datetime(2026, 1, 5, 12)
    assert actions.effect(record, target, None, entry, sent, sent, timezone.utc) == (True, None)
    assert record["readback"] == {"entry": entry}
    early = dict(entry, expires="2026-01-05T12:04:59")
    assert actions.effect(record, target, None, early, sent, sent, timezone.utc) == (
        False, "the banned-IP result or expiry was not verified")


@pytest.mark.parametrize(("attempt", "result", "confirmed"), [
    ("2026-01-05T12:01:00", "Updates Installed", True),
    ("2026-01-05T12:00:00", "Updates Installed", False),
    ("2026-01-05T12:01:00", "Failed", False),
])
def test_update_requires_fresh_success(attempt, result, confirmed):
    before = {"packages": {"AV": {"attempt": "2026-01-05T12:00:00"}}}
    after = {"fdn": "available at 192.0.2.1", "packages": {
        "AV": {"attempt": attempt, "contract_status": "valid", "result": result}}}
    assert actions.update_confirmed(before, after) is confirmed
