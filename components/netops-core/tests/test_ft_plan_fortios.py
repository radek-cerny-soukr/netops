"""FortiOS plan contracts. Synthetic excerpts follow the FortiOS 7.6.8 switch VLAN
and FortiOS 8.0.0 snapshot fixtures in the Admin test suite.
"""
from types import SimpleNamespace

import pytest

from netops_core import api
from ft_plan_inputs import HEADER, POLICY, Requests
from netops_core.plugins.ft.plan import fortios as ft, fortios_tables


@pytest.mark.parametrize("name", ["member", "srcaddr", "allowed-vlans", "untagged-vlans"])
def test_name_list_boundaries(name):
    attr = SimpleNamespace(type="name-list", name=name)
    # Pinned from Admin 1.0.23 request.group_members_text(["West LAN", "East"]).
    calls = []

    def group_members_text(values):
        calls.append(list(values))
        return 'East "West LAN"'

    requests = SimpleNamespace(group_members_text=group_members_text)
    value = ft.canonical_value(attr, ["West LAN", "East"], requests=requests)
    assert calls == [["West LAN", "East"]]
    assert value == 'East "West LAN"'
    profile = SimpleNamespace(platform="fortios", table=ft.POLICY_TABLE, attributes={name: attr})
    assert ft._value(profile, name, value, requests=Requests) == '"East" "West LAN"'
    for invalid in (["bad;name"], ["East", "East"], ["a"] * 129, "East", [1]):
        with pytest.raises(api.Rejected):
            ft.canonical_value(attr, invalid, requests=Requests)


def test_vlan_uniqueness_and_common_conversion():
    vlan = SimpleNamespace(type="name-list", name="allowed-vlans")
    with pytest.raises(api.Rejected, match="distinct FortiLink"):
        ft.canonical_value(vlan, ["Office", "office"], requests=Requests)
    attr = SimpleNamespace(type="ipv4-address", name="start-ip")
    assert ft.canonical_value(attr, "192.0.2.1", requests=Requests) == "192.0.2.1"
    with pytest.raises(api.Rejected):
        ft.canonical_value(attr, "invalid", requests=Requests)


def test_policy_snapshot_and_readback(monkeypatch):
    # The original tables do not require any extension hooks.
    monkeypatch.setattr(fortios_tables, "_registry", fortios_tables.build({}))
    snapshot = ft.load(HEADER + POLICY, None, requests=Requests)
    entry = snapshot.entries(ft.POLICY_TABLE)["7"]
    expected = {"srcaddr": 'East "West LAN"'}
    assert snapshot.entry_state(entry) == (expected, [])
    assert ft.shown_object(POLICY, ft.POLICY_TABLE, "7", requests=Requests) == expected
    assert ft.policy_use(snapshot, {"west lan"}, ("srcaddr",), {ft.POLICY_TABLE: [7]}) == (["7"], ["7"])
    assert ft.shown_object(ft.NOT_FOUND, ft.POLICY_TABLE, "7", requests=Requests) is None
    with pytest.raises(api.Rejected) as exc:
        ft.shown_object(POLICY.split("next")[0], ft.POLICY_TABLE, "7", requests=Requests)
    assert exc.value.reason_codes == ["fortios_policy_order_unreadable"]


@pytest.mark.parametrize("text,category", [
    ("", api.SNAPSHOT_INCOMPLETE),
    (HEADER + "config firewall policy", api.SNAPSHOT_INCOMPLETE),
    (HEADER + "next", api.SNAPSHOT_UNREADABLE),
    (HEADER.replace("vdom=0", "vdom=1"), api.SNAPSHOT_SCOPE_UNSUPPORTED),
])
def test_snapshot_refusal(text, category):
    with pytest.raises(api.SnapshotRejected) as exc:
        ft.load(text, None, requests=Requests)
    assert exc.value.category == category


def test_switch_readback():
    text = ('config switch-controller managed-switch\nedit S1\nconfig ports\nedit port1\n'
            'set allowed-vlans "West LAN" East\nnext\nend\nnext\nend\n')
    assert ft.shown_switch_port(text, "S1:port1", requests=Requests) == {"allowed-vlans": 'East "West LAN"'}
    with pytest.raises(api.StateUnreadable):
        ft.shown_switch_port(text.replace("East", '"west lan"'),
                             "S1:port1", requests=Requests)
    for partial in (text + "--More--", text.split("next")[0]):
        with pytest.raises(api.Rejected) as exc:
            ft.shown_switch_port(partial, "S1:port1", requests=Requests)
        assert exc.value.reason_codes == ["state_unreadable"]


def test_address_prechecks_preserve_conversion_refusal():
    profile = SimpleNamespace(table=ft.ADDRESS_TABLE, attributes={
        "subnet": SimpleNamespace(name="subnet", type="ipv4-network"),
    })
    state = {"subnet": "192.0.2.1/24"}
    snapshot = ft.load(HEADER, None, requests=Requests)
    assert ft.address_prechecks(snapshot, profile, "create", "host", None, state, state) == [
        "attribute subnet must be an IPv4 network without host bits"
    ]


def test_phase_two_prediction_and_inverse():
    profile = SimpleNamespace(table=ft.PHASE2_TABLE, attributes={"dhgrp": SimpleNamespace(type="text")})
    before = {"pfs": "enable", "dhgrp": "14"}
    after = ft.phase2_update_after({**before, "pfs": "disable"})
    assert after == {"pfs": "disable"}
    lines = ft.phase2_update_lines(profile, "selector", after, before, requests=Requests)
    assert lines[2:-2] == ["        set pfs enable", "        set dhgrp 14"]
    with pytest.raises(api.Rejected, match="DH groups"):
        ft.phase2_update_checks(after, before, {"pfs": "enable"}, False)


def test_onetime_scalar_render_contract():
    profile = SimpleNamespace(table="firewall schedule onetime", attributes={"comment": SimpleNamespace(type="text")})
    assert ft._value(profile, "comment", "one time") == '"one time"'
    with pytest.raises(api.Rejected, match="control character"):
        ft._quoted("bad\nname")
