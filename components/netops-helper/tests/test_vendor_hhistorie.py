"""Profile-specific history rules through the Helper's snapshot and window interfaces."""

from types import SimpleNamespace

import pytest

from netops_helper.history import capture, changes, kinds, store


PAIR = dict(scope="default", prefix="192.0.2.0/24", next_hop="198.51.100.1", interface="eth0")


@pytest.mark.parametrize("flag", ["linkdown", "dead"])
def test_linux_route_requires_both_flags_only_on_current_rows(flag):
    kind = kinds.for_platform("route4", "linux")
    row = dict(PAIR, metric=0, linkdown=False, dead=False)
    assert changes._route_format(kind, []) == "current"
    assert changes._route_format(kind, [PAIR]) == "legacy"
    assert changes._route_format(kind, [row]) == "current"
    assert changes._route_format(kind, [PAIR, row]) == "invalid"
    assert changes._route_format(kind, [{k: v for k, v in row.items() if k != flag}]) == "invalid"
    for value in (None, 0, 1, "false"):
        assert changes._route_format(kind, [row, {**row, flag: value}]) == "invalid"


def test_same_gateway_retains_distinct_metrics_until_projected_to_legacy_pairs():
    kind = kinds.for_platform("route4", "linux")
    records = [dict(PAIR, metric=m, linkdown=False, dead=False) for m in (2, 0, 2)]
    rows = kinds.project(kind, records)
    assert [row["metric"] for row in rows] == [0, 2, 2]
    assert list(rows[0]) == [*PAIR, "metric", "linkdown", "dead"]
    key = ("default", PAIR["prefix"])
    pair = [PAIR["next_hop"], PAIR["interface"]]
    assert kinds.comparable(kind, kinds.keyed(kind, rows)[key]) == [
        [*pair, 0, False, False], [*pair, 2, False, False]]
    legacy = kinds.KINDS["route4"]
    assert kinds.comparable(legacy, kinds.keyed(legacy, rows)[key]) == [pair]


@pytest.mark.parametrize("profile", ["fortinet", "arista_eos", "cisco_xe", "juniper_junos_els", "fabric_engine"])
def test_other_paths_accept_unmeasured_flags_but_reject_numeric_flags(profile):
    kind = kinds.for_platform("route4", profile)
    rows = kinds.project(kind, [dict(PAIR, metric=1), dict(PAIR, best=False, preference=0)])
    assert list(rows[0]) == [*PAIR, "preference", "metric", "best", "selected"]
    assert changes._route_format(kind, rows) == "current"
    assert changes._route_format(kind, [dict(rows[0], selected=0)]) == "invalid"
    assert changes._route_format(kind, [PAIR]) == "legacy"


@pytest.mark.parametrize("profile", ["fortiadc", "fortios", "ruckus_zoneflex", "voss", "unknown"])
def test_only_catalogue_profiles_opt_into_extended_paths(profile):
    for name in ("route4", "route6"):
        assert kinds.for_platform(name, profile) is kinds.KINDS[name]


@pytest.mark.parametrize("profile", ["fortinet", "fortiadc", "exos"])
def test_window_uses_current_enrollment_for_withheld_serials(monkeypatch, profile):
    old, new = "S108ENTQ00000001", "S108ENTQ00000002"
    inventory = {"managed_switches": [old]}
    monkeypatch.setattr(capture, "_scope", lambda *_: SimpleNamespace(read_inventory=inventory))
    monkeypatch.setattr(store, "units", lambda *_: [
        SimpleNamespace(kind="mac", managed_switch=serial) for serial in (old, new)])

    def listed():
        return changes._units(object(), profile, ["mac"], {}, frozenset())

    withheld = (("mac", None), "policy_scope")
    for enrolled in (old, new):
        inventory["managed_switches"] = [enrolled]
        expected = [withheld]
        if profile == "fortinet":
            expected.append((("mac", enrolled), "policy_scope"))
        assert listed() == ([], expected)
    inventory.clear()
    assert listed() == ([], [withheld])


@pytest.mark.parametrize("profile", ["ruckus_unleashed", "ruckus_zoneflex", "exos"])
def test_wifi_plan_requires_an_unleashed_controller_outside_fortinet(profile):
    scope = SimpleNamespace(platform=profile)
    kind = kinds.KINDS["wifi_clients"]
    assert kinds.availability(kind, scope, "S108ENTQ00000001") == "unsupported_platform"
    if profile == "ruckus_unleashed":
        assert kinds.availability(kind, scope) is None
        assert kinds.step(kind, profile=profile) == {
            "id": "wifi_clients", "tool": "ssh_read", "arguments": {"platform": profile, "query": "clients"}}
    else:
        assert kinds.availability(kind, scope) == "unsupported_platform"


def test_exos_missing_lease_fields_require_agreement_of_all_sources():
    kind = kinds.KINDS["dhcp"]
    missing = ["vlan_id", "hostname", "expiry"]
    result = dict(profile="exos", sources=[{"query": "dhcp_server"}],
                  coverage=dict(complete=False, missing_fields=missing))
    assert kinds.incomplete(kind, result, []) is None
    assert kinds.incomplete(kind, dict(result, profile="fabric_engine"), []) == "incomplete"
    mixed = dict(result, sources=[*result["sources"], {"query": "other"}])
    assert kinds.incomplete(kind, mixed, []) == "incomplete"
    missing.append("lease_seconds")
    assert kinds.incomplete(kind, result, []) == "incomplete"
