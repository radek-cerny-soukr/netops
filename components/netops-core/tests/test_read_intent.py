"""The generic intent check of a planned read: the decisions of a family arrive as parameters (no family module)."""

import pytest

from netops_core.read import intent


class Steps:
    def __init__(self, total):
        self.total, self.seen = total, []

    def read(self, label):
        self.seen.append(label)


def normalize(value):
    if " " in value:
        raise ValueError("refused")
    return {"name": value.lower()}


def membership(record, vlan_id):
    return {"carries_vlan": vlan_id in record["vlans"], "tagging": "tagged"}


FLAGS = (("P", "bundled"), ("D", "down"))
COMPLETE = {"complete": True}


def check(plans, payloads, **hooks):
    asked = []

    def read_switch(args):
        asked.append(args)
        return payloads[(args["target"], args["table"], args.get("interface"))]

    options = dict(lag_selector=lambda platform, name: None, port_selector=lambda platform, name: name,
                   lacp_only=lambda platform: False, normalize_port=normalize,
                   complete_vlan=lambda payload, coverage, complete: complete)
    options.update(hooks)
    result = intent.check_intent("plan", plans, read_switch, steps=Steps, membership=membership,
                                 lag_flags=FLAGS, max_bytes=100, max_limit=5, **options)
    return result, asked


LAG_PLAN = [("a", "family_x", {"lag": [{"name": "Agg_1", "active_members": ["P1"]}]})]
LAG_PAYLOAD = {"status": "ok", "coverage": COMPLETE, "has_more": False, "records": [
    {"name": "agg_1", "members": [{"port": "p1", "state": "bundled"}, {"port": "p2", "state": "down"}]}]}


def test_the_lag_selector_of_the_family_decides_what_the_read_names():
    result, asked = check(LAG_PLAN, {("a", "lag", None): LAG_PAYLOAD})
    assert asked == [{"target": "a", "table": "lag", "max_bytes": 100, "limit": 5}]
    assert [check_["status"] for check_ in result["checks"]] == ["pass"] and result["status"] == "pass"
    seen = []

    def selector(platform, name):
        seen.append((platform, name))
        return name

    result, asked = check(LAG_PLAN, {("a", "lag", "Agg_1"): LAG_PAYLOAD}, lag_selector=selector)
    assert asked == [{"target": "a", "table": "lag", "max_bytes": 100, "limit": 5, "interface": "Agg_1"}]
    assert seen == [("family_x", "Agg_1")] and result["status"] == "pass"


def test_a_missing_aggregate_is_absent_only_where_the_table_lists_static_aggregates():
    plans = [("a", "family_x", {"lag": [{"name": "Agg_2", "active_members": ["P1"]}, *LAG_PLAN[0][2]["lag"]]})]
    result, _ = check(plans, {("a", "lag", None): LAG_PAYLOAD})
    assert [(item["status"], item.get("reason")) for item in result["checks"]] == [("fail", "lag_absent"), ("pass", None)]
    asked = []
    result, _ = check(plans, {("a", "lag", None): LAG_PAYLOAD}, lacp_only=lambda platform: asked.append(platform) or True)
    missing, present = result["checks"]
    assert (missing["status"], missing["reason"]) == ("incomplete", "observation_missing_or_ambiguous")
    assert "actual" not in missing and present["status"] == "pass" and result["status"] == "incomplete"
    assert asked == ["family_x"]


def test_a_vlan_read_with_incomplete_coverage_is_complete_only_where_the_family_says_so():
    plans = [("a", "family_x", {"vlan": [{"port": "P1", "vlan_id": 10, "membership": "tagged"}]})]
    payload = {"status": "ok", "source": "configuration", "has_more": False,
               "coverage": {"complete": False, "missing_fields": ["oper_status"]},
               "records": [{"port": "p1", "vlans": [10]}]}
    result, _ = check(plans, {("a", "port_vlan", "P1"): payload})
    assert result["checks"][0]["status"] == "incomplete" and result["checks"][0]["reason"] == "read_incomplete"
    seen = []

    def complete_vlan(read, coverage, complete):
        seen.append((read is payload, coverage, complete))
        return True

    result, _ = check(plans, {("a", "port_vlan", "P1"): payload}, complete_vlan=complete_vlan)
    assert result["checks"][0]["status"] == "pass" and result["checks"][0]["actual"] == "tagged"
    assert seen == [(True, payload["coverage"], False)]


def test_whole_vlan_table_uses_the_normalized_parent_but_filtered_reads_match_the_unit():
    parents = {"first": "a", "second": "b", "third": "b", "fourth": "a"}
    records = [{"port": name, "vlans": [10]} for name in ("first", "second", "third")]
    payload = {"status": "ok", "coverage": COMPLETE, "has_more": False, "records": records}
    ports = ["a", "b", "c", "second", "fourth"]
    plan = {"vlan": [{"port": name, "vlan_id": 10, "membership": "tagged"} for name in ports]}
    selected = []

    def selector(platform, name):
        selected.append((platform, name))
        return name if name in ("second", "fourth") else None

    def normalized(name):
        return {"name": name, "physical": parents.get(name, name)}

    filters = (None, "second", "fourth")
    result, asked = check([("s", "family_x", plan)], {("s", "port_vlan", key): payload for key in filters},
                          port_selector=selector, normalize_port=normalized)
    assert selected == [("family_x", name) for name in ports]
    assert [args.get("interface") for args in asked] == list(filters)
    missing = ("incomplete", "observation_missing_or_ambiguous")
    assert [(item["status"], item.get("reason")) for item in result["checks"]] == [
        ("pass", None), missing, missing, ("pass", None), missing]


@pytest.mark.parametrize("change", [
    {"coverage": {"complete": False}}, {"coverage": {"complete": True, "warnings": ["partial"]}},
    {"has_more": True}, {"unparsed": [{"text": "unknown"}]}, {"status": "permission_denied"},
])
def test_incomplete_whole_vlan_read_never_uses_partial_rows_or_fetches_another_page(change):
    rows = [{"port": name, "vlan_id": 10, "membership": "tagged"} for name in ("a", "b")]
    payload = {"status": "ok", "coverage": COMPLETE, "has_more": False,
               "records": [{"port": "a", "vlans": [10]}], **change}
    result, asked = check([("s", "family_x", {"vlan": rows})], {("s", "port_vlan", None): payload},
                          port_selector=lambda platform, name: None)
    assert asked == [{"target": "s", "table": "port_vlan", "max_bytes": 100, "limit": 5}]
    assert result["checks"] == [{"target": "s", "kind": "vlan", "expected": row, "status": "incomplete",
                                 "reason": "read_incomplete", "read_status": payload["status"]} for row in rows]


def test_the_hooks_are_not_asked_for_the_other_kinds_of_checks():
    plans = [("a", "family_x", {"poe": [{"port": "P1", "min_w": 1, "max_w": 3}]})]
    payload = {"status": "ok", "coverage": COMPLETE, "has_more": False, "records": [{"port": "p1", "power_w": 2}]}

    def fail(*args):
        raise AssertionError("not asked")

    result, _ = check(plans, {("a", "poe_port", "P1"): payload}, lag_selector=fail, port_selector=fail,
                      lacp_only=fail, complete_vlan=fail)
    assert result["status"] == "pass"


def test_a_name_the_port_grammar_refuses_keeps_its_text():
    plans = [("a", "family_x", {"lag": [{"name": "agg x", "active_members": ["P1"]}]})]
    payload = {"status": "ok", "coverage": COMPLETE, "has_more": False, "records": [
        {"name": "agg x", "members": [{"port": "p1", "state": "bundled"}]}]}
    result, _ = check(plans, {("a", "lag", None): payload})
    assert result["status"] == "pass"
