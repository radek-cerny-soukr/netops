"""Compare Fortinet planned reads with fixed results captured from the original reader."""

import pytest

from netops_core.plugins.ft.read import planned

from ft_planned_cases import LAG_FLAGS, PLANS, PORTS, STATUS_BAD, STATUS_OK, STATUS_OLD, payloads

INTENT = {'checks': [{'actual': ['GigabitEthernet0/1', 'GigabitEthernet0/2'],
             'expected': {'active_members': ['Gi0/1', 'Gi0/2'], 'name': 'Po1'},
             'kind': 'lag',
             'status': 'pass',
             'target': 'sw1'},
            {'expected': {'active_members': ['Gi0/1'], 'name': 'Po2'},
             'kind': 'lag',
             'reason': 'observation_missing_or_ambiguous',
             'status': 'incomplete',
             'target': 'sw1'},
            {'actual': None,
             'expected': {'active_members': ['Gi0/1'], 'name': 'Po9'},
             'kind': 'lag',
             'reason': 'lag_absent',
             'status': 'fail',
             'target': 'sw1'},
            {'actual': 'tagged',
             'expected': {'membership': 'tagged', 'port': 'Gi0/1', 'vlan_id': 10},
             'firmware_support': {'state': 'tested'},
             'kind': 'vlan',
             'status': 'pass',
             'target': 'sw1'},
            {'actual': 'tagged',
             'expected': {'membership': 'untagged', 'port': 'Gi0/2', 'vlan_id': 10},
             'kind': 'vlan',
             'status': 'fail',
             'target': 'sw1'},
            {'actual': 7.5,
             'expected': {'max_w': 15.4, 'min_w': 2.0, 'port': 'Gi0/1'},
             'kind': 'poe',
             'status': 'pass',
             'target': 'sw1'},
            {'actual': ['port1'],
             'expected': {'active_members': ['port1', 'port2'], 'managed_switch': 'S1', 'name': 'agg_x'},
             'kind': 'lag',
             'status': 'fail',
             'target': 'fg1'},
            {'actual': 'untagged',
             'expected': {'managed_switch': 'S1', 'membership': 'tagged', 'port': 'port1', 'vlan_id': 20},
             'kind': 'vlan',
             'status': 'fail',
             'target': 'fg1'},
            {'expected': {'managed_switch': 'S1', 'max_w': 3, 'min_w': 1, 'port': 'port2'},
             'kind': 'poe',
             'read_status': 'timeout',
             'reason': 'read_incomplete',
             'status': 'incomplete',
             'target': 'fg1'}],
 'plan': 'p',
 'status': 'incomplete'}

READS = [('sw1', 'lag', None, None),
 ('sw1', 'port_vlan', 'Gi0/1', None),
 ('sw1', 'port_vlan', 'Gi0/2', None),
 ('sw1', 'poe_port', 'Gi0/1', None),
 ('fg1', 'lag', 'agg_x', 'S1'),
 ('fg1', 'port_vlan', 'port1', 'S1'),
 ('fg1', 'poe_port', 'port2', 'S1')]

FIRMWARE = {'STATUS_BAD': {'device_version': None,
                'message': 'the FortiOS version of the device could not be read; tested versions: 8.0.2 '
                           'build0251.',
                'model': None,
                'platform': 'FortiOS',
                'status': 'unknown',
                'tested_versions': ['8.0.2 build0251']},
 'STATUS_OK': {'device_version': '8.0.2 build0251',
               'message': None,
               'model': None,
               'platform': 'FortiOS',
               'status': 'tested',
               'tested_versions': ['8.0.2 build0251']},
 'STATUS_OLD': {'device_version': '7.4.1 build2463',
                'message': None,
                'model': None,
                'platform': 'FortiOS',
                'status': 'untested',
                'tested_versions': ['8.0.2 build0251']}}


def _normalize_port(value):
    if value not in PORTS:
        raise ValueError(value)
    return {"name": PORTS[value]}


def _membership(item, vlan_id):
    if not item or vlan_id is None or item["tagged_vlans"] is None:
        return {"carries_vlan": None, "tagging": "missing"}
    if vlan_id in (item["access_vlan"], item["native_vlan"]) or vlan_id in (item.get("untagged_vlans") or []):
        return {"carries_vlan": True, "tagging": "untagged"}
    if vlan_id in item["tagged_vlans"]:
        return {"carries_vlan": True, "tagging": "tagged"}
    return {"carries_vlan": False, "tagging": None}


class _Steps:
    def __init__(self, total):
        self.total, self.seen = total, []

    def read(self, label):
        self.seen.append(label)


def _run(plans, data, port_selector=lambda platform, name: name):
    reads, progress = [], []

    def read_switch(args):
        key = (args["target"], args["table"], args.get("interface"), args.get("managed_switch"))
        reads.append(key)
        return data.get(key, {"status": "unavailable"})

    def steps(total):
        progress.append(_Steps(total))
        return progress[0]

    result = planned.check_intent("p", plans, read_switch, steps=steps, normalize_port=_normalize_port,
                                  membership=_membership, lag_flags=LAG_FLAGS, max_bytes=48_000, max_limit=500,
                                  port_selector=port_selector, lacp_only=lambda platform: False)
    return result, reads, progress[0]


def test_check_intent_matches_the_original():
    result, reads, progress = _run(PLANS, payloads())
    assert result == INTENT
    assert reads == READS
    assert progress.total == 9
    assert progress.seen == ["lag", "lag", "lag", "port_vlan", "port_vlan", "poe_port", "lag", "port_vlan", "poe_port"]


def test_check_intent_without_checks_is_incomplete():
    result, reads, progress = _run([], {})
    assert result == {"plan": "p", "status": "incomplete", "checks": []}
    assert (reads, progress.total) == ([], 0)


def test_check_intent_forwards_the_vlan_selector_only_for_vlan_reads():
    selected = []

    def selector(platform, name):
        selected.append((platform, name))
        return None if platform == "family_x" else name

    plans = [("sw1", "family_x", PLANS[0][2]), PLANS[1]]
    result, reads, progress = _run(plans, payloads(), selector)
    assert selected == [("family_x", "Gi0/1"), ("family_x", "Gi0/2"), ("fortinet", "port1")]
    assert reads == [READS[0], ("sw1", "port_vlan", None, None), *READS[3:]]
    assert result["checks"][-2] == INTENT["checks"][-2]
    assert progress.total == len(progress.seen) == 9


def test_check_intent_requests_are_bounded_and_deduplicated():
    seen = []

    def read_switch(args):
        seen.append(args)
        return {"status": "ok", "coverage": {"complete": True}, "has_more": False, "records": [
            {"name": "Po1", "members": [{"port": "Gi0/1", "state": "bundled"}]}]}

    plans = [("sw1", "cisco_ios", {"lag": [{"name": "Po1", "active_members": ["Gi0/1"]}] * 2})]
    result = planned.check_intent("q", plans, read_switch, steps=_Steps, normalize_port=_normalize_port,
                                  membership=_membership, lag_flags=LAG_FLAGS, max_bytes=1000, max_limit=7,
                                  port_selector=lambda platform, name: name, lacp_only=lambda platform: False)
    assert seen == [{"target": "sw1", "table": "lag", "max_bytes": 1000, "limit": 7}]
    assert result["status"] == "pass"
    assert [check["status"] for check in result["checks"]] == ["pass", "pass"]


@pytest.mark.parametrize("name, status", [("STATUS_OK", STATUS_OK), ("STATUS_OLD", STATUS_OLD),
                                          ("STATUS_BAD", STATUS_BAD)])
def test_locate_firmware_matches_the_original(name, status):
    assert planned.locate_firmware(status) == FIRMWARE[name]
