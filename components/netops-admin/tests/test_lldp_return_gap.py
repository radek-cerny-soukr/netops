"""The gap of ReturnWatch (link down or approved chassis absent) comes only from a recognized, complete reading.

IOS, IOS XE and NX-OS print no age of a discovery entry, so a reading after the on step with the port link down or
without the approved chassis must come first (endpoint_neighbors.ReturnWatch.gap). "Absent" counts only when
read_neighbors returned: each summary parser refuses an unrecognized or cut-off neighbor list (ios.lldp_rows and
ios.cdp_rows with require_complete, nxos.lldp_rows and nxos.cdp_rows against their Total line), a refusal is a
retryable read error, and an unreadable reading sets no gap (legatus-21 finding 10)."""

import pytest

from netops_admin import endpoint_neighbors, plugin_host
from oneshot_endpoint_replay import capture

exec_ios = plugin_host.cisco_layer("adapter.exec_ios")
exec_nxos = plugin_host.cisco_layer("adapter.exec_nxos")

SWITCH = {"protocol": "lldp", "chassis_id": "0000.5e00.53a1", "system_name": "lab-switch", "capabilities": ["bridge"],
          "neighbor_class": "downstream_switch"}


def ios_answers():
    return {
        "show lldp neighbors": capture("ios-lldp-summary"),
        "show lldp neighbors detail": capture("ios-lldp-switch").replace("Enabled Capabilities: B, R",
                                                                         "Enabled Capabilities: B"),
        "show cdp neighbors": capture("ios-cdp-summary-empty"),
    }


def ios_watch():
    plan = {"platform": "ios", "key": "GigabitEthernet1/3", "port_impact": {"neighbors": [SWITCH]}}
    return endpoint_neighbors.ReturnWatch(exec_ios.port_neighbors, plan, 0.0)


@pytest.mark.parametrize("summary", [
    "",                                                     # nothing at all
    "% Invalid input detected at '^' marker.\n",            # not a neighbor list
    capture("ios-lldp-summary").replace("Total entries displayed: 1\n", ""),            # cut off before the total
    capture("ios-lldp-summary").replace("Total entries displayed: 1", "Total entries displayed: 2"),  # rows missing
    capture("ios-lldp-summary").replace("lab-ap               Gi1/3           120        B,W         Gi0\n", ""),
])
def test_an_unrecognized_or_incomplete_ios_summary_sets_no_gap(summary):
    answers = ios_answers()
    answers["show lldp neighbors"] = summary
    watch = ios_watch()
    assert not watch.returned(answers.__getitem__, True, 50) and not watch.gap
    # the switch is listed again with the link up: without a recognized gap first it is not confirmed
    assert not watch.returned(ios_answers().__getitem__, True, 60)


def test_a_complete_ios_summary_without_the_chassis_is_the_gap():
    answers = ios_answers()
    answers["show lldp neighbors"] = capture("ios-lldp-summary-empty")
    watch = ios_watch()
    assert not watch.returned(answers.__getitem__, True, 50) and watch.gap
    assert watch.returned(ios_answers().__getitem__, True, 60)


def nxos_answers():
    return {
        "show lldp neighbors": capture("nxos-lldp-summary"),
        "show lldp neighbors detail": capture("nxos-lldp-switch").replace("Enabled Capabilities: B, R",
                                                                          "Enabled Capabilities: B"),
        "show cdp neighbors": capture("nxos-cdp-summary-empty"),
    }


def test_an_unrecognized_or_incomplete_nxos_summary_sets_no_gap():
    from test_nxos_oneshot_endpoints import KEY

    answers = nxos_answers()
    count, observed = exec_nxos.port_neighbors(answers.__getitem__, KEY)
    assert count == 1 and observed[0]["neighbor_class"] == "downstream_switch"
    plan = {"platform": "nxos", "key": KEY, "port_impact": {"neighbors": endpoint_neighbors.ordered(observed)}}
    summary = answers["show lldp neighbors"]
    total = next(line for line in summary.splitlines() if line.startswith("Total entries displayed"))
    for broken in ("", summary.replace(total, ""), summary.replace(total, "Total entries displayed: 7")):
        watch = endpoint_neighbors.ReturnWatch(exec_nxos.port_neighbors, plan, 0.0, gap=False)
        texts = dict(answers, **{"show lldp neighbors": broken})
        assert not watch.returned(texts.__getitem__, True, 50) and not watch.gap, broken
        assert not watch.returned(answers.__getitem__, True, 60)
    watch = endpoint_neighbors.ReturnWatch(exec_nxos.port_neighbors, plan, 0.0, gap=False)
    empty = dict(answers, **{"show lldp neighbors": capture("nxos-lldp-summary-empty")})
    assert not watch.returned(empty.__getitem__, True, 50) and watch.gap
    assert watch.returned(answers.__getitem__, True, 60)
