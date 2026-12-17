"""Cases derived from the original FortiOS one-shot journal decisions."""
import pytest

from netops_core.api import Rejected
from netops_core.plugins.ft.adapter import oneshot


@pytest.mark.parametrize("state,samples,expected", [
    ({"link": False}, [{"outcome": "unreadable"}], None),
    (None, None, None),
    (None, [], "not_observed"),
    (None, [{"outcome": "unreadable"}], "unreadable"),
    (None, [{"outcome": "unreadable"}, {"outcome": "up"}], "not_observed"),
])
def test_observation(state, samples, expected):
    assert oneshot.observation_failure(state, samples) == expected


@pytest.mark.parametrize("issued", [100, 700])
def test_valid_preview(issued):
    assert oneshot.check_approval(issued, 700, 600) is None


@pytest.mark.parametrize("issued", [None, 99, 701])
def test_invalid_preview(issued):
    with pytest.raises(Rejected) as caught:
        oneshot.check_approval(issued, 700, 600)
    assert caught.value.reasons == ["the FortiOS PoE cycle preview expired"]
    assert caught.value.reason_codes == ["plan_changed"]
    assert caught.value.reason_details == []


APPROVED = {"link": True, "admin": True}


def test_preflight():
    assert oneshot.check_port_state(APPROVED, {"link": True}, complete=False) is None
    assert oneshot.check_port_state(APPROVED, {"link": True, "admin": True}, complete=True) is None


@pytest.mark.parametrize("before,complete", [({"link": False}, False), ({"link": True}, True)])
def test_changed_port(before, complete):
    with pytest.raises(Rejected) as caught:
        oneshot.check_port_state(APPROVED, before, complete=complete)
    assert caught.value.reasons == ["the port state changed after preflight"]
    assert caught.value.reason_codes == ["plan_changed"]
    assert caught.value.reason_details == []


@pytest.mark.parametrize("first,off,after,expected", [
    ("uncertain", False, False,
     "The FortiOS CLI did not acknowledge the PoE reset. Inspect the port and powered endpoint."),
    ("sent", False, False,
     "No power drop or LLDP neighbor loss was verified within 10 seconds. Inspect the port and powered endpoint."),
    ("sent", True, False,
     "The port did not verify restored power within 90 seconds. Inspect the port and powered endpoint."),
    ("sent", True, True,
     "The configuration, accounts or audit could not be verified after the PoE reset. Inspect the port and powered endpoint."),
])
def test_reset_failure(first, off, after, expected):
    criteria = {"off_seconds": 10, "on_seconds": 90}
    assert oneshot.reset_failure_detail(first, off, after, criteria) == expected


def test_bounce_failure():
    failures = {"down": "unreadable", "after": "not_observed"}
    assert oneshot.bounce_failure_detail(failures, "Check port.") == (
        "Shutdown readback unreadable. Restoration state not observed. Check port.")
