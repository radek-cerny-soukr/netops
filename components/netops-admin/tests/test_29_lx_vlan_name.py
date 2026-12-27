"""Linux VLAN keys have a parent length limit even when the full name fits."""

import pytest

from netops_admin.errors import Rejected
from test_linux_admin import linux_admin, linux_netplan, request


VALID = ("a.1", "abcdefghij.1", "abcdefghij.42", "abcdefghij.123", "abcdefghij.4094")
INVALID = (".1", "abcdefghijk.1", "abcdefghijk.123", "abcdefghijklm.1", "abc.0", "abc.01")


def check_refusal(error):
    assert error.reason_codes == ["linux_request_invalid"]
    message, = error.reasons
    assert "PARENT.ID" in message
    assert "PARENT must be 1 to 10 characters" in message
    assert "ID must be 1 to 4094 without leading zeros" in message
    assert "at most 15 characters total" in message


@pytest.mark.parametrize("key", VALID + ("abc.4095",))
def test_profile_accepts_key_format(key):
    # The profile checks syntax. The planner enforces the numeric upper bound.
    profile = linux_admin._profile(request("vlan", "create", key), "26.04.1")
    assert profile.table == "vlan"


@pytest.mark.parametrize("key", INVALID)
def test_profile_explains_invalid_name(key):
    with pytest.raises(Rejected) as caught:
        linux_admin._profile(request("vlan", "create", key), "26.04.1")
    check_refusal(caught.value)


@pytest.mark.parametrize("key", VALID)
def test_planner_parses_name(key):
    parent, tag = key.split(".")
    assert linux_netplan.parse_key("vlan", key) == {"name": key, "link": parent, "id": int(tag)}


@pytest.mark.parametrize("key", INVALID + ("abc.4095",))
def test_planner_explains_invalid_name(key):
    with pytest.raises(Rejected) as caught:
        linux_netplan.parse_key("vlan", key)
    check_refusal(caught.value)
