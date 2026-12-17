"""Admin 1.0.23 pins from synthetic excerpts based on test_fortios_address_rename."""
from dataclasses import replace
import re

import pytest

from netops_core.api import Rejected
from netops_core.plugins.ft.plan import fortios, verify
from netops_core.profiles import Profile
from ft_plan_inputs import HEADER, Requests, attr

ADDRESS = Profile("fortios", "firewall address", (), (), re.compile(".+"), (),
                  {"comment": attr("comment")}, {}, ("uuid",), {}, {}, "")
UUID = "12345678-abcd-1234-abcd-123456789012"
PLAN = {
    "key": "East", "plan_sha256": "plan",
    "predicted": {
        "before": {"name": "East", "uuid": UUID, "comment": "office"},
        "after": {"name": "West", "uuid": UUID, "comment": "office"},
    },
    "rest_sha256": "866c06bfd3330564401723c19e2a3c676a547c9f837299feeda5bf25863febc1",
}
SCOPES = [
    (replace(ADDRESS, table="system snmp community"), None, None),
    (replace(ADDRESS, table="system dns", attributes={"primary": attr("primary")},
             fixed={"protocol": "cleartext"}, volatile=("source-ip",)),
     {"secondary": "192.0.2.1"}, {"domain": "example.org"}),
    (replace(ADDRESS, table="system dhcp server"), None, {}),
]


def snapshot_text(name, member, extra=""):
    return HEADER + f"""config firewall address
edit {name}
set uuid 12345678-ABCD-1234-ABCD-123456789012
set comment office
{extra}next
end
config firewall addrgrp
edit Branch
set member {member}
next
end
"""


CASES = {
    "after": ("after", snapshot_text("West", "West")),
    "before": ("before", snapshot_text("East", "East")),
    "stale": ("after", snapshot_text("West", "East")),
    "absent": ("after", snapshot_text("East", "East")),
    "changed": ("after", snapshot_text("West", "West", "set color 3\n")
                .replace("ABCD", "ABCE").replace("office", "other")),
    "case": ("after", snapshot_text("WEST", "West")),
}


@pytest.mark.parametrize("args,expected", [
    (SCOPES[0], {"community_scope": True}),
    (SCOPES[1], {"singleton_names": frozenset({"source-ip", "primary", "secondary", "protocol", "domain"})}),
    (SCOPES[2], {}),
])
def test_rest_scope(args, expected):
    assert verify._fortios_rest_scope(*args) == expected


def check_rename(label):
    expect, text = CASES[label]
    snapshot = fortios.Snapshot(text, requests=Requests)
    return verify._rename_verify(PLAN, snapshot, ADDRESS, snapshot.entries(ADDRESS.table), expect, text.encode())


@pytest.mark.parametrize("label,result,object_matches,rest_matches,expect,digest,differences", [
    ("after", "match", True, True, "after",
     "096626e2f210b126ffa7ef724e197f7da723d596d478307ef348a5cdf3dd5ec2", []),
    ("before", "match", True, True, "before",
     "089d0e4574dfba1824cc2dabd82e9af533f3b4abdc4cc78b2f7ea62d57cbf314", []),
    ("stale", "mismatch", True, False, "after",
     "027e1380c217debcacc270244fd7625902dfc9945efb64cad8b46f28f8febd13",
     ["configuration outside the planned object changed"]),
    ("absent", "mismatch", False, False, "after",
     "089d0e4574dfba1824cc2dabd82e9af533f3b4abdc4cc78b2f7ea62d57cbf314",
     ["firewall address East still exists", "object absent, expected present",
      "configuration outside the planned object changed"]),
    ("changed", "mismatch", False, True, "after",
     "26736f784ae912dc288dc2c9739c1d5f8be0ad739f79c1e4d3313e90a020a53f",
     ["object holds configuration outside the profile: color", "comment: expected str (length 6), found str (length 5)",
      "uuid: expected str (length 36), found str (length 36)"]),
])
def test_rename(label, result, object_matches, rest_matches, expect, digest, differences):
    assert check_rename(label) == {
        "result": result, "object_matches": object_matches, "rest_matches": rest_matches,
        "expect": expect, "key": "East", "plan_sha256": "plan",
        "snapshot_sha256": digest, "differences": differences,
    }


def test_case_collision():
    with pytest.raises(Rejected) as caught:
        check_rename("case")
    assert caught.value.reasons == ["key 'West' differs only in letter case from an existing object"]
    assert caught.value.reason_codes == ["unspecified_refusal"]
    assert caught.value.reason_details == []


@pytest.mark.parametrize("planned, observed, difference", [
    ("routing_key: " + "a" * 32, "office", "comment: expected str (length 45), found str (length 6)"),
    ("routing_key: planned", "routing_key: observed", "comment: expected str (length 20), found str (length 21)"),
])
def test_rename_masks_labeled_value_in_difference(planned, observed, difference):
    text = snapshot_text("West", "West").replace("set comment office", f'set comment "{observed}"')
    snapshot = fortios.Snapshot(text, requests=Requests)
    wanted = dict(PLAN["predicted"]["after"], comment=planned)
    plan = dict(PLAN, predicted=dict(PLAN["predicted"], after=wanted))
    result = verify._rename_verify(plan, snapshot, ADDRESS, snapshot.entries(ADDRESS.table), "after", text.encode())
    assert result["differences"] == [difference]
    assert planned not in str(result["differences"]) and observed not in str(result["differences"])
