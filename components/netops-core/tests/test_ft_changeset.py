"""Derived from the FortiOS 7.6.8 header in test_ft_plan_fortios and synthetic profile steps."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core.api import Rejected
from netops_core.plugins.ft.identity.fortios import tokenize
from netops_core.plugins.ft.plan import changeset, prediction

PINS = Path(__file__).with_name("changeset_expected.json")
HEADER = "#config-version=FGT60F-7.6.8-FW-build3744-1:opmode=0:vdom=0\n"
ADDRESS = 'config firewall address\nedit "west"\nset comment "old"\nset subnet 192.0.2.0 255.255.255.0\nnext\nend\n'
GROUP = 'config firewall addrgrp\nedit "sites"\nset member "west"\nnext\nend\n'
NTP = 'config system ntp\nset ntpsync enable\nend\n'
ITEMS = [
    ("fortios", "firewall address", "update", 1),
    ("fortios", "user local", "create", "2.1"),
    ("fortios", "user local", "delete", 3),
    ("fortios", "system ntp", "update", 4),
    ("fortiadc", "certificate-import", "create", 5),
    ("fortiadc", "system certificate local_cert_group/group_member", "update", 6),
]
PLANS = [{}, {"policy_uuid_generated": False}, {"batch_steps": [{}, {}]},
         {"batch_steps": [{}, {"policy_uuid_generated": True}]}]


def step(table, key, after, *, op="update", before=None, **extra):
    return dict(platform="fortios", firmware="7.6.8 build3744", table=table, key=key, op=op,
                predicted=dict(before=before, after=after), **extra)


DHCP = "config system dhcp server\nedit 1\nconfig reserved-address\nedit 2\nnext\nend\nnext\nend\n"
SWITCH = "config switch-controller managed-switch\nedit S12345678901\nconfig ports\nedit port1\nnext\nend\nnext\nend\n"
SCOPED = HEADER.replace("vdom=0", "vdom=1") + "#netops-vdom=blue\nconfig system global\nset vdom-mode multi-vdom\nend\n"
SYSLOG = "log syslogd setting"
SNAPSHOTS = {
    "nested": (HEADER + DHCP, step("system dhcp server/reserved-address", "1:2", None, op="delete")),
    "switch": (HEADER + SWITCH, step("switch-controller managed-switch/ports", "S12345678901:port1", {"status": "up"})),
    "policy": (HEADER, step("firewall policy", "1", {"uuid": "12345678-abcd-1234-abcd-123456789012"}, op="create")),
    "scoped": (SCOPED + GROUP, step("firewall addrgrp", "sites", None, op="delete", vdom="blue")),
    "singleton": (HEADER, step(SYSLOG, "-", {"status": "enable"})),
    "defaults": (HEADER + "config log syslogd setting\nset status enable\nend\n", step(SYSLOG, "-", {})),
    "update": (HEADER + ADDRESS, step("firewall address", "west", {"comment": 'a "site" \\ b'})),
    "rename": (HEADER + ADDRESS + GROUP, step("firewall address", "west", {"name": "east"}, before={"name": "west"})),
    "create": (HEADER + ADDRESS, step("firewall addrgrp", "sites", {"member": "west"}, op="create")),
    "delete": (HEADER + GROUP, step("firewall addrgrp", "sites", None, op="delete")),
    "hook": (HEADER + NTP, step("system ntp/ntpserver", "-:1", {"server": "192.0.2.1"}, op="create")),
    "move": (HEADER + 'config firewall policy\nedit 1\nnext\nedit 2\nnext\nend\n',
             step("firewall policy", "2", {}, op="move", policy_order={"after": ["2", "1"]})),
    "scope": (HEADER, step("firewall addrgrp", "sites", None, op="delete", vdom="root")),
    "invalid": ("missing header", step("firewall address", "west", None, op="delete")),
}


class Profiles:
    @staticmethod
    def find_profile(platform, table, firmware):
        assert (platform, firmware) == ("fortios", "7.6.8 build3744")
        fields = {"firewall address": {"comment": "text", "subnet": "ipv4-network"},
                  "firewall policy": {}, SYSLOG: {"status": "text"},
                  "switch-controller managed-switch/ports": {"status": "text"},
                  "firewall addrgrp": {"member": "name-list"}}[table]
        return SimpleNamespace(platform=platform, attributes={k: SimpleNamespace(type=v) for k, v in fields.items()})


class Requests:
    @staticmethod
    def list_items(attribute, value, platform):
        assert platform == "fortios" and attribute.type == "name-list"
        return tokenize(value)


def outcome(rejection, function, *args, **kwargs):
    try:
        return function(*args, **kwargs)
    except rejection as exc:
        return [exc.reasons, exc.reason_codes, exc.reason_details]


@pytest.mark.parametrize("name", SNAPSHOTS)
def test_snapshot(name):
    host = SimpleNamespace(profiles=Profiles, request=Requests)
    assert outcome(Rejected, prediction.snapshot_after, *SNAPSHOTS[name], host=host) == json.loads(
        PINS.read_text())["snapshots"][name]


def test_eligibility():
    assert [outcome(Rejected, changeset.eligibility, *item) for item in ITEMS] == json.loads(
        PINS.read_text())["eligibility"]


def test_inverse_mode():
    assert [changeset.inverse_manual_policy_uuid(plan) for plan in PLANS] == json.loads(
        PINS.read_text())["inverse"]
