"""The first change after a restart of Cisco IOS and IOS XE.

After a restart IOS prints one separator "!" above the version line. The first change adds the comment "! Last
configuration change at ..." and a second separator (measured on IOSv 15.9(3)M12). The configuration outside the planned
object is the same, so Admin must not report a foreign change; a real foreign change must still be found.

Only the IOSv header was measured. For IOSvL2 and for IOS XE (nodes iolxe and iolxe-l2) the start without the comment is
derived: the measured running configuration of the node without its comment and one separator.
"""
from __future__ import annotations

import pytest
from approved_apply import approved_apply
from fake_ios import NODES, FakeIos
from test_cisco_identity import IdentityIos, apply, snmp_request
from test_ios import baseline, make_runtime, request, steps

from netops_admin import enrollment, execute, plugin_host
from netops_admin.engine import build_plan, verify

snmp = plugin_host.cisco_layer("plan.cisco_snmp_profile")
exec_ios = plugin_host.cisco_layer("adapter.exec_ios")
ios = plugin_host.cisco_layer("plan.ios")
nxos = plugin_host.cisco_layer("plan.nxos")

STAMP = "! Last configuration change at 22:10:20 UTC Sun Nov 15 2026 by netops-admin"
SAVED = "! NVRAM config last updated at 22:11:02 UTC Sun Nov 15 2026 by netops-admin"
# a table of each of the three digest implementations: ios, cisco_identity and cisco_port_settings
TABLES = (("interface", None), ("vlan-membership", None), ("management-ssh", "global"), ("link-profile", None),
          ("stp-vlan-priority", "10"))

# written by Admin 1.0.27 for the measured running configurations with the comment
RELEASED = {
    ("iosv", "interface"): "fe684070708648f95f6630112ba165032b21d33e27f047875bcc3e36fb0979fd",
    ("iosv", "vlan-membership"): "ba925b5be2186aeff393999c5a9ff3e103f163e98f1660e8ff2ea915f584f9f9",
    ("iosv", "management-ssh"): "ba925b5be2186aeff393999c5a9ff3e103f163e98f1660e8ff2ea915f584f9f9",
    ("iosv", "link-profile"): "845fb142032056b70155f165d46e3315290fe4cc880dc1ae38650eb88071cf07",
    ("iosv", "stp-vlan-priority"): "ba925b5be2186aeff393999c5a9ff3e103f163e98f1660e8ff2ea915f584f9f9",
    ("iolxe", "interface"): "122c0ea69378b8c1ed1ef80c413ed1208a70147437ad462f5f860993a87aa317",
    ("iolxe", "vlan-membership"): "1f2b56ebe31e4126fb1323c6ddcc5988fc12e7ad2cf9a3866b79931a3a7fde45",
    ("iolxe", "management-ssh"): "1f2b56ebe31e4126fb1323c6ddcc5988fc12e7ad2cf9a3866b79931a3a7fde45",
    ("iolxe", "link-profile"): "1f2b56ebe31e4126fb1323c6ddcc5988fc12e7ad2cf9a3866b79931a3a7fde45",
    ("iolxe", "stp-vlan-priority"): "1f2b56ebe31e4126fb1323c6ddcc5988fc12e7ad2cf9a3866b79931a3a7fde45",
}


def without_stamp(text):
    """The header after a restart: no comment and one separator less."""
    lines = text.split("\n")
    index = next(number for number, line in enumerate(lines) if line.startswith("! Last configuration change at"))
    assert lines[index - 1] == lines[index + 1] == "!"
    return "\n".join(lines[:index] + lines[index + 2:])


def digest(node, text, table, key):
    platform, firmware, _switch, port, _path, _seconds = NODES[node]
    snapshot = ios.load(text, firmware)
    snapshot.platform = platform
    return snapshot.rest_digest(table, key or port)


class Restarted:
    """A device started from its saved configuration: the first configuration session adds the comment."""

    def __init__(self, node="iosv"):
        super().__init__(node)
        self.lines = without_stamp("\n".join(self.lines)).split("\n")
        self.saved = list(self.lines)
        self.changed = False

    def _line(self, line, mode):
        if line == "end" and mode[0] != "exec":
            self.changed = True
        return super()._line(line, mode)

    def snapshot(self):
        text = super().snapshot()
        version = next(line for line in self.lines if line.startswith("version "))
        return text.replace("\n!\n" + version, "\n!\n" + STAMP + "\n!\n" + version, 1) if self.changed else text


class RestartedIos(Restarted, FakeIos):
    pass


class RestartedIdentityIos(Restarted, IdentityIos):
    """The same start on a device that also answers the reads of SNMPv3 users."""


# ---- the digest ----

@pytest.mark.parametrize("node", tuple(NODES))
@pytest.mark.parametrize("table, key", TABLES)
def test_the_digest_is_the_same_before_and_after_the_first_change(node, table, key):
    text = baseline(node)
    assert digest(node, without_stamp(text), table, key) == digest(node, text, table, key)
    saved = text.replace("\n! Last configuration change at", "\n" + SAVED + "\n! Last configuration change at", 1)
    assert digest(node, saved, table, key) == digest(node, text, table, key)


@pytest.mark.parametrize("node, table, value", [(*key, value) for key, value in RELEASED.items()])
def test_a_digest_stored_by_the_released_version_still_matches(node, table, value):
    assert digest(node, baseline(node), table, dict(TABLES)[table]) == value


@pytest.mark.parametrize("table, key", TABLES)
@pytest.mark.parametrize("old, new", [
    ("\nline con 0\n", "\nip host foreign 192.0.2.77\nline con 0\n"),
    ("\nhostname ", "\nhostname x"),
    ("\nno scheduler allocate\n", "\n"),
])
def test_an_added_changed_or_removed_line_is_found(table, key, old, new):
    text = baseline("iosv")
    assert text.count(old) == 1
    assert digest("iosv", text.replace(old, new), table, key) != digest("iosv", without_stamp(text), table, key)


@pytest.mark.parametrize("table, key", TABLES)
@pytest.mark.parametrize("change", ("text", "separator"))
def test_a_change_inside_a_banner_is_found(table, key, change):
    text = baseline("iosv")
    line = "* Cisco in writing.                                                      *\n"
    assert text.count(line) == 3
    foreign = text.replace(line, "* Foreign text\n" if change == "text" else line + "!\n", 1)
    assert digest("iosv", foreign, table, key) != digest("iosv", without_stamp(text), table, key)


def test_the_plan_before_the_first_change_verifies_the_result_and_finds_a_foreign_line():
    device = FakeIos("iosv")
    text = baseline("iosv")
    plan = build_plan("ios", without_stamp(text).encode(), request(device), firmware=device.firmware)
    after = text.replace("interface GigabitEthernet0/2\n",
                         "interface GigabitEthernet0/2\n description netops-c45-test\n")
    assert verify(plan, text.encode(), "before")["result"] == "match"
    assert verify(plan, after.encode(), "after")["result"] == "match"
    foreign = after.replace("\nline con 0\n", "\nip host foreign 192.0.2.77\nline con 0\n")
    assert verify(plan, foreign.encode(), "after")["rest_matches"] is False


# ---- the whole operation on a device that has just started ----

@pytest.mark.parametrize("node", tuple(NODES))
def test_enrollment_after_a_restart_is_valid(tmp_path, node):
    device = RestartedIos(node)
    assert STAMP not in device.snapshot()
    runtime = make_runtime(tmp_path, device)
    runtime.notifier = lambda record: "sent"
    runtime.store.clear_enrollment("lab-ios")
    record = enrollment.run(runtime, "lab-ios", device.port)
    assert STAMP in device.snapshot()
    assert (record["result"], record["reason"]) == ("reverted", "enrollment self-test"), steps(record)
    assert record.get("enrollment") == "valid" and not runtime.store.blocked("lab-ios")


@pytest.mark.parametrize("node", tuple(NODES))
def test_change_and_undo_after_a_restart_are_confirmed(tmp_path, node):
    device = RestartedIos(node)
    runtime = make_runtime(tmp_path, device)
    record = approved_apply(runtime, "lab-ios", request(device))
    assert STAMP in device.snapshot()
    assert record["result"] == "confirmed", (record["reason"], steps(record))
    # the saved configuration is started again: the comment is gone and the undo is the next first change
    device.changed = False
    undone = execute.undo(runtime, record["change_id"], "operator asked to undo")
    assert undone["result"] == "confirmed", (undone["reason"], steps(undone))
    assert "description netops-c45-test" not in device.interface(device.port)
    assert not runtime.store.blocked("lab-ios")


@pytest.mark.parametrize("node", tuple(NODES))
def test_recover_after_a_restart_is_reverted(tmp_path, node):
    device = RestartedIos(node)
    runtime = make_runtime(tmp_path, device)

    class Killed(BaseException):
        pass

    def kill(fake, block):
        if block[:1] == ["configure terminal"]:
            fake.on_apply = None
            fake.apply(block, exec_ios.prompt_spec(fake.hostname))
            raise Killed()

    device.on_apply = kill
    with pytest.raises(Killed):
        approved_apply(runtime, "lab-ios", request(device))
    assert STAMP in device.snapshot()
    settled = execute.recover(runtime, "lab-ios")
    assert [(item["result"], item["reason"]) for item in settled] == [("reverted", "interrupted")], steps(settled[0])
    assert device.lines == device.saved and not runtime.store.blocked("lab-ios")


@pytest.mark.parametrize("old, new", [
    ("line con 0", ["ip host foreign 192.0.2.77", "line con 0"]),
    ("no scheduler allocate", ["scheduler allocate 4000 1000"]),
    ("no scheduler allocate", []),
])
def test_a_foreign_line_during_the_first_change_is_returned(tmp_path, old, new):
    device = RestartedIos("iosv")
    runtime = make_runtime(tmp_path, device)

    def foreign(fake, block):
        if block[:1] == ["configure terminal"]:
            fake.on_apply = None
            index = fake.lines.index(old)
            fake.lines[index:index + 1] = new

    device.on_apply = foreign
    record = approved_apply(runtime, "lab-ios", request(device))
    # the check after the change finds the foreign line; the return is then verified against the state before
    # (the check account saw the change in place, so the difference outside it blocks the device)
    assert (record["result"], record["reason"]) == ("reverted", "the configuration also changed outside the plan"), steps(record)
    assert runtime.store.blocked("lab-ios")["reason"] == "the configuration also changed outside the plan"
    assert record["postcheck_differences"] == ["configuration outside the planned object changed"]
    assert device.lines == device.saved and "description netops-c45-test" not in device.interface(device.port)


# ---- SNMPv3 users: IOS keeps them outside the running configuration, their operations have their own digest ----

FOREIGN = [
    ("line con 0", ["ip host foreign 192.0.2.77", "line con 0"]),
    ("no scheduler allocate", ["scheduler allocate 4000 1000"]),
    ("no scheduler allocate", []),
]


def snmp_subject(tmp_path, node):
    device = RestartedIdentityIos(node)
    return device, make_runtime(tmp_path, device), "lab-ios", lambda **fields: request(device, **fields)


def snmp_delete(subject):
    """The request that deletes the created user, on a device started again since the create."""
    subject[0].changed = False
    return subject[3](op="delete", table=snmp.USER, key="telemetry", changes={}, request_id="remove-snmp-user")


@pytest.mark.parametrize("node", tuple(NODES))
def test_snmp_user_create_and_delete_after_a_restart_are_confirmed(tmp_path, node):
    subject = snmp_subject(tmp_path, node)
    device, runtime, _name, _request = subject
    create = snmp_request(subject)
    assert STAMP not in device.snapshot()
    record = apply(subject, create)
    assert STAMP in device.snapshot()
    assert record["result"] == "confirmed", (record["reason"], steps(record))
    assert device.snmp_users == {"telemetry": "readers"}
    delete = snmp_delete(subject)
    assert STAMP not in device.snapshot()
    record = apply(subject, delete)
    assert STAMP in device.snapshot()
    assert record["result"] == "confirmed", (record["reason"], steps(record))
    assert device.snmp_users == {} and not runtime.store.blocked("lab-ios")


@pytest.mark.parametrize("op", ("create", "delete"))
@pytest.mark.parametrize("node", tuple(NODES))
@pytest.mark.parametrize("old, new", FOREIGN)
def test_a_foreign_line_during_the_first_snmp_user_change_is_found(tmp_path, node, op, old, new):
    subject = snmp_subject(tmp_path, node)
    device = subject[0]
    req = snmp_request(subject)
    if op == "delete":
        device.snmp_users["telemetry"] = "readers"
        req = snmp_delete(subject)
    if old not in device.lines:  # not every measured configuration has this statement
        device.lines.insert(device.lines.index("end"), old)
        device.saved = list(device.lines)

    def foreign(fake, block):
        if block[:1] == ["configure terminal"]:
            fake.on_apply = None
            index = fake.lines.index(old)
            fake.lines[index:index + 1] = new

    device.on_apply = foreign
    record = apply(subject, req)
    assert device.on_apply is None and STAMP in device.snapshot()
    assert record["result"] != "confirmed", (record["reason"], steps(record))


@pytest.mark.parametrize("node", tuple(NODES))
@pytest.mark.parametrize("key", ("telemetry", None))
def test_the_snmp_user_digest_ignores_only_the_header(node, key):
    text, (platform, firmware) = baseline(node), NODES[node][:2]

    def value(changed):
        return snmp.user_config_digest(changed, platform, key, firmware)

    assert value(without_stamp(text)) == value(text)
    line = next(line for line in text.split("\n") if line.startswith("hostname "))
    assert value(text.replace("\n" + line + "\n", "\n" + line + "\n!\n", 1)) != value(without_stamp(text))


# ---- NX-OS prints its header without separators ----

@pytest.mark.parametrize("table, key", (("interface", "Ethernet1/9"), ("management-ssh", "global"),
                                        ("link-profile", "Ethernet1/9")))
def test_the_nxos_header_never_enters_the_digest(table, key):
    from fake_nxos import FIRMWARE, RESTART_HEADER, fixture

    text = fixture("show-running-config__baseline.txt")
    header = [line for line in text.split("\n")[:5] if line.startswith("!")]
    assert len(header) == 3 and "\n!\n" not in text[:text.index("\nversion ")]
    restarted = text.replace(header[1], RESTART_HEADER, 1).replace(header[2], "!Time: Sun Nov 15 08:00:00 2026", 1)
    assert nxos.load(restarted, FIRMWARE).rest_digest(table, key) == nxos.load(text, FIRMWARE).rest_digest(table, key)
