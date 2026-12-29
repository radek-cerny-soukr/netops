"""A changed list of administrator accounts, found by the real accounts_check of the Cisco adapters.

The Admin uses these adapters as the plugin modules themselves, so what they raise is an api error until the Admin
converts it. Every expected value here was measured on the release before the family moved to its plugin."""

from __future__ import annotations

import pytest

import test_ios
import test_ios_ios_switchports as ios_vlan
import test_nxos
import test_nxos_nxos_switchport_admin as nxos_vlan
from approved_apply import approved_apply
from fake_ios import FakeIos
from netops_admin import enrollment, execute
from netops_admin.errors import Rejected

FOREIGN = {"ios": "username intruder privilege 15 secret 9 <REDIGOVANO>",
           "nxos": "username intruder password 5 SECRET-PASSWORD-SENTINEL  role network-admin"}
IOS_VLAN = "730"


class XeVlanDevice(ios_vlan.VlanTransport):
    """The VLAN database of the measured IOSvL2 table on the IOS XE switch image."""

    def __init__(self):
        super().__init__()
        database = self.database
        FakeIos.__init__(self, "iolxe-l2")
        self.database = database


class IosLab:
    name = "lab-ios"

    def __init__(self, tmp_path, platform, change):
        node = {"ios": "iosvl2", "iosxe": "iolxe-l2"}[platform]
        if change == "vlan":
            self.device = ios_vlan.VlanTransport() if platform == "ios" else XeVlanDevice()
            self.request = ios_vlan.request({"name": "netops-test"}, table="vlan", key=IOS_VLAN, op="create")
            self.written = "vlan " + IOS_VLAN
        else:
            self.device = FakeIos(node)
            self.request = test_ios.request(self.device)
            self.written = "interface " + self.device.port
        assert self.device.platform == platform
        self.port = self.device.port
        self.runtime = test_ios.make_runtime(tmp_path, self.device)
        # The timer returns the whole configuration, the inverse of a VLAN only the VLAN.
        self.timed = change != "vlan"

    def add(self):
        self.device.lines.insert(self.device.lines.index("interface " + self.device.port), FOREIGN["ios"])

    def add_to_the_return(self):
        saved = self.device.timer["checkpoint"]
        saved.insert(saved.index("interface " + self.device.port), FOREIGN["ios"])

    def remove(self):
        self.device.lines.remove(FOREIGN["ios"])

    def present(self):
        return FOREIGN["ios"] in self.device.lines


class NxosLab:
    name, timed, port = "lab-nxos", True, test_nxos.KEY

    def __init__(self, tmp_path, monkeypatch, change):
        self.device = nxos_vlan.LabNxos()
        monkeypatch.setattr(test_nxos.exec_module, "PAUSE", self.device.advance)
        self.runtime = test_nxos.make_runtime(tmp_path, self.device)
        if change == "vlan":
            self.request = test_nxos.request(table="vlan", op="create", key=nxos_vlan.VLAN,
                                             changes={"name": nxos_vlan.NAME})
            self.written = "vlan " + nxos_vlan.VLAN
        else:
            self.request = test_nxos.request()
            self.written = "interface " + test_nxos.KEY

    @staticmethod
    def _insert(body):
        body.insert(next(i for i, line in enumerate(body) if line.startswith("username ")), FOREIGN["nxos"])

    def add(self):
        self._insert(self.device.body)

    def add_to_the_return(self):
        saved = [*self.device.files.values(), *self.device.checkpoints.values()]
        assert saved
        for state in saved:
            self._insert(state["body"])

    def present(self):
        return FOREIGN["nxos"] in self.device.body


def open_lab(tmp_path, monkeypatch, platform, change="interface"):
    if platform == "nxos":
        return NxosLab(tmp_path, monkeypatch, change)
    return IosLab(tmp_path, platform, change)


def step(record, name):
    return [item for item in record["steps"] if item["step"] == name]


@pytest.mark.parametrize("returned", ["whole", "object"])
@pytest.mark.parametrize("change", ["interface", "vlan"])
@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos"])
def test_account_added_during_the_change_blocks_the_device(tmp_path, monkeypatch, platform, change, returned):
    lab = open_lab(tmp_path, monkeypatch, platform, change)
    seen = []

    def interfere(device, block):
        if lab.written in block and not seen:
            seen.append("write")
            lab.add()
            if lab.timed and returned == "object":
                lab.add_to_the_return()
        elif "no " + lab.written in block and returned == "whole":
            lab.remove()

    lab.device.on_apply = interfere
    record = approved_apply(lab.runtime, lab.name, lab.request)
    assert seen == ["write"] and lab.present() is (returned == "object")
    assert record["result"] == "reverted" and record["reason"] == "administrator table", record["steps"]
    assert [item["detail"] for item in step(record, "postcheck_failed")] == ["administrator table"]
    [start] = step(record, "revert_now_start" if lab.timed else "compensation_start")
    assert start["detail"] == "administrator table"
    assert record["device_blocked"] and lab.runtime.store.blocked(lab.name)["reason"] == "administrator table"


@pytest.mark.parametrize("platform", ["ios", "iosxe"])
def test_unblock_names_the_changed_accounts(tmp_path, monkeypatch, platform):
    lab = open_lab(tmp_path, monkeypatch, platform)
    lab.device.on_apply = test_ios.foreign_timer("netops-admin")
    record = approved_apply(lab.runtime, lab.name, lab.request)
    assert record["result"] == "unknown" and lab.runtime.store.blocked(lab.name)
    lab.device.on_apply = None
    lab.add()
    with pytest.raises(Rejected) as caught:
        execute.preview_unblock(lab.runtime, lab.name)
    assert caught.value.reasons == [
        "the actual state of device lab-ios could not be verified: the device accounts differ from the expected list "
        "(3 present, 2 expected)"]
    assert caught.value.reason_codes == ["unblock_state_unverified"]


@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos"])
def test_enrollment_refusal_leaves_as_an_admin_error(tmp_path, monkeypatch, platform):
    """The self-test starts the change without apply, so it converts the refusal of the adapter itself."""
    lab = open_lab(tmp_path, monkeypatch, platform)
    lab.runtime.store.clear_enrollment(lab.name)
    adapter = test_nxos.exec_module if platform == "nxos" else test_ios.exec_ios_module

    def refuse(*_args):
        raise adapter.Rejected(["the login of the write account is not known"], reason_codes=["value_invalid"])

    monkeypatch.setattr(adapter, "before_write", refuse)
    with pytest.raises(Rejected) as caught:
        enrollment.run(lab.runtime, lab.name, lab.port)
    assert caught.value.reasons == ["the login of the write account is not known"]
    assert caught.value.reason_codes == ["value_invalid"]
