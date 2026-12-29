"""Effective RF channel reads across preparation, settlement, recovery and MCP unblock."""
from dataclasses import replace
import json
from pathlib import Path

import pytest

from enrollment_helpers import certify
from fake_ios import FakeIos
from netops_admin import cli, config, execute
from netops_admin.access import AccessError
from test_ios import make_runtime, request

NAME = "lab-ios"
TABLE = "wlc-rf-channel"
KEY = "24ghz:Example:6"
HEADER = "ap dot11 24ghz rf-profile Example"
DETAIL = "show ap rf-profile name Example detail"
MISSING = "the selected RF profile is absent or ambiguous"
MISMATCH = "the configured and effective RF channel state differ"


class Controller(FakeIos):
    def __init__(self):
        super().__init__("iolxe")
        train = "version " + self.firmware.rsplit(".", 1)[0]
        self.firmware = execute.load_profiles()["iosxe", TABLE].versions[0]
        self.lines[self.lines.index(train)] = "version " + self.firmware.rsplit(".", 1)[0]
        self.lines[-1:-1] = [HEADER, " channel add 6", "!"]
        self.saved = self.lines.copy()
        self.query_override["show version"] = f"Cisco IOS Software, C9800 Software (C9800), Version {self.firmware}\n"
        self.reads = 0
        self.fail_postcheck = False
        self.after_confirm = None
        self.disagree = False

    def _line(self, line, mode):
        if line == HEADER:
            mode[0] = "rf"
            return ""
        if mode[0] == "rf" and line == "channel remove 6":
            self.lines[self.lines.index(" channel add 6")] = " channel remove 6"
            return ""
        return super()._line(line, mode)

    def query_status(self, command):
        if command != DETAIL:
            return 0, self.query(command)
        self.queries.append(command)
        changed = " channel remove 6" in self.lines
        if changed and self.timer:
            self.reads += 1
            # The check account reads the snapshot and operational state first.
            if self.fail_postcheck and self.reads == 3:
                return 0, "RF Profile Name : Example\nBand : 2.4 GHz\n"
        if changed and self.timer is None and self.after_confirm:
            error, self.after_confirm = self.after_confirm, None
            raise error
        channels = "1,11" if changed and not self.disagree else "1,6,11"
        return 0, f"RF Profile Name : Example\nBand : 2.4 GHz\nDCA Channel List : {channels}\n"


@pytest.fixture
def controller(tmp_path):
    device = Controller()
    rt = make_runtime(tmp_path, device, simulate_unmeasured_profiles=True)
    rt.config = replace(rt.config, mcp_undo=True)
    rt.config.devices[NAME] = replace(rt.config.devices[NAME], opt_in=(TABLE,))
    certify(rt, device, NAME)
    return device, rt


def change(device, rt):
    req = request(device, table=TABLE, key=KEY, changes={"state": "excluded"}, endpoint_impact=KEY)
    preview = execute.preview(rt, NAME, req)
    assert preview["result"] == "ready", preview
    return execute.apply(rt, NAME, req, expected_plan_sha256=preview["plan_sha256"])


def test_failed_channel_postcheck_blocks_after_verified_return(controller):
    device, rt = controller
    device.fail_postcheck = True
    record = change(device, rt)
    assert record["result"] == "reverted", record["steps"]
    assert record["reason"] == "administrator table"
    assert record["device_blocked"] is True
    assert rt.store.blocked(NAME)["change_id"] == record["change_id"]
    assert device.saved == device.lines and " channel add 6" in device.saved
    assert device.saves == 1
    audit = [json.loads(line) for line in Path(rt.config.audit_file).read_text().splitlines()]
    for events in (rt.store.operation(record["change_id"])["steps"], audit):
        assert [e["detail"] for e in events if e.get("step") == "postcheck_failed"] == ["administrator table"]


def alter(device, case):
    if case == "missing":
        device.lines.remove(HEADER)
        device.lines.remove(" channel remove 6")
    elif case == "mismatch":
        device.disagree = True
    device.queries.clear()


@pytest.mark.parametrize("case", ["after", "mismatch", "missing"])
def test_mcp_channel_unblock(controller, monkeypatch, case):
    from test_mcp_undo_unblock import call
    from netops_admin import mcp_server

    device, rt = controller
    device.after_confirm = AccessError("connection lost")
    record = change(device, rt)
    assert record["result"] == "unknown" and record["device_blocked"]
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", rt.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: rt)
    alter(device, case)
    sent = device.sent_lines.copy()
    preview = call("admin_unblock_preview", {"device": NAME})
    result = call("admin_unblock", {"device": NAME, "reason": "checked the channel",
                                   "expected_unblock_sha256": preview.get("unblock_sha256", "0" * 64)})
    assert device.sent_lines == sent
    if case == "after":
        assert preview["result"] == "ready" and preview["observed"] == "after", preview
        assert result["result"] == "unblocked" and result["object"] == {"state": "excluded"}
        assert rt.store.blocked(NAME) is None
        assert device.queries.count(DETAIL) == 6
    else:
        detail = MISSING if case == "missing" else MISMATCH
        for response in (preview, result):
            assert response["result"] == "rejected"
            assert response["reason_codes"] == ["unblock_state_unverified"]
            assert response["reasons"] == [f"the actual state of device {NAME} could not be verified: {detail}"]
        assert rt.store.blocked(NAME)["change_id"] == record["change_id"]
        assert device.queries.count(DETAIL) == (0 if case == "missing" else 2)


@pytest.mark.parametrize("case", ["after", "mismatch", "missing"])
def test_cli_channel_recovery_and_operator_unblock(controller, monkeypatch, capsys, case):
    device, rt = controller
    device.after_confirm = KeyboardInterrupt()
    with pytest.raises(KeyboardInterrupt):
        change(device, rt)
    monkeypatch.setattr(config, "load_config", lambda path: rt.config)
    monkeypatch.setattr(cli, "build_runtime", lambda config: rt)
    alter(device, case)
    args = ["--config", "admin.json", "--device", NAME]
    rc = cli.main(["recover", *args])
    record, = json.loads(capsys.readouterr().out)["settled"]
    assert device.queries.count(DETAIL) == (0 if case == "missing" else 1)
    if case == "after":
        assert rc == 0 and record["result"] == "confirmed"
        assert record["reason"] == "confirmed before the interruption"
    else:
        assert rc == cli.EXIT_CONFIRMED_BLOCKED and record["result"] == "unknown"
        assert record["reason"] == "interrupted; state unreadable"
    # The operator command lifts a block after human investigation, without a device read.
    before = device.queries.copy()
    assert cli.main(["unblock", *args, "--reason", "investigated"]) == 0
    assert json.loads(capsys.readouterr().out) == {"device": NAME, "unblocked": case != "after", "strict_layer": None}
    assert rt.store.blocked(NAME) is None and device.queries == before
