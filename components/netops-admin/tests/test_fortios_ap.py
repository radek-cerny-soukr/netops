from dataclasses import replace
import json
import re
from pathlib import Path

import pytest

from conftest import WARN_MODES
from fake_webhook import FakeFortiOSWebhook
from netops_admin import plugin_host
from netops_admin import engine, execute
from netops_core.plugins.ft.plan import fortios, fortios_ap, fortios_lease, fortios_tab_wifi
from netops_admin.fortinet_execution import exec_fortios
from netops_admin.audit_projection import _project_event
from netops_admin.errors import Rejected
from netops_admin.profiles import find_profile
from netops_core.plugins.ft.identity import fortios as l1_fortios
from test_execute import audit_lines, make_runtime
from test_mcp_server import arguments, call, mcp_server

FIXTURES = Path(__file__).parent / "fixtures" / "fortios_ap_8_0_2"
WTPS = (FIXTURES / "wtp.conf").read_text()
PROFILES = (FIXTURES / "wtp-profiles.conf").read_text()
BSS = (FIXTURES / "bss.txt").read_text()
STATION = (FIXTURES / "station.txt").read_text()
EMPTY = (FIXTURES / "station-empty.txt").read_text()
STATUS = (FIXTURES / "wtp-status.txt").read_text()
CLIENT, = fortios_ap.stations(STATION)
VAP_BSSID = fortios_ap.stations(STATION)[CLIENT]["bssid"]
LINK = fortios_ap.bss(BSS)[VAP_BSSID]
AP = "SS000S0S00000004"


class Wireless(FakeFortiOSWebhook):
    def __init__(self):
        super().__init__()
        self.controller = fortios.parse_snapshot(
            WTPS + PROFILES + 'config wireless-controller vap\n'
            '    edit "ssid01"\n    next\n    edit "ssid02"\n    next\n'
            '    edit "ssid03"\n    next\nend\n'
        )
        self.station = True
        self.station_roams_after = None
        self.station_reads = 0
        self.station_read_delays = []
        self.station_read_failure = False
        self.status = STATUS
        self.disconnect_changes_state = True
        self.runtime_broadcast_follows_config = True
        self.disconnections = 0

    def snapshot(self):
        return super().snapshot() + "\n".join(plugin_host.exports("prediction").fortios_text(self.controller)) + "\n"

    def check_query(self, command):
        if command.startswith(exec_fortios.SWITCH_INFO + " poe detail "):
            return (FIXTURES / "poe-on.txt").read_text()
        if command == fortios_ap.BSS:
            if not self.runtime_broadcast_follows_config:
                return BSS
            active = [BSS.splitlines()[0]]
            for line, row in zip(BSS.splitlines()[1:], fortios_ap.bss(BSS).values(), strict=True):
                ap = self.controller.section(fortios_tab_wifi.WTP).entries[row["ap"]]
                radio = self.controller.section(fortios_tab_wifi.WTP_PROFILE).entries[
                    ap.value("wtp-profile")].section(f"radio-{row['radio']}")
                if row["vap"] in radio.values("vaps"):
                    active.append(line)
            return "\n".join(active) + "\n"
        if command == fortios_ap.STATIONS:
            self.station_reads += 1
            if self.station_read_failure and self.disconnections:
                raise fortios_ap.unreadable()
            if self.station_reads == self.station_roams_after:
                new_bssid = next(mac for mac, row in fortios_ap.bss(BSS).items()
                                 if row["ap"] != LINK["ap"] and row["radio"] == LINK["radio"]
                                 and row["vap"] == LINK["vap"])
                return STATION.replace(VAP_BSSID, new_bssid).replace("192.0.2.3:5246", "192.0.2.2:5246")
            return STATION if self.station and VAP_BSSID in self.check_query(fortios_ap.BSS) else EMPTY
        if command == "get wireless-controller wtp-status":
            return self.status
        for table in (fortios_tab_wifi.WTP, fortios_tab_wifi.WTP_PROFILE):
            if command.startswith(f'show {table} "'):
                key = l1_fortios.tokenize(command)[-1]
                node = self.controller.section(table).entries[key]
                return "\n".join([f"config {table}", f'    edit "{key}"',
                                  *plugin_host.exports("prediction").fortios_text(node, "        "), "    next", "end", ""])
        return super().check_query(command)

    def check_query_status(self, command):
        return 0, self.check_query(command)

    def query_status(self, command):
        return 0, self.check_query(command)

    def _run(self, lines, automatic=False):
        if list(lines) == [fortios_ap.KICK + CLIENT]:
            self.disconnections += 1
            if self.disconnect_changes_state:
                self.station = False
            return 1
        if lines and lines[0] in ("config " + fortios_tab_wifi.WTP, "config " + fortios_tab_wifi.WTP_PROFILE):
            tokens = [l1_fortios.tokenize(line) for line in lines]
            parent = self.controller.section(" ".join(tokens[0][1:])).entries[tokens[1][1]]
            node = parent
            for op, *fields in tokens[2:-2]:
                if op == "config":
                    node = parent.section(fields[0])
                elif op == "end":
                    node = parent
                elif op == "set":
                    node.attrs[fields[0]] = l1_fortios.Attr(tuple(fields[1:]), 0)
                elif op == "unset":
                    node.attrs.pop(fields[0], None)
            return len(lines)
        return super()._run(lines, automatic)


@pytest.fixture
def served_wireless(tmp_path, monkeypatch):
    device = Wireless()
    runtime = make_runtime(tmp_path, device)
    runtime.config = replace(runtime.config, mcp_undo=True)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    return device, runtime


def approved(body):
    preview = call("admin_preview", body)
    assert preview["result"] == "ready", preview
    return preview, call("admin_apply", body | {"expected_plan_sha256": preview["plan_sha256"]})


def test_proxy_deauth_compares_association_and_reports_readback(served_wireless):
    device, runtime = served_wireless
    body = arguments(table=fortios_ap.CLIENT, op="clear", key=CLIENT, changes={})
    assert call("admin_preview", body)["reason_codes"] == ["endpoint_impact_required"]
    body["endpoint_impact"] = CLIENT
    assert call("admin_apply", body)["reason_codes"] == ["clear_preview_required"]
    before = device.snapshot()
    preview, result = approved(body)
    assert preview["predicted"]["before"]["entries"][0]["ap"] == LINK["ap"]
    assert preview["inverse_commands"] == 0
    assert result["result"] == "confirmed", result
    assert result["readback"] == {"mac": CLIENT, "associated": False}
    assert device.disconnections == 1
    assert device.snapshot() == before
    assert runtime.store.records()[0]["plan"]["inverse"] == []
    assert call("admin_preview", body | {"request_id": "test-e16-disconnected"})["reason_codes"] == ["clear_no_entry"]


def test_proxy_deauth_does_not_confirm_a_client_still_associated(served_wireless):
    device, runtime = served_wireless
    device.disconnect_changes_state = False
    runtime.sleep = device.station_read_delays.append
    _preview, result = approved(arguments(table=fortios_ap.CLIENT, op="clear", key=CLIENT, changes={},
                                          endpoint_impact=CLIENT))
    assert result["result"] == "unknown"
    assert result["readback"]["associated"]
    assert device.station_read_delays == [0.25] * 3


@pytest.mark.parametrize("table, key", [(fortios_tab_wifi.WTP, LINK["ap"]), (fortios_tab_wifi.VAP, LINK["vap"])])
def test_proxy_deauth_refuses_a_protected_association(served_wireless, table, key):
    device, runtime = served_wireless
    runtime.config.devices["lab"].protected[table] = [key]
    body = arguments(table=fortios_ap.CLIENT, op="clear", key=CLIENT, changes={}, endpoint_impact=CLIENT)
    assert call("admin_preview", body)["reason_codes"] == ["clear_protected_target"]
    assert device.disconnections == 0


def test_proxy_deauth_refuses_station_roaming_at_dispatch(served_wireless):
    device, _runtime = served_wireless
    device.station_roams_after = 3  # preview, apply preflight, then immediately before kickmac
    body = arguments(table=fortios_ap.CLIENT, op="clear", key=CLIENT, changes={}, endpoint_impact=CLIENT)
    _, result = approved(body)
    assert result["reason_codes"] == ["plan_changed"], result
    assert device.disconnections == 0


def test_proxy_deauth_returns_unknown_on_rejected_readback(served_wireless):
    device, _runtime = served_wireless
    device.station_read_failure = True
    _, result = approved(arguments(table=fortios_ap.CLIENT, op="clear", key=CLIENT, changes={},
                                   endpoint_impact=CLIENT))
    assert result["result"] == "unknown", result
    assert result["reason_codes"] == ["clear_readback_unreadable"]
    assert device.disconnections == 1


def test_proxy_radio_membership_apply_and_exact_undo(served_wireless):
    device, runtime = served_wireless
    profile = device.controller.section(fortios_tab_wifi.WTP).entries[LINK["ap"]].value("wtp-profile")
    field = f"radio-{LINK['radio']}-vaps"
    members = device.controller.section(fortios_tab_wifi.WTP_PROFILE).entries[profile].section(
        f"radio-{LINK['radio']}").values("vaps")
    before = device.snapshot()
    body = arguments(table=fortios_tab_wifi.WTP_PROFILE, op="update", key=profile,
                     changes={field: " ".join(vap for vap in members if vap != LINK["vap"])})
    assert call("admin_preview", body)["reason_codes"] == ["endpoint_impact_required"]
    body["endpoint_impact"] = profile
    assert call("admin_apply", body)["reason_codes"] == ["fortios_object_preview_required"]
    preview = call("admin_preview", body)
    assert preview["wireless_impact"]["clients"] == [CLIENT]
    assert preview["wireless_impact"]["access_points"] == [LINK["ap"]]
    device.station = False
    result = call("admin_apply", body | {"expected_plan_sha256": preview["plan_sha256"]})
    assert result["result"] == "confirmed", result
    plan = runtime.store.operation(result["change_id"])["plan"]
    assert plan["wireless_impact"]["client_count"] == 0
    assert CLIENT not in str(plan)
    with pytest.raises(Rejected, match="lacks FortiAP radio impact"):
        engine._read_plan({name: value for name, value in plan.items() if name != "wireless_impact"})
    assert VAP_BSSID not in device.check_query(fortios_ap.BSS)
    returned = execute.undo(runtime, result["change_id"], "restore radio binding")
    assert returned["result"] == "confirmed", returned
    assert device.snapshot() == before


@pytest.mark.parametrize("admin", ["enable", None, "disable", "discovered"])
def test_proxy_ap_undo_preserves_prior_authorization(served_wireless, admin):
    device, runtime = served_wireless
    ap = device.controller.section(fortios_tab_wifi.WTP).entries[AP]
    if admin is None:
        ap.attrs.pop("admin")
    else:
        ap.attrs["admin"] = l1_fortios.Attr((admin,), 0)
    before = device.snapshot()
    body = arguments(table=fortios_tab_wifi.WTP, op="update", key=AP,
                     changes={"admin": "enable", "name": "meeting-room", "wtp-profile": "FAP244K-default"})
    assert call("admin_apply", body)["reason_codes"] == ["fortios_object_preview_required"]
    preview, result = approved(body)
    assert ("set admin enable" in preview["commands"]) == (admin in {"disable", "discovered"})
    assert result["result"] == "confirmed", result
    returned = execute.undo(runtime, result["change_id"], "restore discovered AP")
    assert returned["result"] == "confirmed", returned
    assert device.snapshot() == before


def test_proxy_ap_authorization_undo_after_joining(served_wireless):
    device, _runtime = served_wireless
    ap = device.controller.section(fortios_tab_wifi.WTP).entries[AP]
    ap.attrs["admin"] = l1_fortios.Attr(("discovered",), 0)
    before = device.snapshot()
    _, change = approved(arguments(table=fortios_tab_wifi.WTP, op="update", key=AP,
                                   changes={"admin": "enable", "name": "meeting-room"}))
    assert change["result"] == "confirmed", change
    device.status = STATUS.replace("Disconnected", "Connected").replace("N/A", "0-192.0.2.4:5246")
    device.status = device.status.replace(f"WTP: {AP}", "WTP: meeting-room")
    undo = {"change_id": change["change_id"], "reason": "restore previous authorization"}
    preview = call("admin_undo_preview", undo)
    assert preview["result"] == "ready", preview
    assert preview["endpoint_impact"] == AP
    result = call("admin_undo", undo | {"expected_plan_sha256": preview["plan_sha256"]})
    assert result["result"] == "confirmed", result
    assert device.snapshot() == before


def test_proxy_ap_protects_the_serial_and_previews_changed_profile(served_wireless):
    device, runtime = served_wireless
    profiles = device.controller.section(fortios_tab_wifi.WTP_PROFILE)
    replacement = fortios.parse_snapshot(PROFILES.replace("FAP244K-default", "FAP244K-other")
                                         .replace('set vaps "ssid01" "ssid02"', 'set vaps "ssid01"'))
    profiles.entries["FAP244K-other"] = replacement.section(fortios_tab_wifi.WTP_PROFILE).entries["FAP244K-other"]
    body = arguments(table=fortios_tab_wifi.WTP, op="update", key=AP,
                     changes={"admin": "enable", "name": "meeting-room", "wtp-profile": "FAP244K-other"})
    assert call("admin_preview", body)["wireless_impact"] == {
        "before": {"ssid01": "ssid01", "ssid02": "ssid02", "ssid03": "ssid03"},
        "after": {"ssid01": "ssid01", "ssid03": "ssid03"},
    }
    protected = runtime.config.devices["lab"].protected
    protected[fortios_tab_wifi.VAP] = ["ssid02"]
    assert call("admin_preview", body)["reason_codes"] == ["clear_protected_target"]
    protected.clear()
    protected[fortios_tab_wifi.WTP] = [AP.lower()]
    refused = call("admin_preview", body)
    assert refused["result"] == "rejected" and refused["reasons"] == [f"object {AP!r} is protected"]


@pytest.mark.parametrize("override", [
    {"override-vap-status": "enable", "vap-status": "disable"},
    {"override-vaps": "enable"},
    {"mode": "disabled"},
    None,
])
def test_proxy_radio_excludes_overridden_or_absent_ap(served_wireless, override):
    device, _runtime = served_wireless
    wtp = device.controller.section(fortios_tab_wifi.WTP).entries[LINK["ap"]]
    if override is None:
        device.status = re.sub(rf"(?ms)^WTP: {LINK['ap']}.*?(?=^WTP:|\Z)", "", STATUS)
    else:
        wtp.section(f"radio-{LINK['radio']}").attrs.update(
            {name: l1_fortios.Attr((value,), 0) for name, value in override.items()})
    profile = wtp.value("wtp-profile")
    preview = call("admin_preview", arguments(table=fortios_tab_wifi.WTP_PROFILE, op="update", key=profile,
                   changes={f"radio-{LINK['radio']}-vaps": "ssid02"}, endpoint_impact=profile))
    assert preview["result"] == "ready", preview
    assert preview["wireless_impact"]["online"] == []
    assert preview["wireless_impact"]["access_points"] == ([LINK["ap"]] if override is None else [])


@pytest.mark.parametrize("override_band, reason", [(True, "action_unsupported"), (False, "clear_readback_unreadable")])
def test_proxy_radio_refuses_unverified_radio_or_status(served_wireless, override_band, reason):
    device, _runtime = served_wireless
    wtp = device.controller.section(fortios_tab_wifi.WTP).entries[LINK["ap"]]
    if override_band:
        wtp.section(f"radio-{LINK['radio']}").attrs["override-band"] = l1_fortios.Attr(("enable",), 0)
    else:
        device.status = STATUS.rsplit("connection-state", 1)[0]
    profile = wtp.value("wtp-profile")
    preview = call("admin_preview", arguments(table=fortios_tab_wifi.WTP_PROFILE, op="update", key=profile,
                   changes={f"radio-{LINK['radio']}-vaps": "ssid02"}, endpoint_impact=profile))
    assert preview["reason_codes"] == [reason]


def test_proxy_radio_removes_last_vap_and_rest_inverse_accepts_empty_list(served_wireless):
    device, runtime = served_wireless
    profile = "FAP244K-default"
    body = arguments(table=fortios_tab_wifi.WTP_PROFILE, op="update", key=profile,
                     changes={"radio-3-vaps": None}, endpoint_impact=profile)
    before = fortios_lease.config_digest(fortios.load(device.snapshot(), "8.0.2 build0251",
                                             requests=plugin_host.host().request))
    preview, result = approved(body)
    assert "unset vaps" in preview["commands"]
    assert result["result"] == "confirmed", result
    assert execute.undo(runtime, result["change_id"], "restore radio binding")["result"] == "confirmed"
    assert fortios_lease.config_digest(fortios.load(device.snapshot(), "8.0.2 build0251",
                                           requests=plugin_host.host().request)) == before
    selected = find_profile("fortios", fortios_tab_wifi.WTP_PROFILE, "8.0.2 build0251")
    inverse = fortios.rest_inverse(selected, "update", profile, preview["commands"], "192.0.2.1")
    assert json.loads(inverse["body"]) == {"radio-3": {"vaps": []}}


def test_measured_poe_cycle_samples():
    class Samples:
        def check_query(self, command):
            return self.text

    samples = Samples()
    samples.text = (FIXTURES / "poe-on.txt").read_text()
    serial = exec_fortios.SWITCH_HEADER.search(samples.text)[1]
    on = exec_fortios.switch_poe_status(samples, f"{serial}:port3")
    samples.text = (FIXTURES / "poe-off.txt").read_text()
    off = exec_fortios.switch_poe_status(samples, f"{serial}:port3")
    assert on.delivering()
    assert off.depleted(on) and off.readback()["poe"] == "Requesting Power"


def test_proxy_poe_read_is_scoped_and_read_only(served_wireless, tmp_path):
    device, runtime = served_wireless
    serial = exec_fortios.SWITCH_HEADER.search((FIXTURES / "poe-on.txt").read_text())[1]
    result = call("admin_poe_status", {"device": "lab", "key": f"{serial}:port3"})
    assert result["result"] == "ok", result
    assert result["poe"] == "Delivering Power"
    assert result["current_ma"] > 0
    assert call("admin_poe_status", {"device": "lab", "key": "port3"})["reason_codes"] == ["clear_invalid_target"]
    runtime.store.clear_enrollment("lab")
    assert call("admin_poe_status", {"device": "lab", "key": f"{serial}:port3"})["reason_codes"] == [
        "enrollment_required"]
    reads = [(row["event"], row["result"], row.get("reason_code")) for row in audit_lines(tmp_path)]
    assert reads == [("poe-status", "ok", None), ("poe-status", "rejected", "enrollment_required")]
    exported = [_project_event(line) for line in (tmp_path / "audit" / "audit.jsonl").read_bytes().splitlines()]
    assert [row["result"] for row in exported] == ["ok", "rejected"]
    assert all("key" not in row for row in exported)
    assert not device.applied_blocks


def test_deauth_through_admin_worker_rpc(served_wireless, tmp_path, monkeypatch):
    import asyncio
    import os
    from types import SimpleNamespace

    from netops import ipc, worker

    device, _runtime = served_wireless
    uid = os.geteuid()
    monkeypatch.setattr(worker, "UIDS", {"admin": uid, "gateway": uid})
    monkeypatch.setattr(ipc, "UIDS", {"admin": uid})
    monkeypatch.setattr(worker, "TARGET_LOCK_ROLES", ())
    monkeypatch.setattr(worker, "os", SimpleNamespace(geteuid=os.geteuid, getegid=os.getegid,
                                                     getgroups=lambda: [], environ=os.environ.copy(), chmod=os.chmod))
    monkeypatch.setattr(worker, "RUNTIME", tmp_path)
    monkeypatch.setattr(ipc, "RUNTIME", tmp_path)
    monkeypatch.setattr(worker, "role_environment", lambda _role: tmp_path)
    monkeypatch.setattr(worker, "admin_devices", lambda *_args: ())
    (tmp_path / "admin").mkdir()

    async def call_worker(name, body):
        # the gateway passes the security modes of each call; warn runs this untested build as 1.0.18 did
        response = await ipc.rpc("admin", {"action": "call", "name": name, "arguments": body,
                                           "security_modes": {"document": dict(WARN_MODES)}})
        return response["result"]["structuredContent"]

    async def probe():
        server = asyncio.create_task(worker.run("admin"))
        try:
            while not (tmp_path / "admin" / "worker.sock").exists():
                if server.done():
                    await server
                await asyncio.sleep(.01)
            body = arguments(table=fortios_ap.CLIENT, op="clear", key=CLIENT, changes={}, endpoint_impact=CLIENT)
            preview = await call_worker("admin_preview", body)
            assert preview["result"] == "ready", preview
            result = await call_worker("admin_apply", body | {"expected_plan_sha256": preview["plan_sha256"]})
            assert result["result"] == "confirmed", result
        finally:
            server.cancel()
            await asyncio.gather(server, return_exceptions=True)

    async def bounded_probe():
        await asyncio.wait_for(probe(), timeout=10)

    asyncio.run(bounded_probe())
    assert device.disconnections == 1
