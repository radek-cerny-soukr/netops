"""Extreme Switch Engine images (5320, 4220) through the public Helper reads, with real captures at the SSH boundary.

The universal hardware prints ``Image : Extreme Networks Switch Engine version <base> <build>`` where the older
switches print ``ExtremeXOS version``; both banners identify the same ``exos`` profile.
"""

import asyncio
from pathlib import Path

import pytest

from netops import worker
from netops_helper import engine, normalization, plugin_host, proxy, server, triage_health
from netops_core.plugins.xt.disclosure import config_exos_adapter
from test_proxy_contracts import _device, _egress, _inventory, _write


FIXTURES = Path(__file__).parent / "fixtures/real/exos/switch-engine_33.7.1.6-patch1-32"
X440 = Path(__file__).parent / "fixtures/real/exos/switch-health"
PROFILE = "exos"
BUILD = "33.7.1.6-patch1-32"
MODELS = {"5320": "5320-48T-8XE-SwitchEngine", "4220": "4220-12P-4X-SwitchEngine"}
LOG = ("show log messages nvram severity warning starting date 12/05/2026 time 00:00:00 "
       "ending date 12/05/2026 time 23:59:59")
NVRAM = "show log messages nvram"


def captured(name):
    return (FIXTURES / name).read_text()


@pytest.fixture
def public(tmp_path, monkeypatch):
    answers = {"show version": captured("4220-version.out"), "show switch": captured("4220-switch.out"),
               LOG: captured("4220-log-nvram-warning.out"), NVRAM: captured("4220-log-nvram-warning.out")}
    calls = []
    private = tmp_path / "helper"
    private.mkdir()
    _write(private / "vault.json", {"version": 2, "credentials": {
        "device-a-account": {"kind": "password", "login": "reader", "value": "fixture-password"},
    }}, 0o600)
    path = tmp_path / "inventory.json"
    monkeypatch.setattr(worker, "STATE", tmp_path)
    monkeypatch.setattr(proxy, "INVENTORY", path)
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)

    def transport(auth, platform, command, **kwargs):
        assert platform == PROFILE
        calls.append(command)
        result = answers[command]
        if isinstance(result, BaseException):
            raise result
        return result if isinstance(result, tuple) else (0, result)

    monkeypatch.setattr(engine, "_exec_read", transport)
    bridge = worker.HelperBridge()

    def ask(tool, *, enabled, read_inventory=None, ssh_platform="exos", **arguments):
        section = {
            "account_role": "read-only", "ssh_platform": ssh_platform, "device_types": ["switch"],
            "enabled_queries": enabled, "read_inventory": read_inventory or {"interfaces": ["1"]},
            "egress": {**_egress(), "tcp_ports": [22]},
            "rate_limit": {"requests": 60, "window_seconds": 60},
        }
        _write(path, _inventory(_device(section, "exos")))
        if tool not in {"read_query_catalog", "helper_status"}:
            arguments["target"] = "device-a"
        result = asyncio.run(bridge.call(server.mcp, tool, arguments))
        return result.get("structuredContent", result)

    return ask, answers, calls


@pytest.mark.parametrize("ssh_platform", ["exos", "extreme_exos", "extreme_switch_engine"])
def test_exos_platform_names_through_public_tools(public, ssh_platform):
    ask, _, _ = public
    enrollment = {"enabled": ["version", "switch"], "ssh_platform": ssh_platform}
    for platform in ("exos", "extreme_exos", "extreme_switch_engine"):
        result = ask("ssh_read", **enrollment, platform=platform, query="version")
        assert result.get("ok"), result
        assert result["platform"] == PROFILE
    scope = ask("target_scope", **enrollment)
    assert scope["ssh_platform"] == PROFILE
    status = ask("helper_status", **enrollment)
    assert status["invalid_target_count"] == 0
    assert status["target_aliases"] == ["device-a"]


def test_exos_catalogue_platform_names(public):
    ask, _, _ = public
    canonical = ask("read_query_catalog", enabled=[], platform=PROFILE, query_prefix="version")
    assert canonical.get("ok"), canonical
    assert set(canonical["queries"]) == {PROFILE}
    for alias in ("exos", "extreme_switch_engine"):
        assert ask("read_query_catalog", enabled=[], platform=alias, query_prefix="version") == canonical


def log_read(public):
    return public[0]("ssh_read", enabled=["version", "switch", "log_history"], platform=PROFILE,
                     query="log_history", parameters={
                         "source": "nvram", "severity": "warning", "begin_date": "2026-12-05",
                         "begin_time": "00:00:00", "end_date": "2026-12-05", "end_time": "23:59:59"})


@pytest.mark.parametrize("switch", sorted(MODELS))
def test_identity_reads_the_switch_engine_banner(switch):
    version, switch_text = captured(switch + "-version.out"), captured(switch + "-switch.out")
    record = normalization.parse_identity(PROFILE, version + switch_text)
    assert record["os_version"] == "33.7.1.6"
    assert record["model"] == MODELS[switch]
    old = (X440 / "x440-version.out").read_text()
    assert normalization.parse_identity(PROFILE, old)["os_version"] == "33.7.1.6"
    with pytest.raises(normalization.IdentityError):
        normalization.parse_identity(PROFILE, version.replace("Switch Engine version", "Switch Engines version"))


def test_log_history_on_switch_engine_returns_data_of_a_tested_build(public):
    result = log_read(public)
    assert result.get("ok"), result
    coverage = result["log_history"]
    assert coverage["source"] == "nvram" and coverage["device_messages"] == 40
    assert coverage["by_severity"]["warning"] == 36 and coverage["by_severity"]["error"] == 1
    # The measured window: the whole day, read at 20:34 on a switch whose NVRAM starts at 18:18. The three
    # <UNKNW:...> records (also printed by older ExtremeXOS) are complete log lines: since 1.0.18 (section 83,
    # logs are returned whole) an unknown event identifier is selected and counted, not unreadable.
    assert coverage["selected_messages"] == 40 and coverage["unreadable_lines"] == 0
    assert coverage["unparsed_lines_text"] == []
    assert result["status"] == "incomplete" and not result["complete"]
    # Only the window checks remain: the capture is complete and no record is withheld.
    assert set(coverage["incomplete_reasons"]) == {"window_end_after_device_clock", "window_start_not_retained"}
    # ssh_read log_history ran live on the 4220-12P-4X with 33.7.1.6-patch1-32 (1.0.18): the model of show switch,
    # read for the clock, makes the build a tested one, and the Core comparison adds no firmware warning.
    support = result["firmware_support"]
    assert (support["status"], support["model"], support["device_version"]) == ("tested", MODELS["4220"], BUILD)
    codes = {warning["code"] for warning in result.get("warnings", ())}
    assert not {"firmware_untested", "firmware_version_unknown"} & codes
    # The catalogue date YYYY-MM-DD reaches the switch as MM/DD/YYYY; the switch refuses the ISO form.
    assert public[2][:3] == ["show version", "show switch", LOG]
    assert not any("2026-12-05" in command for command in public[2])


def test_switch_engine_date_refusal_is_not_empty(public):
    public[1][LOG] = captured("log-iso-date-refused.out")
    result = log_read(public)
    assert not result["complete"]
    assert result["status"] not in ("ok", "empty")
    assert result["log_history"]["selected_messages"] == 0


def test_health_identity_and_patch_on_switch_engine(public):
    public[1]["show version"] = captured("5320-version.out")
    public[1]["show switch"] = captured("5320-switch.out")
    result = public[0]("triage_health", enabled=["version", "switch"])
    assert result.get("ok"), result
    assert result["identity"]["os_version"] == "33.7.1.6"
    assert result["identity"]["model"] == MODELS["5320"]
    assert result["firmware_support"]["status"] == "untested"
    assert result["firmware_support"]["device_version"] == BUILD
    assert public[2] == ["show version", "show switch"]


@pytest.mark.parametrize("switch", sorted(MODELS))
def test_triage_health_firmware_reads_the_patch(switch):
    version = captured(switch + "-version.out")
    identity = normalization.parse_identity(PROFILE, version + captured(switch + "-switch.out"))
    support = triage_health.exos_firmware(identity, version, "switch health")
    assert support["firmware_support"]["device_version"] == BUILD


@pytest.mark.parametrize("switch", sorted(MODELS))
def test_config_read_identity_of_switch_engine(switch):
    firmware, _ = config_exos_adapter.verify_identity(captured(switch + "-version.out"),
                                                      captured(switch + "-switch.out"))
    assert firmware == (MODELS[switch], "33.7.1.6", "patch1-32")
    assert config_exos_adapter.firmware_record(firmware)
    # live config_read and config_diff of 2026-12-06 on both switches
    assert config_exos_adapter.firmware_support(firmware)["status"] == "tested"
    other = (firmware[0].replace(firmware[0].split("-", 1)[0], "5420F"), *firmware[1:])
    assert config_exos_adapter.firmware_record(other)
    assert config_exos_adapter.firmware_support(other)["status"] == "untested"
    old = (FIXTURES.parent / "x440g2-12p-10g4_33.7.1.6")
    assert config_exos_adapter.version_identity((old / "version.txt").read_text()) == ("33.7.1.6", "patch1-11")


TRACE = "traceroute vr VR-Default 192.0.2.1"
TRACE_INVENTORY = {"interfaces": ["1"], "virtual_routers": ["VR-Default"], "addresses": ["192.0.2.1", "192.0.2.28"]}


@pytest.mark.parametrize(("query", "command", "parameters"), [
    ("traceroute", TRACE, {"vr": "VR-Default", "address": "192.0.2.1"}),
    ("traceroute_source", TRACE + " from 192.0.2.28", {"vr": "VR-Default", "address": "192.0.2.1", "source": "192.0.2.28"}),
])
def test_traceroute_timeout_names_the_trace_not_the_ssh_path(public, query, command, parameters):
    # 5320 (2026-12-05): a gateway that does not answer traceroute prints 30 lines of * in about 100 seconds; the
    # switch has no hop limit or wait option, so the read ends at the 60-second deadline of the Helper.
    ask, answers, calls = public
    answers["show version"] = captured("5320-version.out")
    answers["show switch"] = captured("5320-switch.out")
    answers[command] = TimeoutError("SSH command did not finish within 60 seconds")
    result = ask("ssh_read", enabled=["version", "switch", query], read_inventory=TRACE_INVENTORY,
                 platform=PROFILE, query=query, parameters=parameters)
    assert command in calls
    assert result["ok"] is False and result["error_code"] == "timeout"
    assert result["error"] == plugin_host.xt_layer("read.page_exos")._EXOS_TRACEROUTE_TIMEOUT
    assert "SSH port" not in result["error"] and "100 seconds" in result["error"]


def test_other_exos_query_timeout_keeps_the_transport_advice(public):
    ask, answers, calls = public
    answers["show switch"] = TimeoutError("SSH command did not finish within 60 seconds")
    result = ask("ssh_read", enabled=["version", "switch"], platform=PROFILE, query="switch")
    assert result["ok"] is False and result["error_code"] == "timeout"
    assert result["error"] == engine._TRANSPORT_ADVICE["timeout"]


@pytest.mark.parametrize("switch", sorted(MODELS))
def test_catalogue_read_of_a_tested_switch_engine_model_has_no_warning(public, switch):
    # show version prints no model; show switch names it, and 33.7.1.6-patch1-32 on the 5320-48T-8XE and the
    # 4220-12P-4X has live evidence (1.0.18), so the read carries no firmware warning (1.0.19).
    ask, answers, calls = public
    answers["show version"] = captured(switch + "-version.out")
    answers["show switch"] = captured(switch + "-switch.out")
    answers["show vlan"] = "Untagged ports auto-move: Inform\n"
    result = ask("ssh_read", enabled=["version", "switch", "vlan_summary"], platform=PROFILE, query="vlan_summary")
    assert result["ok"] is True, result
    assert not [item for item in result.get("warnings", ()) if str(item.get("code", "")).startswith("firmware_")]
    assert calls == ["show version", "show switch", "show vlan"]


def test_catalogue_read_warning_names_an_unmeasured_model(public):
    # show version prints no model, so firmware_untested of ssh_read had model null (116/119 reads).
    ask, answers, calls = public
    model = "5420F-48P-4XE-SwitchEngine"
    answers["show version"] = captured("5320-version.out")
    answers["show switch"] = captured("5320-switch.out").replace(MODELS["5320"], model)
    answers["show vlan"] = "Untagged ports auto-move: Inform\n"
    result = ask("ssh_read", enabled=["version", "switch", "vlan_summary"], platform=PROFILE, query="vlan_summary")
    warnings = [item for item in result.get("warnings", ()) if item["code"] == "firmware_untested"]
    assert len(warnings) == 1, result
    assert warnings[0]["model"] == model
    assert warnings[0]["device_version"] == BUILD
    assert calls == ["show version", "show switch", "show vlan"]


def test_catalogue_read_keeps_the_query_when_the_model_read_fails(public):
    ask, answers, calls = public
    answers["show version"] = captured("5320-version.out")
    answers["show switch"] = TimeoutError("SSH command did not finish within 60 seconds")
    answers["show vlan"] = "Untagged ports auto-move: Inform\n"
    result = ask("ssh_read", enabled=["version", "switch", "vlan_summary"], platform=PROFILE, query="vlan_summary")
    assert result["ok"] is True, result
    warnings = [item for item in result.get("warnings", ()) if item["code"] == "firmware_untested"]
    assert len(warnings) == 1 and warnings[0]["model"] is None
