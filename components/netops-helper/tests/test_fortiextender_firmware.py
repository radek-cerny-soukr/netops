"""FortiExtender firmware and modem reads through the proxy policy and the real Helper reader.

The device answers are captures of two FortiExtender 101F 8.0.1 build058 read through a FortiGate-80F with FortiOS
8.0.3 build0253 (fixtures/real/fortios/fortiextender_101f_8.0.1_fortios_8.0.3, PROVENANCE.md there).
"""
from dataclasses import replace
import json
from pathlib import Path

import pytest

from netops_core import disclosure_strict, security_modes, ssh
from netops_core.audit import Recorder
from netops_helper import audit, disclosure, engine, proxy, read_visibility
from netops_helper.auth import TargetAuth
import test_proxy_contracts as c


FIXTURES = Path(__file__).parent / "fixtures/real"
CAPTURES = FIXTURES / "fortios/fortiextender_101f_8.0.1_fortios_8.0.3"
STATUS = (FIXTURES / "fortinet/fortigate80f_8.0.3_build0253/status.txt").read_text()
UNIT1, UNIT2 = "FXE11FTQ00000001", "FXE11FTQ00000002"
STRICT = disclosure.Input({"schema": security_modes.SCHEMA})
STANDARD = disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "standard"})


def capture(name):
    return (CAPTURES / name).read_text()


@pytest.fixture
def fex(tmp_path, monkeypatch):
    inventory, _, _, _ = c._configure(proxy, tmp_path)
    cfg = c._section()
    cfg.update(enabled_queries=["extender_firmware", "extender_modem_status"], device_types=["firewall"])
    c._write(inventory, c._inventory(c._device(cfg)))
    monkeypatch.setattr(audit, "_RECORDER", Recorder(tmp_path / "audit.jsonl", "helper"))
    monkeypatch.setattr(engine, "record", audit.record)
    monkeypatch.setattr(engine, "host_key_line", lambda *_args: "pinned-fixture-key")
    sent, emitted = [], []
    handle = proxy.Proxy()
    handle._emit = emitted.append
    ids = iter(range(1, 1000))

    def run(query, parameters, answers, *, mode=None):
        """Read `query`; `answers` maps the expected device command to its captured text."""
        def response(auth, address, key, credential, command, platform, stdout_consumer=None):
            sent.append(command)
            assert address == "192.0.2.10" and key == "pinned-fixture-key" and platform == "fortinet"
            if command == "get system status":
                return ssh.Result(0, STATUS.encode(), "", "", "")
            return ssh.Result(0, answers[command].encode(), "", "", "")

        monkeypatch.setattr(engine, "_exec_command", response)
        engine._SSH_PAGE_CACHE.clear()
        read_visibility._VIEWS.clear()
        forwarded = handle.request(c._request(next(ids), "ssh_read", {
            "target": "device-a", "platform": "fortinet", "query": query, "parameters": parameters,
        }))
        if forwarded is None:
            return None
        args = json.loads(forwarded)["params"]["arguments"]
        context = args.pop("auth_context")
        auth = TargetAuth.decode(args.pop("target"), context)
        values = args.pop("redaction_context", None)
        if values is not None:
            auth = replace(auth, output_secrets=tuple(dict.fromkeys((context, *values))))
        if mode is None:
            return engine.ssh_read(auth, platform=args["platform"], query=args["query"],
                                   parameters=args["parameters"], offset=0, max_bytes=16000)
        with disclosure.use(mode):
            return read_visibility.ssh_read(auth, "device-a", args["platform"], args["query"], args["parameters"],
                                            0, 16000, None)

    return run, sent, emitted


@pytest.mark.parametrize(("serial", "name", "address", "mac"), [
    (UNIT1, "sys-info-unit1.out", "192.0.2.2", "00:00:5e:00:53:01"),
    (UNIT2, "sys-info-unit2.out", "198.51.100.2", "00:00:5e:00:53:02"),
])
def test_firmware_of_both_units(fex, serial, name, address, mac):
    run, sent, _ = fex
    command = f"get extender sys-info {serial}"
    result = run("extender_firmware", {"serial": serial}, {command: capture(name)})
    assert sent == ["get system status", command]
    assert result["ok"] and result["complete"] and result["status"] == "ok", result
    assert result["firmware_support"]["status"] == "tested"
    firmware = result["fortiextender_firmware"]
    assert firmware["serial"] == serial and firmware["identity_check"] == "model-matched"
    assert (firmware["image"], firmware["model_code"], firmware["version"], firmware["build"]) == (
        "FXTE11F-v8.0.1-build058", "E11F", "8.0.1", 58)
    assert (firmware["hardware_version"], firmware["modem_firmware"]) == ("P26798-01", "FEM_EM06E-22.2.2")
    assert (firmware["ip_address"], firmware["mac"]) == (address, mac)
    assert firmware["fields"]["netmask"] == "255.255.255.248"


def test_firmware_of_another_model_is_an_identity_mismatch(fex):
    run, _, _ = fex
    serial = "FX211E0000000000"
    result = run("extender_firmware", {"serial": serial},
                 {f"get extender sys-info {serial}": capture("sys-info-unit1.out")})
    assert not result["ok"] and not result["complete"] and result["status"] == "incomplete"
    assert result["error_code"] == "identity_mismatch"
    assert result["fortiextender_firmware"]["identity_check"] == "model-mismatch"


@pytest.mark.parametrize(("serial", "name", "address"), [
    (UNIT1, "sys-info-unit2.out", "198.51.100.2"),
    (UNIT2, "sys-info-unit1.out", "192.0.2.2"),
])
def test_swapped_units_of_one_model_report_only_a_model_match(fex, serial, name, address):
    # Both units are 101F: the output has no serial number, so a swapped answer cannot be told apart. The result
    # must claim only the model match, never a verified serial number.
    run, _, _ = fex
    result = run("extender_firmware", {"serial": serial}, {f"get extender sys-info {serial}": capture(name)})
    firmware = result["fortiextender_firmware"]
    assert firmware["identity_check"] == "model-matched" and firmware["ip_address"] == address
    assert "error_code" not in result and result["complete"]


@pytest.mark.parametrize("change", [
    lambda text: text.replace("sw_version:       FXTE11F-v8.0.1-build058\n", ""),
    lambda text: text.replace("mdmfw_version", "modem_version"),
    lambda text: text.replace("FXTE11F-v8.0.1-build058", "FXTE11F-v8.0.1"),
    lambda text: text.rsplit("hw_version", 1)[0],
    lambda text: text + "unexpected line\n",
    lambda text: "",
])
def test_missing_or_unknown_firmware_fields_are_incomplete(fex, change):
    run, _, _ = fex
    command = f"get extender sys-info {UNIT1}"
    result = run("extender_firmware", {"serial": UNIT1}, {command: change(capture("sys-info-unit1.out"))})
    assert result["status"] == "incomplete" and not result["complete"], result


def test_firmware_of_a_serial_without_session_is_refused_with_its_cause(fex):
    run, _, _ = fex
    command = f"get extender sys-info {UNIT1}"
    result = run("extender_firmware", {"serial": UNIT1}, {command: capture("sys-info-no-session.out")})
    assert not result["ok"] and not result["complete"] and result["error_code"] == "device_cli_error"
    assert "no session" in result["error"]
    assert result["fortiextender_firmware"]["image"] is None


def test_firmware_serial_is_checked_before_transport(fex):
    run, sent, emitted = fex
    assert run("extender_firmware", {"serial": UNIT1 + " | grep x"}, {}) is None
    assert not sent and emitted


def test_firmware_is_shown_in_strict_as_in_standard(fex):
    run, _, _ = fex
    answers = {f"get extender sys-info {UNIT2}": capture("sys-info-unit2.out")}
    standard = run("extender_firmware", {"serial": UNIT2}, answers, mode=STANDARD)
    strict = run("extender_firmware", {"serial": UNIT2}, answers, mode=STRICT)
    assert strict["strict_coverage"] == "facts" and strict["strict_layer"] == disclosure_strict.strict_layer()
    assert strict["fortiextender_firmware"] == standard["fortiextender_firmware"]
    assert strict["fortiextender_firmware"]["version"] == "8.0.1"


@pytest.mark.parametrize(("serial", "name", "operator", "rsrp"), [
    (UNIT1, "modem-status-unit1-modem1.out", "Vodafone CZ", -100),
    (UNIT2, "modem-status-unit2-modem1.out", "O2.CZ", -111),
])
def test_modem_status_of_both_units_in_standard(fex, serial, name, operator, rsrp):
    run, sent, _ = fex
    command = f"get extender modem-status {serial} 1"
    result = run("extender_modem_status", {"serial": serial, "modem": "1"}, {command: capture(name)}, mode=STANDARD)
    assert sent == ["get system status", command]
    assert result["ok"] and result["complete"] and result["status"] == "ok", result
    assert result["firmware_support"]["status"] == "tested"
    modem, = result["fortiextender_modem"]["modems"]
    assert modem["index"] == 1 and modem["model"] == "EM06E"
    assert modem["connection_status"] == "connected"
    assert modem["rssi"]["unit"] == "dBm" and modem["rsrp (dbm)"] == {"value": rsrp, "unit": "dBm"}
    assert modem["usb_wan_mac"] is None and modem["band"] is None and modem["current_snr"] is None
    assert modem["wireless_operator"] == operator
    assert modem["sim1 status"] == "enable" and modem["sim2 status"] == "disable"


@pytest.mark.parametrize(("serial", "name"), [
    (UNIT1, "modem-status-unit1-modem1.out"),
    (UNIT2, "modem-status-unit2-modem1.out"),
])
def test_modem_fields_printed_without_a_value_are_null_in_standard(fex, serial, name):
    run, _, _ = fex
    command = f"get extender modem-status {serial} 1"
    text = capture(name)
    result = run("extender_modem_status", {"serial": serial, "modem": "1"}, {command: text}, mode=STANDARD)
    assert result["ok"] and result["complete"], result
    modem, = result["fortiextender_modem"]["modems"]
    empty = {line.partition(":")[0].strip().lower() for line in text.splitlines()
             if line.strip().endswith(":") and line.strip() != "Modem 1:"}
    assert {"service", "sim2 carrier", "ip address", "sim1 phone #", "usb_wan_mac"} <= empty
    assert {label: modem[label] for label in empty} == dict.fromkeys(empty)
    assert "" not in modem.values()


def test_modem_status_in_strict_keeps_only_metadata(fex):
    run, _, _ = fex
    command = f"get extender modem-status {UNIT1} 1"
    result = run("extender_modem_status", {"serial": UNIT1, "modem": "1"},
                 {command: capture("modem-status-unit1-modem1.out")}, mode=STRICT)
    assert result["ok"] and result["complete"] and result["strict_coverage"] == "opaque"
    assert "fortiextender_modem" not in result


@pytest.mark.parametrize("cut", ["sim2 next billing date", "sim1 imsi", "usb_wan_mac"])
def test_truncated_live_modem_status_is_incomplete(fex, cut):
    run, _, _ = fex
    command = f"get extender modem-status {UNIT1} 1"
    text = capture("modem-status-unit1-modem1.out").rsplit(cut, 1)[0]
    result = run("extender_modem_status", {"serial": UNIT1, "modem": "1"}, {command: text})
    assert result["status"] == "incomplete" and not result["complete"]


@pytest.mark.parametrize(("parameters", "command", "name", "cause"), [
    ({"serial": UNIT1}, f"get extender modem-status {UNIT1}", "modem-status-serial-only.out", "modem ID"),
    ({"serial": UNIT1, "modem": "2"}, f"get extender modem-status {UNIT1} 2", "modem-status-modem2-single-modem.out",
     "only one modem"),
    ({"serial": UNIT1, "modem": "1"}, f"get extender modem-status {UNIT1} 1", "modem-status-no-session.out",
     "no session"),
])
def test_modem_refusals_name_their_cause(fex, parameters, command, name, cause):
    run, sent, _ = fex
    result = run("extender_modem_status", parameters, {command: capture(name)})
    assert sent[-1] == command
    assert not result["ok"] and not result["complete"] and result["error_code"] == "device_cli_error"
    assert cause in result["error"]
    assert result["fortiextender_modem"]["modems"] == []


@pytest.mark.parametrize("modem", ["0", "3", "1 2", "01"])
def test_modem_id_is_checked_before_transport(fex, modem):
    run, sent, emitted = fex
    assert run("extender_modem_status", {"serial": UNIT1, "modem": modem}, {}) is None
    assert not sent and emitted


def _pty_read(wire, query, parameters, command, body):
    from conftest import _fortinet_wire, _target

    _fortinet_wire(wire, {"get system status": STATUS, command: body})
    return engine.ssh_read(replace(_target("fortinet", query), enabled_queries=(query,)), "fortinet", query,
                           parameters, 0, 48000)


@pytest.mark.parametrize(("parameters", "command", "name", "cause"), [
    ({"serial": UNIT1}, f"get extender modem-status {UNIT1}", "modem-status-serial-only.out", "modem ID"),
    ({"serial": UNIT1, "modem": "2"}, f"get extender modem-status {UNIT1} 2", "modem-status-modem2-single-modem.out",
     "only one modem"),
])
def test_fortios_session_keeps_the_cause_of_a_modem_refusal(wire, parameters, command, name, cause):
    # The FortiOS session drops a refused command body unless the read asks for the refusal text.
    result = _pty_read(wire, "extender_modem_status", parameters, command, capture(name))
    assert wire["transcript"].read_text().splitlines() == ["get system status", command]
    assert not result["ok"] and result["error_code"] == "device_cli_error" and cause in result["error"], result


def test_fortios_session_reads_the_firmware_and_the_modem(wire):
    command = f"get extender sys-info {UNIT2}"
    result = _pty_read(wire, "extender_firmware", {"serial": UNIT2}, command, capture("sys-info-unit2.out"))
    assert result["ok"] and result["complete"], result
    assert result["fortiextender_firmware"]["image"] == "FXTE11F-v8.0.1-build058"
    command = f"get extender modem-status {UNIT2} 1"
    result = _pty_read(wire, "extender_modem_status", {"serial": UNIT2, "modem": "1"}, command,
                       capture("modem-status-unit2-modem1.out"))
    assert result["ok"] and result["complete"], result
    assert result["fortiextender_modem"]["modems"][0]["connection_status"] == "connected"
