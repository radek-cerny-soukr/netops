"""FortiExtender firmware and modem reads through the proxy policy and the real Helper reader.

The device answers are captures of two FortiExtender 101F 8.0.1 build058 read through a FortiGate-80F with FortiOS
8.0.3 build0253 (fixtures/real/fortios/fortiextender_101f_8.0.1_fortios_8.0.3, PROVENANCE.md there).
"""
from dataclasses import replace
import json
from pathlib import Path
import re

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
    cfg.update(enabled_queries=["extender_firmware", "extender_modem_status", "extender_list"], device_types=["firewall"])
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


# Corrections of the 1.0.22 findings (B4-B6): the requested modem number, the hardware revision and the SIM blocks.
LEGACY_MODEM = (Path(__file__).parent / "fixtures/real/fortios/fortiextender_modem_extender_modem"
                / "modem-fortios-54.out").read_text()


def _modem(run, text, modem="1", serial=UNIT1):
    command = f"get extender modem-status {serial} {modem}"
    return run("extender_modem_status", {"serial": serial, "modem": modem}, {command: text}, mode=STANDARD)


@pytest.mark.parametrize(("requested", "heading", "complete"), [
    ("2", "Modem 1:", False),   # asked for modem 2, the device printed modem 1
    ("1", "Modem 2:", False),
    ("2", "Modem 2:", True),
    ("1", "Modem 1:", True),
])
def test_the_modem_that_answered_must_be_the_requested_one(fex, requested, heading, complete):
    run, _, _ = fex
    text = capture("modem-status-unit1-modem1.out").replace("Modem 1:", heading, 1)
    result = _modem(run, text, requested)
    assert result["complete"] is complete and result["status"] == ("ok" if complete else "incomplete"), result
    assert result["fortiextender_modem"]["modems"][0]["index"] == int(heading[6])


@pytest.mark.parametrize("requested", ["1", "2"])
def test_an_older_output_without_a_modem_number_is_not_compared(fex, requested):
    # FortiOS 5.4 prints no `Modem N:` heading and no SIM fields; the number cannot be compared and the result is
    # complete as before.
    run, _, _ = fex
    result = _modem(run, LEGACY_MODEM, requested)
    assert result["complete"] is True and result["fortiextender_modem"]["modems"][0]["index"] == 0, result


@pytest.mark.parametrize("serial", [UNIT1, UNIT2])
@pytest.mark.parametrize("hardware", ["hw_version:       P26798-01\n", "hw_version:       \n", "hw_version:\n"])
def test_an_empty_hardware_revision_is_not_complete(fex, serial, hardware):
    run, _, _ = fex
    text = capture("sys-info-unit1.out").replace("hw_version:       P26798-01\n", hardware)
    result = run("extender_firmware", {"serial": serial}, {f"get extender sys-info {serial}": text})
    empty = hardware.strip().endswith(":")
    assert result["complete"] is not empty and result["status"] == ("incomplete" if empty else "ok"), result
    assert result["fortiextender_firmware"]["hardware_version"] == ("" if empty else "P26798-01")


def test_an_empty_software_version_is_not_complete(fex):
    run, _, _ = fex
    text = capture("sys-info-unit1.out").replace("sw_version:       FXTE11F-v8.0.1-build058\n", "sw_version:\n")
    result = run("extender_firmware", {"serial": UNIT1}, {f"get extender sys-info {UNIT1}": text})
    assert result["status"] == "incomplete" and not result["complete"], result


@pytest.mark.parametrize("field", ["gateway", "temperature", "mdmfw_version"])
def test_other_firmware_fields_may_be_printed_empty(fex, field):
    # Only the image and the hardware revision are required to carry a value; the other fields keep their value
    # as printed, an empty one stays empty.
    run, _, _ = fex
    text = re.sub(rf"(?m)^{field}:.*$", f"{field}:", capture("sys-info-unit1.out"))
    result = run("extender_firmware", {"serial": UNIT1}, {f"get extender sys-info {UNIT1}": text})
    assert result["complete"] is True and result["fortiextender_firmware"]["fields"][field] == "", result


@pytest.mark.parametrize(("serial", "name"), [(UNIT1, "modem-status-unit1-modem1.out"),
                                              (UNIT2, "modem-status-unit2-modem1.out")])
def test_a_modem_status_cut_after_any_line_is_complete_only_with_both_sims_closed(fex, monkeypatch, serial, name):
    # Simulated connection: the capture cut after each of its 64 lines (the SIM fields are lines 45-64). Each cut
    # is a read through the proxy; its rate window is emptied between them, the rest of the limiter is real.
    run, _, _ = fex
    charge = proxy.Proxy._consume_rate_limits

    def fresh_window(self, *args, **kwargs):
        self.rate_history.clear()
        return charge(self, *args, **kwargs)

    monkeypatch.setattr(proxy.Proxy, "_consume_rate_limits", fresh_window)
    lines = capture(name).splitlines(keepends=True)
    assert len(lines) == 64
    complete = {count for count in range(1, 65) if _modem(run, "".join(lines[:count]), serial=serial)["complete"]}
    assert complete == {64}


def test_a_short_modem_format_without_sim_fields_stays_complete(fex):
    run, _, _ = fex
    assert _modem(run, LEGACY_MODEM)["complete"] is True
    # A SIM label that is not closed makes even the older form incomplete.
    assert _modem(run, LEGACY_MODEM + "sim1 status: enable\n")["complete"] is False


def test_the_sim_blocks_of_the_labelled_form_are_both_required(fex):
    run, _, _ = fex
    text = capture("modem-status-unit1-modem1.out")
    both = _modem(run, text)
    assert both["complete"] is True
    one_sim = text.split("    sim2 status:")[0]
    assert _modem(run, one_sim)["complete"] is False
    # Both SIMs closed but the second printed under another number: not the pair of the unit.
    renamed = text.replace("sim2 ", "sim3 ")
    assert _modem(run, renamed)["complete"] is False


LIST_COMMAND = "show extension-controller extender"


def _list_read(fex, tmp_path, text, mode=STANDARD):
    run, sent, _ = fex
    result = run("extender_list", {}, {LIST_COMMAND: text}, mode=mode)
    assert sent == ["get system status", LIST_COMMAND]
    assert result["untrusted_device_output"] == "" and result["next_offset"] is None
    audit_text = (tmp_path / "audit.jsonl").read_text()
    assert "extender_list" in audit_text
    # ssh_read must not retain the configuration in page history or a snapshot on disk.
    retained = repr((result, engine._SSH_PAGE_CACHE, read_visibility._VIEWS))
    retained += "".join(path.read_text() for path in tmp_path.rglob("*") if path.is_file())
    for marker in ("login-password", "SyntheticFexFixtureOnly", "wan-unit-01", "wan-ext-01"):
        assert marker not in retained
    return result


@pytest.mark.parametrize("mode", [STANDARD, STRICT])
def test_extender_list_returns_only_serials_usable_for_firmware(fex, tmp_path, mode):
    result = _list_read(fex, tmp_path, capture("extender-list.out"), mode)
    assert result["ok"] and result["complete"] and result["status"] == "ok"
    assert result["fortiextender_serials"] == [UNIT1, UNIT2]
    run, _, _ = fex
    for index, serial in enumerate(result["fortiextender_serials"], 1):
        command = f"get extender sys-info {serial}"
        answer = run("extender_firmware", {"serial": serial}, {command: capture(f"sys-info-unit{index}.out")})
        assert answer["complete"]


@pytest.mark.parametrize("text", ["", "config extension-controller extender\nend\n"])
def test_extender_list_empty(fex, tmp_path, text):
    result = _list_read(fex, tmp_path, text)
    assert result["ok"] and result["complete"] and result["fortiextender_serials"] == []


@pytest.mark.parametrize("change", [
    lambda text: text.rsplit("\nend", 1)[0],
    lambda text: text.split("        end")[0],
    lambda text: text.replace("    next", "    --More--\n    next", 1),
    lambda text: text.replace(f'set id "{UNIT2}"', 'set id "bad-serial"'),
    lambda text: text.replace(f'set id "{UNIT2}"', ""),
    lambda text: text.replace("set authorized enable", "unexpected line"),
    lambda text: text.replace(UNIT2, UNIT1),
    lambda text: text + "Command fail. Return code -61\n",
])
def test_extender_list_never_claims_malformed_or_partial_data_is_complete(fex, tmp_path, change):
    result = _list_read(fex, tmp_path, change(capture("extender-list.out")))
    assert result["complete"] is False
    assert set(result["fortiextender_serials"]) <= {UNIT1, UNIT2}


@pytest.mark.parametrize("mode", [STANDARD, STRICT])
def test_extender_list_unclosed_value(fex, tmp_path, mode):
    text = capture("extender-list.out")
    field = 'set modem1-extension "wan-ext-01"'
    assert field in text
    result = _list_read(fex, tmp_path, text.replace(field, field[:-1]), mode)
    assert result["status"] == "incomplete"
    assert result["complete"] is False
    assert result["fortiextender_serials"] == [UNIT1, UNIT2]


@pytest.mark.parametrize("mode", [STANDARD, STRICT])
def test_extender_list_output_cut_after_an_opening_quote(fex, tmp_path, mode):
    """The read output ends right after the opening quote of the second id: only the closed first entry counts."""
    text = capture("extender-list.out")
    cut = text[:text.index(f'set id "{UNIT2}"') + len('set id "')]
    result = _list_read(fex, tmp_path, cut, mode)
    assert result["status"] == "incomplete"
    assert result["complete"] is False
    assert result["fortiextender_serials"] == [UNIT1]


def test_extender_list_through_fortios_session(wire):
    result = _pty_read(wire, "extender_list", {}, LIST_COMMAND, capture("extender-list.out"))
    assert result["complete"] and result["fortiextender_serials"] == [UNIT1, UNIT2]
    assert wire["transcript"].read_text().splitlines() == ["get system status", LIST_COMMAND]


@pytest.mark.parametrize("field", ["set password ", "set psksecret ", "private-key: ",
                                   "set login-password ENC ", "api-token = "])
def test_operational_credentials(fex, tmp_path, field):
    from secrets import token_hex
    from netops_helper import plugin_host

    marker = token_hex(12)
    line = field + marker
    for platform in ("fortios", "fortiadc"):
        masked = plugin_host.plugin_call("redact_operational_credentials", platform, {"text": line})
        if marker in masked:
            pytest.fail("unmasked operational value", pytrace=False)
    run, _, emitted = fex
    command = f"get extender modem-status {UNIT1} 1"
    for text in (capture("modem-status-unit1-modem1.out"), "Command fail. Return code -1", "Modem 1:"):
        answer = run("extender_modem_status", {"serial": UNIT1, "modem": "1"},
                     {command: text + "\n" + line + "\n"}, mode=STANDARD)
        if marker in repr((answer, emitted)) or marker in (tmp_path / "audit.jsonl").read_text():
            pytest.fail("operational value in response or audit", pytrace=False)
