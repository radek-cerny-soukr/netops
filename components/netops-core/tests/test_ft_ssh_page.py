"""Synthetic Fortinet replies derived from the Helper firmware and SSH facts fixtures.

The JSON pairs pin the original SSH result fields excluding the transport
envelope and byte pagination. All captures fit on one page.
"""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core import api
from netops_core.plugins.ft.read import fortiadc_diagnostics as adc, fortios_monitoring as monitor, fortios_vdom, ssh_page, ssh_result

CASES = json.loads((Path(__file__).parent / "fixtures/ft_ssh_page.json").read_text(encoding="utf-8"))
IDENTITY = SimpleNamespace(model="FortiGate-80F", version="8.0.3", build="0253")


class PlainText:
    """The synthetic captures have no credentials or terminal controls."""

    LOG_QUOTED = r'"[^"]*"'
    LOG_VALUE = LOG_CLI_VALUE = r"\S+"

    @staticmethod
    def mask_log_values(text, *patterns):
        assert not any(pattern.search(text) for pattern in patterns)
        return text


def project(case):
    platform = case.get("platform", "fortinet")
    query = case["query"]
    parameters = case.get("parameters")
    command = case.get("command", "show")
    rc = case.get("rc", 0)
    labels = ssh_page.labels(query, identity=IDENTITY, scope=None)
    output = case["text"]
    if "samples" in case:
        replies = iter(case["samples"])
        output += ssh_result.fortigate_interface_samples(
            lambda command: (0, next(replies)), clock=iter([0, 2, 3, 5, 6, 10]).__next__,
            transport_cause=lambda exc: None, closed=lambda: False, output_status=lambda *a, **kw: "ok")
    text, fields = ssh_page.page(
        platform, query, output, identity=tuple(case.get("form", ())) or None, scope=None,
        command=command, rc=rc, parameters=parameters, unexpected_stderr=case.get("stderr", False),
        strip_controls=str, cli_refused=lambda *a, **kw: False, output_status=lambda *a, **kw: "ok",
        redact=str, redact_log=str, sanitize=PlainText,
    )
    if "ok" in fields:
        assert text == ""
        return {**labels, **fields}
    labels.update(fields)
    failure = ssh_page.refusal(platform, query, text, command=command, rc=rc, refused=False)
    if failure:
        return {**failure, "untrusted_device_output": text}
    window = {"offset": 0, "complete": True, "returned_bytes": len(text.encode()), "untrusted_device_output": text}
    result = ssh_page.payload(platform, query, text, window=window, labels=labels,
                              parameters=parameters, rc=rc, capture_state="ok")
    if "ok" in result:
        return result
    return {"ok": True, **labels, "untrusted_device_output": text, **result}


@pytest.mark.parametrize("case", CASES, ids=[case["query"] for case in CASES])
def test_ssh_reply(case):
    assert project(case) == case["expected"]


def test_interface_row_boundary():
    with pytest.raises(api.Unparsed, match="offset is not an interface row boundary; use next_offset"):
        ssh_page.payload("fortiadc", "interface_summary", '{}\n', window={"offset": 1, "complete": True},
                         labels={}, parameters=None, rc=0, capture_state="ok")


def test_interface_samples():
    replies = iter(["before", "speed", "after"])
    commands = []

    def read(command):
        commands.append(command)
        return 0, next(replies)

    result = ssh_result.fortigate_interface_samples(
        read, clock=iter([0, 2, 3, 5, 6, 10]).__next__, transport_cause=lambda exc: None,
        closed=lambda: False, output_status=lambda *a, **kw: "ok")
    assert result == "\n--- Interface telemetry ---\n7.000000\n---\nbefore\n---\nspeed\n---\nafter"
    assert commands == ["diagnose netlink device list", "diagnose netlink interface packet-rate",
                        "diagnose netlink device list"]


def test_disconnect_stops_sampling():
    calls = []

    def read(command):
        calls.append(command)
        raise ConnectionError

    result = ssh_result.fortigate_interface_samples(
        read, clock=iter([0, 2, 3, 5]).__next__, transport_cause=lambda exc: "disconnected",
        closed=lambda: False, output_status=lambda *a, **kw: "empty")
    assert calls == ["diagnose netlink device list"]
    assert result == "\n--- Interface telemetry ---\n4.000000\n---\n\n---\n\n---\n"


def test_a_table_query_needs_its_parser():
    window = {"offset": 0, "complete": True, "returned_bytes": 1}
    with pytest.raises(TypeError, match="^table_parser is required for the query crash_log$"):
        ssh_page.payload("fortinet", "crash_log", "x", window=window, labels={}, parameters=None, rc=0,
                         capture_state="ok")
    result = ssh_page.payload("fortinet", "crash_log", "x", window=window, labels={}, parameters=None, rc=0,
                              capture_state="ok", table_parser=lambda text, start, end: [text, start, end])
    assert result == {"crash_log": ["x", 0, 1], "complete": True}


# --- refusal: the branches that the pinned replies never reach (expectations written from the 1.0.23 reader) ----

UNKNOWN_ACTION = "Unknown action 0"
WIFI_DENIED = "command parse error before 'wireless-controller'\nCommand fail. Return code -61\n"
ADC_DIAGNOSE = "Parsing error at 'hardware'. err=1\nCommand fail. Return code is -284 (CLI parsing error.)\n"
ADC_INTERFACE = "Command fail. Return code is -284 (CLI parsing error.)\n"
GENERIC = "The device CLI refused the command; check its supported features and account permissions"


@pytest.mark.parametrize("arguments,expected", [
    # a FortiSwitch without MCLAG answers "not supported": no refusal, the result carries the state
    (dict(platform="fortinet", query="switch_mclag_icl", text="switch:S124EP0000000000 does not support MCLAG feature!\n",
          refused=True), None),
    # ... the same text for another query stays a refusal
    (dict(platform="fortinet", query="crash_log", text="switch:S124EP0000000000 does not support MCLAG feature!\n",
          refused=True), {"ok": False, "error_code": "device_cli_error", "error": GENERIC}),
    # a Wi-Fi read without the permission of the account
    (dict(platform="fortinet", query="wifi_access_points", text=WIFI_DENIED, refused=True,
          requires_device_permission="wifi read-write"),
     {"ok": False, "error_code": "permission_denied", "error": monitor.WIFI_PERMISSION_ADVICE}),
    # ... without the requirement it is a plain CLI refusal
    (dict(platform="fortinet", query="wifi_access_points", text=WIFI_DENIED, refused=True),
     {"ok": False, "error_code": "device_cli_error", "error": GENERIC}),
    # a profile without diagnose in a verified multi-VDOM context, but not inside a sequence
    (dict(platform="fortinet", query="x", text=UNKNOWN_ACTION, refused=True, command="diagnose sys top", vdom_mode="multiple"),
     {"ok": False, "error_code": "permission_denied", "reason": "diagnose_not_permitted",
      "error": fortios_vdom.ADVICE["diagnose_not_permitted"]}),
    (dict(platform="fortinet", query="x", text=UNKNOWN_ACTION, refused=True, command="diagnose sys top",
          vdom_mode="multiple", sequence=True), {"ok": False, "error_code": "device_cli_error", "error": GENERIC}),
    (dict(platform="fortinet", query="x", text=UNKNOWN_ACTION, refused=True, command="diagnose sys top",
          vdom_mode="disable"), {"ok": False, "error_code": "device_cli_error", "error": GENERIC}),
    # FortiADC without diagnose
    (dict(platform="fortiadc", query="x", text=ADC_DIAGNOSE, refused=True, command="diagnose hardware get x"),
     {"ok": False, "error_code": "permission_denied", "reason": "diagnose_not_permitted",
      "error": adc.DIAGNOSE_NOT_PERMITTED_ADVICE}),
    # FortiADC interface command that exits unsuccessfully without a refusal
    (dict(platform="fortiadc", query="interface_list", text="partial", refused=False, command="get system interface",
          rc=2),
     {"ok": False, "error_code": "incomplete_output", "complete": False,
      "error": "The FortiADC interface command exited unsuccessfully; its output may be incomplete"}),
    (dict(platform="fortiadc", query="interface_list", text="all", refused=False, command="get system interface", rc=0),
     None),
    # FortiOS policy lookup that has no route
    (dict(platform="fortinet", query="policy_lookup_ipv6", text="Error code: err_route\r\n", refused=False),
     {"ok": False, "error_code": "device_cli_error",
      "error": "Policy lookup could not resolve a route for the supplied flow"}),
])
def test_refusal_branches(arguments, expected):
    arguments = {"command": "show", "rc": 0, **arguments}
    assert ssh_page.refusal(arguments.pop("platform"), arguments.pop("query"), arguments.pop("text"),
                            **arguments) == expected


def test_read_only_interface_refusal_is_permission_denied():
    text = ADC_INTERFACE + "Parsing error at 'interface'\n"
    assert adc.interface_exec_refusal("get system interface", text) == "Parsing error at 'interface'"
    result = ssh_page.refusal("fortiadc", "interface_list", text, command="get system interface", rc=0, refused=True,
                              account_role="read-only")
    assert result == {"ok": False, "error_code": "permission_denied", "complete": False,
                      "error": "The FortiADC read-only profile was denied access to this interface command"}
    # another account role keeps the plain refusal
    assert ssh_page.refusal("fortiadc", "interface_list", text, command="get system interface", rc=0, refused=True,
                            account_role="read-write")["error_code"] == "device_cli_error"


# --- page: the branches that the pinned replies never reach ------------------------------------------------------

def page(query, text, **options):
    values = dict(identity=None, scope=None, command="show", rc=0, strip_controls=str,
                  cli_refused=lambda *a, **kw: False, output_status=lambda *a, **kw: "ok",
                  redact=str, redact_log=str, sanitize=PlainText)
    values.update(options)
    return ssh_page.page("fortinet", query, text, **values)


def test_monitor_reply_without_a_verified_state():
    unverified = {"ok": False, "status": "unparsed", "complete": False, "error_code": "device_cli_error",
                  "error": "FortiOS operational read did not return a verified reply"}
    assert page("firmware_image_list", "x", output_status=lambda *a, **kw: "unparsed") == (
        "", {**unverified, "status": "unparsed"})
    assert page("firmware_image_list", "x", output_status=lambda *a, **kw: "permission_denied") == (
        "", {**unverified, "status": "permission_denied", "error_code": "permission_denied"})
    assert page("firmware_image_list", "x", cli_refused=lambda *a, **kw: True) == ("", unverified)
    assert page("firmware_image_list", "x", unexpected_stderr=True) == ("", unverified)


LLDP = ("lldp.neighbor.1.port.txt: port1\nlldp.neighbor.1.port.id.data: ge1\nlldp.neighbor.1.system.name.data: sw1\n"
        "lldp.neighbor.2.port.txt: port2\nlldp.neighbor.2.port.id.data: ge2\nlldp.neighbor.2.system.name.data: sw2\n")


def test_vdom_context_needs_a_verified_membership_read_for_lldp_details():
    scope = {"vdom_mode": "multiple", "vdom": "corp"}
    membership = ('    edit "port1"\n        set vdom "corp"\n    next\n'
                  '    edit "port2"\n        set vdom "other"\n    next\n')
    detail = LLDP
    expected = ("", {"ok": False, "status": "incomplete", "complete": False,
                     "error_code": "vdom_membership_unverified",
                     "error": str(fortios_vdom.VdomRefused("vdom_membership_unverified", scope))})
    assert page("lldp_details", detail, scope=scope, index=3, extras=()) == expected
    assert page("lldp_details", detail, scope=scope, index=3, extras=(membership, membership)) == expected
    statuses = iter(["ok", "unparsed"])   # the status of the reply, then of the membership read
    assert page("lldp_details", detail, scope=scope, index=3, extras=(membership,),
                output_status=lambda *a, **kw: next(statuses, "ok")) == expected
    # a verified membership read keeps only the neighbors of this VDOM and counts the others
    text, fields = page("lldp_details", detail, scope=scope, index=3, extras=(membership,))
    assert json.loads(text) == {"local_port": "port1", "neighbor_port": "ge1", "port_description": None,
                                "neighbor": "sw1", "system_description": None, "management_addresses": [],
                                "management_ip": None, "vdom": "corp"}
    assert (fields["other_vdom_records"], fields["status"], fields["coverage"]["complete"]) == (1, "ok", True)


@pytest.mark.parametrize("query,parameters,text,suffix", [
    ("extender_modem_status", {"modem": "1"}, "Modem ID not specified\nCommand fail. Return code -61\n",
     ": FortiOS requires the modem ID after the serial number; pass the modem parameter (1 or 2)"),
    ("extender_firmware", {"serial": "FXE11F00000001"}, "session not created\n",
     ": The FortiGate has no session with a FortiExtender of this serial number"),
    ("extender_firmware", {"serial": "FXE11F00000001"}, "something else\n", ""),
])
def test_extender_refusal_by_the_cli_carries_the_hint_of_its_cause(query, parameters, text, suffix):
    label = "modem" if query.endswith("modem_status") else "firmware"
    _, fields = page(query, text, parameters=parameters, cli_refused=lambda *a, **kw: True)
    assert (fields["ok"], fields["error_code"]) == (False, "device_cli_error")
    assert fields["error"] == f"The FortiExtender {label} query was refused" + suffix
    # no device text is carried into the result
    assert text.strip() not in json.dumps(fields)


def test_only_terminal_page_results_have_ok():
    options = dict(identity=None, scope=None, command="show", rc=0, strip_controls=str,
                   cli_refused=lambda *a, **kw: False, output_status=lambda *a, **kw: "ok",
                   redact=str, redact_log=str, sanitize=PlainText)
    for platform in ("fortinet", "fortiadc"):
        text, metadata = ssh_page.page(platform, "system_status", "status", **options)
        assert text == "status" and "ok" not in metadata
    for rc in (0, 1):
        text, reply = ssh_page.page("fortinet", "extender_list", "", **dict(options, rc=rc))
        assert not text and reply["ok"] is (rc == 0) and reply["pagination_source"] == "fresh"

    def interfaces(text):
        window = {"offset": 0, "complete": True, "untrusted_device_output": text}
        return ssh_page.payload("fortiadc", "interface_summary", text, window=window,
                                labels={}, parameters=None, rc=0, capture_state="ok")

    assert "ok" not in interfaces('{"complete":true}\n')
    assert interfaces("invalid")["ok"] is False
