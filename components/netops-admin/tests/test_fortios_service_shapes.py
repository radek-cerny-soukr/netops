"""Custom services with protocol ICMP or IP and with several port ranges through Admin preview/apply/undo.

The fake device replays what FortiGate-60F 7.6.8 build3744 showed (fixtures/fortios_7_6_8_service_shapes): an ICMP
service prints ``unset icmptype``/``unset icmpcode`` while they are empty, an IP service omits protocol-number 0, and
one quoted ``"80 443"`` keeps only the first range (each range has to be quoted on its own).
"""
from __future__ import annotations

from pathlib import Path

import pytest
from netops_admin import plugin_host
from netops_core.plugins.ft.identity import fortios as l1_fortios
from fake_webhook import FakeFortiOSWebhook
from test_execute import make_runtime
from test_firewall_service_custom import FakeFortiOS, service

from netops_admin import engine, execute, profiles
from netops_core.plugins.ft.plan import fortios
from netops_admin.errors import Rejected
from approved_apply import approved_apply

TABLE = "firewall service custom"
FIXTURES = Path(__file__).parent / "fixtures" / "fortios_7_6_8_service_shapes"
PROFILE = profiles.find_profile("fortios", TABLE, "7.6.8 build3744")


def capture(label):
    return (FIXTURES / f"{label}.txt").read_text()


def shown(label):
    """The state Admin reads from a captured show (unset lines and volatile uuid left out)."""
    entry = next(iter(fortios.parse_snapshot(capture(label)).section(TABLE).entries.values()))
    return engine.normalize(PROFILE, {name: attr.value() for name, attr in entry.attrs.items() if not attr.unset})


class Device768(FakeFortiOS):
    """FortiOS 7.6.8 as measured: the show order and unset lines of ICMP, and a quoted "80 443" keeping only 80."""

    def _run(self, lines, automatic=False):
        measured = []
        for line in lines:
            words = l1_fortios.tokenize(line.strip())
            if words[:1] == ["set"] and words[1:2] and words[1] in fortios.SERVICE_PORTS and len(words) == 3:
                line = line.replace(words[2], words[2].split(" ")[0]) if " " in words[2] else line
            measured.append(line)
        return super()._run(measured, automatic)

    def _service_lines(self, name):
        values = self.services[name]
        lines = ['    edit "%s"' % name]
        order = ("uuid", "protocol", "comment", "tcp-portrange", "udp-portrange", "icmptype", "icmpcode",
                 "protocol-number")
        for key in order + tuple(sorted(set(values) - set(order))):
            value = values.get(key)
            if value is None:
                if values.get("protocol") == "ICMP" and key in ("icmptype", "icmpcode"):
                    lines.append("        unset %s" % key)
                continue
            if key == "protocol-number" and value == "0":
                continue
            lines.append("        set %s %s" % (key, '"%s"' % value if key == "comment" else value))
        return lines + ["    next"]


def runtime(tmp_path, device):
    return make_runtime(tmp_path, device, opt_in=(TABLE,))


def refused(tmp_path, device, req):
    with pytest.raises(Rejected) as caught:
        approved_apply(runtime(tmp_path, device), "lab", req)
    return caught.value


@pytest.mark.parametrize("label,state", [
    ("multi-each-quoted", {"tcp-portrange": "80 443"}),
    ("multi-one-quoted", {"tcp-portrange": "80"}),
    ("multi-tcp-udp", {"tcp-portrange": "8080 8443:1024-2048", "udp-portrange": "53 123"}),
    ("icmp", {"protocol": "ICMP", "icmptype": "8", "icmpcode": "0"}),
    ("icmp-code-unset", {"protocol": "ICMP", "icmptype": "8"}),
    ("icmp-empty", {"protocol": "ICMP"}),
    ("ip", {"protocol": "IP", "protocol-number": "47"}),
    ("ip-any", {"protocol": "IP"}),
])
def test_captured_services_read_as_profile_states(label, state):
    assert shown(label) == (state, [])


@pytest.mark.parametrize("label,key,values", [
    ("multi-each-quoted", "svc-multi", {"tcp-portrange": "80 443"}),
    ("icmp-code-unset", "svc-icmp", {"protocol": "ICMP", "icmptype": "8"}),
    ("icmp-empty", "svc-icmp-empty", {"protocol": "ICMP"}),
    ("ip-any", "svc-ip-any", {"protocol": "IP"}),
])
def test_fake_device_shows_like_the_capture(label, key, values):
    device = Device768()
    expected = capture(label)
    uuid = l1_fortios.tokenize(next(line for line in expected.splitlines() if "set uuid" in line).strip())[2]
    device.services[key] = {"uuid": uuid, **values}
    body = device._service_show(key).split("\n", 1)[1]
    assert "config firewall service custom\n" + body == expected


def test_each_range_is_quoted_on_its_own():
    rendered = fortios.render_create(PROFILE, "svc-web", {"tcp-portrange": "80 443", "udp-portrange": "53"},
                   requests=plugin_host.host().request)
    assert '        set tcp-portrange "80" "443"' in rendered
    assert '        set udp-portrange "53"' in rendered


def test_protocol_is_written_before_its_attributes():
    rendered = fortios.render_create(PROFILE, "svc-ping", {"protocol": "ICMP", "icmptype": "8", "icmpcode": "0"},
                   requests=plugin_host.host().request)
    assert rendered == ["config firewall service custom", '    edit "svc-ping"', "        set protocol ICMP",
                        "        set icmpcode 0", "        set icmptype 8", "    next", "end"]


def test_several_ranges_create_update_and_undo(tmp_path):
    device = Device768()
    rt = runtime(tmp_path, device)
    record = approved_apply(rt, "lab", service(key="svc-web", changes={"tcp-portrange": "80 443"}))
    assert record["result"] == "confirmed", record
    assert device.services["svc-web"]["tcp-portrange"] == "80 443"
    record = approved_apply(rt, "lab", service(key="svc-web", op="update", request_id="req-fp26-multi-2",
                                               changes={"tcp-portrange": "80 443 8080-8090", "udp-portrange": "53 123"}))
    assert record["result"] == "confirmed", record
    assert device.services["svc-web"]["tcp-portrange"] == "80 443 8080-8090"
    assert device.services["svc-web"]["udp-portrange"] == "53 123"
    back = execute.undo(rt, record["change_id"], "investigated")
    assert back["result"] == "confirmed"
    assert device.services["svc-web"]["tcp-portrange"] == "80 443" and "udp-portrange" not in device.services["svc-web"]


class TruncatingDevice(Device768):
    """A device that keeps only the first range of every range list, as 7.6.8 does with one quoted "80 443"."""

    def _run(self, lines, automatic=False):
        kept = []
        for line in lines:
            words = l1_fortios.tokenize(line.strip())
            if words[:1] == ["set"] and words[1:2] and words[1] in fortios.SERVICE_PORTS and len(words) > 3:
                line = line[:line.index(words[1])] + words[1] + " " + fortios._quoted(words[2])
            kept.append(line)
        return super()._run(kept, automatic)


def test_one_quoted_range_list_would_not_be_confirmed(tmp_path):
    """The measured truncation reaches the readback through the real render and readback (no product code replaced):
    a device that keeps only the first range is a readback mismatch, never a confirmed change."""
    device = TruncatingDevice()
    record = approved_apply(runtime(tmp_path, device), "lab",
                            service(key="svc-web", changes={"tcp-portrange": "80 443"}))
    assert record["result"] != "confirmed"
    assert device.services.get("svc-web", {}).get("tcp-portrange") in (None, "80")


def test_icmp_service_create_update_undo_delete_and_undo(tmp_path):
    device = Device768()
    rt = runtime(tmp_path, device)
    req = service(key="svc-ping", changes={"protocol": "ICMP", "icmptype": "8", "icmpcode": "0"})
    preview = execute.preview(rt, "lab", req)
    assert preview["result"] == "ready", preview
    assert preview["firmware_support"]["status"] == "tested"
    record = approved_apply(rt, "lab", req)
    assert record["result"] == "confirmed", record
    assert device.services["svc-ping"] == {"uuid": device.services["svc-ping"]["uuid"], "protocol": "ICMP",
                                           "icmpcode": "0", "icmptype": "8"}
    record = approved_apply(rt, "lab", service(key="svc-ping", op="update", request_id="req-fp26-icmp-2",
                                               changes={"icmptype": "0", "icmpcode": None}))
    assert record["result"] == "confirmed", record
    assert device.services["svc-ping"]["icmptype"] == "0" and "icmpcode" not in device.services["svc-ping"]
    back = execute.undo(rt, record["change_id"], "investigated")
    assert back["result"] == "confirmed"
    assert (device.services["svc-ping"]["icmptype"], device.services["svc-ping"]["icmpcode"]) == ("8", "0")
    uuid = device.services["svc-ping"]["uuid"]
    record = approved_apply(rt, "lab", service(key="svc-ping", op="delete", changes={}, request_id="req-fp26-icmp-3"))
    assert record["result"] == "confirmed" and "svc-ping" not in device.services
    back = execute.undo(rt, record["change_id"], "investigated")
    assert back["result"] == "confirmed"
    restored = device.services["svc-ping"]
    assert (restored["protocol"], restored["icmptype"], restored["icmpcode"]) == ("ICMP", "8", "0")
    assert restored["uuid"] != uuid
    assert not device.stitches and not device.triggers and not device.actions


def test_ip_service_create_update_and_undo(tmp_path):
    device = Device768()
    rt = runtime(tmp_path, device)
    record = approved_apply(rt, "lab", service(key="svc-gre", changes={"protocol": "IP", "protocol-number": "47"}))
    assert record["result"] == "confirmed", record
    record = approved_apply(rt, "lab", service(key="svc-gre", op="update", request_id="req-fp26-ip-2",
                                               changes={"protocol-number": "50", "comment": "esp"}))
    assert record["result"] == "confirmed", record
    assert device.services["svc-gre"]["protocol-number"] == "50"
    back = execute.undo(rt, record["change_id"], "investigated")
    assert back["result"] == "confirmed"
    assert device.services["svc-gre"]["protocol-number"] == "47" and "comment" not in device.services["svc-gre"]
    back = execute.undo(rt, approved_apply(rt, "lab", service(
        key="svc-gre", op="update", request_id="req-fp26-ip-3", changes={"protocol-number": "0"}))["change_id"],
        "investigated")
    assert back["result"] == "confirmed" and device.services["svc-gre"]["protocol-number"] == "47"


@pytest.mark.parametrize("changes,fragment", [
    ({"protocol": "ICMP", "icmpcode": "3"}, "icmpcode needs icmptype"),
    ({"protocol": "ICMP", "udp-portrange": "53"}, "protocol ICMP does not take udp-portrange"),
    ({"protocol": "IP", "icmptype": "8"}, "protocol IP does not take icmptype"),
    ({"tcp-portrange": "80", "protocol-number": "6"}, "does not take protocol-number"),
    ({"protocol": "ICMP", "icmptype": "256"}, "icmptype"),
    ({"protocol": "IP", "protocol-number": "255"}, "protocol-number"),
    ({"protocol": "SCTP"}, "must match"),
])
def test_invalid_shapes_are_refused_before_any_write(tmp_path, changes, fragment):
    device = Device768()
    caught = refused(tmp_path, device, service(key="svc-bad", changes=changes))
    assert fragment in " ".join(caught.reasons)
    assert "svc-bad" not in device.services and not device.applied_blocks


def test_protocol_is_never_updated(tmp_path):
    """FortiOS refuses a change to TCP/UDP/SCTP while no range is set (-651, fixture protocol-change-refused): a
    protocol change is a delete and a create."""
    assert "-651" in capture("protocol-change-refused")
    device = Device768()
    device.services["svc-gre"] = {"uuid": device._uuid(), "protocol": "IP", "protocol-number": "47"}
    caught = refused(tmp_path, device, service(key="svc-gre", op="update", changes={"protocol": "ICMP"}))
    assert "protocol" in " ".join(caught.reasons)
    assert device.services["svc-gre"]["protocol"] == "IP" and not device.applied_blocks


def test_icmp_attributes_of_a_referenced_service_stay(tmp_path):
    device = Device768()
    device.services["svc-ping"] = {"uuid": device._uuid(), "protocol": "ICMP", "icmptype": "8"}
    device.policies["1"]["service"] = "svc-ping"
    caught = refused(tmp_path, device, service(key="svc-ping", op="update", changes={"icmptype": "0"}))
    assert "cannot change on a referenced object" in " ".join(caught.reasons)
    assert device.services["svc-ping"]["icmptype"] == "8"


@pytest.mark.parametrize("changes", [
    {"protocol": "ICMP", "icmptype": "8"},
    {"protocol": "IP", "protocol-number": "47"},
    {"tcp-portrange": "80 443"},
])
def test_new_shapes_are_refused_with_the_webhook_safeguard(tmp_path, changes):
    device = FakeFortiOSWebhook()
    caught = refused(tmp_path, device, service(key="svc-new", changes=changes))
    assert caught.reason_codes == [fortios.NO_REST_INVERSE]
    assert "svc-new" not in device.services and not device.applied_blocks


def test_a_one_range_service_keeps_the_webhook_safeguard(tmp_path):
    device = FakeFortiOSWebhook()
    preview = execute.preview(runtime(tmp_path, device), "lab", service(key="svc-new", changes={"tcp-portrange": "80"}))
    assert preview["result"] == "ready", preview


def test_existing_icmp_service_on_the_webhook_firmware_is_refused(tmp_path):
    device = FakeFortiOSWebhook()
    device.services["svc-ping"] = {"uuid": device._uuid(), "protocol": "ICMP", "icmptype": "8"}
    caught = refused(tmp_path, device, service(key="svc-ping", op="update", changes={"comment": "x"}))
    assert caught.reason_codes == [fortios.NO_REST_INVERSE]


def test_new_shapes_are_untested_on_other_cli_script_builds(tmp_path):
    device = Device768()
    device.firmware = ("7.6.7", "3704")
    shapes = execute.preview(runtime(tmp_path / "icmp", device), "lab",
                             service(key="svc-ping", changes={"protocol": "ICMP"}))
    assert shapes["result"] == "ready" and shapes["firmware_support"]["status"] == "untested"
    assert shapes["firmware_support"]["tested_versions"] == ["7.6.8 build3744"]
    plain = execute.preview(runtime(tmp_path / "tcp", device), "lab", service(key="svc-web"))
    assert plain["firmware_support"]["tested_versions"] == ["7.6.8 build3744", "8.0.2 build0251"]
