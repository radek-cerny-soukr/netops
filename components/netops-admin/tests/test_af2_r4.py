"""FortiOS secret redaction and verified firmware checks through the production code paths.

The tests also cover the limits of the redaction and identity rules.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import request_bytes
from fake_fortios import FakeFortiOS
from netops_admin import plugin_host
from netops_admin import engine
from netops_core.plugins.ft.plan import fortios
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_admin.errors import SNAPSHOT_SCOPE_UNSUPPORTED, Rejected, SnapshotRejected
from netops_admin.request import parse_request
from test_af2_fortios_redaction import HEADER, KEY, leaks
from test_af2_r2_review import _device_access
from test_af2_r3_legatus import CLEAN, OBSERVED, _n1_access
from test_fortios_a1_services import a1  # noqa: F401 (the shipped registry of system dhcp server)


def _canaries(text) -> bool:
    return "CANARY" in text


def _refused(text):
    """The read is refused with the fixed message; otherwise the failure names where the canary went."""
    try:
        public, marks, tags = fortios_redact.redact(text, KEY, configuration=plugin_host.host().configuration)
    except fortios_redact.SecretUnredacted as caught:
        assert caught.reason_codes == ["snapshot_secret_unredacted"]
        assert not _canaries(str(caught)) and "ENC" not in str(caught)
        return
    where = [name for name, value in (("public", str(public)), ("marks", repr(marks)), ("tags", repr(tags)))
             if _canaries(value)]
    pytest.fail("the read was not refused; canary in %s; public %r" % (where, str(public)))


# --- 1: the rest of a config line is a table name, with and without the prompt ---------------------------------------

@pytest.mark.parametrize("text", [
    # The same line with and without a shell prompt.
    "lab # config system global ENC CANARY_42\nend\n",
    "config system global ENC CANARY_42\nend\n",
    # the path of the block carries the name into marks and tags
    "lab # config system global ENC CANARY_42\n    set password ENC CANARY_43\nend\n",
    "config system global ENC CANARY_42\n    set password ENC CANARY_43\nend\n",
    # inside a block
    'config system automation-action\n    edit "a"\n        config http-headers ENC CANARY_42\n        end\n'
    '    next\nend\n',
    # a word of rule 4 followed by a value
    "config system global password CANARY_42\nend\n",
    "lab # config system global password CANARY_42\nend\n",
    "config system global Password-CANARY_42\nend\n",
    # no table name, a quoted name, a sign that no table name holds
    "config\nend\n",
    'config "system global CANARY_42"\nend\n',
    "config system global=CANARY_42\nend\n",
    # a sensitive prompt prefix (the review: an evasion without a leak)
    "ENC # config system global\nend\n",
    "password-CANARY_42 # config system global\nend\n",
])
def test_r4_1_a_config_line_whose_rest_is_no_table_name_is_refused(text):
    _refused(text)


def test_r4_1_the_device_access_answers_no_part_of_such_a_line():
    access = _device_access({"show system global": "lab # config system global ENC CANARY_42\nend\n"})
    with pytest.raises(Rejected) as caught:
        access.query("show system global")
    assert caught.value.reason_codes == ["snapshot_secret_unredacted"]
    assert not _canaries(str(caught.value)) and not _canaries(access.last_stderr)


def test_r4_1_a_valid_prompt_of_the_simulated_device_and_real_table_names_stay_readable():
    device = FakeFortiOS()
    answer = device.check_query('show firewall address "srv-web"')
    assert answer.startswith("FortiGate-60F $ config firewall address\n")
    public = fortios_redact.public_text(answer, KEY, configuration=plugin_host.host().configuration)
    assert public.startswith('config firewall address\n    edit "srv-web"\n') and "FortiGate-60F" not in public
    # A prompt with a context, measured sensitive table names and a table containing 802-1X.
    text = ('FortiGate-60F (global) # config system snmp community\n    edit 1\n'
            '        set name "CANARY-SECRET-401"\n    next\nend\n'
            "config system password-policy\n    set status enable\nend\n"
            "config switch-controller security-policy 802-1X\n    edit \"p\"\n"
            "    next\nend\n")
    public = fortios_redact.public_text(text, KEY, configuration=plugin_host.host().configuration)
    assert public.startswith("config system snmp community\n") and leaks(public) == []
    assert "config system password-policy\n" in public and "config switch-controller security-policy 802-1X\n" in public
    assert public.marks == {("system snmp community/=1", "name"): "plain"}


HELPER = Path(__file__).resolve().parents[2] / "netops-helper" / "src" / "netops_helper"


@pytest.mark.parametrize("inventory", ["config-fortios-7.6.8.json", "config-fortios-8.0.2.json"])
def test_r4_1_every_measured_table_name_of_the_helper_inventories_is_a_table_name(inventory):
    tables = sorted({part for path, _ in json.loads((HELPER / inventory).read_text())["fields"] for part in path})
    assert len(tables) > 1000 and "user tacacs+" in tables
    text = "".join('config %s\n    edit "x"\n        config %s\n        end\n    next\nend\n' % (table, table)
                   for table in tables)
    assert fortios_redact.public_text(text, KEY, configuration=plugin_host.host().configuration) == text


# --- 2: the scope refusal of fortios_service_scope comes before any step of the plan --------------------------------

SERVER_TEXT = ('config system dhcp server\n    edit 3\n        set dns-service default\n'
               '        set default-gateway 192.0.2.1\n        set netmask 255.255.255.0\n'
               '        set interface "quarantine"\n%s        config ip-range\n            edit 1\n'
               '                set start-ip 192.0.2.2\n                set end-ip 192.0.2.254\n            next\n'
               '        end\n        set timezone-option default\n    next\nend\n')


def _no_step_after_rule_7(monkeypatch):
    def reached(*args, **kwargs):
        raise AssertionError("the plan went past rule 7")

    from unittest.mock import Mock

    tables, exports = Mock(wraps=plugin_host.exports("fortios_tables")), plugin_host.exports
    monkeypatch.setattr(plugin_host, "exports",
                        lambda name, *more: tables if name == "fortios_tables" else exports(name, *more))
    monkeypatch.setattr(tables, "check_profile", reached)
    monkeypatch.setattr(engine.fortios, "webhook_refusal", reached)
    monkeypatch.setattr(engine, "firmware_support", reached)
    monkeypatch.setattr(engine, "canonical_changes", reached)


def _server_plan(lines, changes):
    request = parse_request(request_bytes(table="system dhcp server", op="update", key="3", changes=changes))
    raw = (HEADER + SERVER_TEXT % lines).encode()
    assert not _canaries(bytes(fortios_redact.public_bytes(raw, configuration=plugin_host.host().configuration)).decode())
    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", raw, request)
    message = str(caught.value) + repr(caught.value.reasons)
    assert not _canaries(message) and "ENC" not in message and "<redacted" not in message
    return caught.value


def test_r4_2_the_service_scope_refusal_names_only_attributes_and_comes_before_any_step(a1, monkeypatch):
    _no_step_after_rule_7(monkeypatch)
    refusal = _server_plan("        set ddns-key ENC CANARY_42\n", {"status": "disable"})
    assert refusal.reason_codes == ["fortios_service_scope"] and "ddns-key" in " ".join(refusal.reasons)
    # a secret in the requested changes keeps the code of rule 7 (ddns-key is no name of rule 2; its ENC value is)
    refusal = _server_plan("        set ddns-key ENC CANARY_42\n", {"status": "disable", "ddns-key": "ENC CANARY_43"})
    assert refusal.reason_codes == ["fortios_redacted_in_plan"]
    # a secret of the target outside the excluded names keeps the code of rule 7 too
    refusal = _server_plan('        set comments "token=CANARY_44"\n', {"status": "disable"})
    assert refusal.reason_codes == ["fortios_redacted_in_plan"]


# --- 3: L3 - a target that is not in the index of the snapshot; N1 - a bare secret after the last end ---------------

RESERVATION = ('        config reserved-address\n            edit 1\n                set ip 192.0.2.220\n'
               '                set mac 00:00:5e:00:53:01\n                set description "%s"\n            next\n'
               '        end\n')


def test_r4_3_l3_a_nested_target_named_by_interface_and_mac_is_checked_before_any_other_refusal(monkeypatch):
    # an earlier refusal of the plan (the webhook check runs after rule 7 over the changes, before the steps)
    monkeypatch.setattr(engine.fortios, "webhook_refusal", lambda *args: "an earlier refusal of the plan")
    request = parse_request(request_bytes(table=fortios.DHCP_TABLE, op="update", key="quarantine@00:00:5e:00:53:01",
                                          changes={"ip": "192.0.2.221"}))
    # the control: a reservation without a secret reaches the earlier refusal
    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", (HEADER + SERVER_TEXT % (RESERVATION % "printer")).encode(), request)
    assert caught.value.reason_codes == [fortios.NO_REST_INVERSE]
    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", (HEADER + SERVER_TEXT % (RESERVATION % "token=CANARY_42")).encode(), request)
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"] and not _canaries(str(caught.value))


ADDRESS = ('config firewall address\n    edit "l3-host"\n        set subnet 192.0.2.50 255.255.255.255\n'
           '        set psksecret CANARY_42\n    next\nend\n')


def test_r4_3_l3_a_new_object_is_checked_by_its_changes_and_never_plans_over_a_secret():
    create = parse_request(request_bytes(table="firewall address", op="create", key="l3-new",
                                         changes={"subnet": "192.0.2.52/32", "psksecret": "CANARY_43"}))
    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", (HEADER + ADDRESS).encode(), create)
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"] and not _canaries(str(caught.value))
    # a create over an existing object that holds a secret is no plan either and names no value
    again = parse_request(request_bytes(table="firewall address", op="create", key="l3-host",
                                        changes={"subnet": "192.0.2.51/32"}))
    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", (HEADER + ADDRESS).encode(), again)
    assert not _canaries(str(caught.value) + repr(caught.value.reasons))


@pytest.mark.parametrize("text", [
    HEADER + "config vdom\nedit other\n" + ADDRESS + "next\nend\n",
    HEADER.replace("vdom=0", "vdom=1") + ADDRESS,
])
def test_r4_3_l3_a_target_in_another_vdom_is_refused_with_the_snapshot_before_rule_7(text):
    request = parse_request(request_bytes(table="firewall address", op="update", key="l3-host",
                                          changes={"subnet": "192.0.2.51/32"}))
    with pytest.raises(SnapshotRejected) as caught:
        engine.build_plan("fortios", text.encode(), request)
    assert caught.value.category == SNAPSHOT_SCOPE_UNSUPPORTED
    assert not _canaries(str(caught.value) + repr(caught.value.reasons))


BARE = CLEAN + "ENC CANARY_42\n"


def test_r4_3_n1_a_bare_secret_after_the_last_end_refuses_the_schema_snapshot_and_observation(monkeypatch):
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        _n1_access(monkeypatch, BARE)._snapshot(False)
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        _n1_access(monkeypatch, BARE)._snapshot(False, raw=True)
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        _n1_access(monkeypatch, BARE)._observe(OBSERVED)
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        _n1_access(monkeypatch, BARE).query("show")
    # An ordinary reply is outside the composed configuration.
    unmarked = CLEAN + "Command fail: peer 192.0.2.42\n"
    assert _n1_access(monkeypatch, unmarked).query("show") == CLEAN
    assert _n1_access(monkeypatch, unmarked)._observe(OBSERVED) == {"objects": []}


# --- 4: L4 - only the measured firmware keeps the VAP ciphertext out of secret_digest -------------------------------

OTHER_FIRMWARE = "#config-version=FGT80F-8.0.2-FW-build0251-260601:opmode=1:vdom=0:user=netops-test-rw\n"
VAP = 'config wireless-controller vap\n    edit "v"\n        set sae-password ENC %s\n    next\nend\n'
CERTIFICATE = ('config vpn certificate local\n    edit "c"\n        set password ENC %s\n'
               '        set private-key ENC %s\n    next\nend\n')


def _digest(text, **options):
    return fortios_redact.public_text(text, KEY, **options, configuration=plugin_host.host().configuration).secret_digest


def test_r4_4_only_the_measured_vap_ciphertext_stays_out_of_the_secret_digest():
    one, two = VAP % "CANARY-SECRET-411", VAP % "CANARY-SECRET-412"
    # measured on the FG-60F, FortiOS 7.6.8 build3744: another ciphertext of the VAP sae-password on each show
    assert _digest(HEADER + one) == _digest(HEADER + two)
    # another firmware or a read without a firmware header: ENC A -> ENC B changes the digest
    assert _digest(OTHER_FIRMWARE + one) != _digest(OTHER_FIRMWARE + two)
    assert _digest(one) != _digest(two)
    # vpn certificate local was never measured as volatile: both attributes bind on the measured firmware too
    base = _digest(HEADER + CERTIFICATE % ("CANARY-SECRET-413", "CANARY-SECRET-414"))
    assert _digest(HEADER + CERTIFICATE % ("CANARY-SECRET-415", "CANARY-SECRET-414")) != base
    assert _digest(HEADER + CERTIFICATE % ("CANARY-SECRET-413", "CANARY-SECRET-416")) != base
    # a composed schema read has no header; its firmware is the verified identity of the session (with the
    # model of its Version record, test_af2_r5.test_r5_4)
    measured = fortios_redact.firmware_identity("FortiGate-60F", "7.6.8", "3744")
    other = fortios_redact.firmware_identity("FortiGate-60F", "8.0.2", "0251")
    assert _digest(one, firmware=measured) == _digest(two, firmware=measured)
    # the successor build of the same 60F (7.6.9 build3752) was measured volatile too (2026-12-05)
    successor = fortios_redact.firmware_identity("FortiGate-60F", "7.6.9", "3752")
    assert _digest(one, firmware=successor) == _digest(two, firmware=successor)
    assert _digest(one, firmware=other) != _digest(two, firmware=other)
    # the comparison after a write keeps the firmware of the read
    guard = ('config system automation-action\n    edit "netops-sg-0123456789ab-a"\n'
             '        set action-type cli-script\n        set script "config firewall address"\n    next\nend\n')
    observed = [fortios_redact.observed_digest(fortios_redact.public_text(HEADER + vap + guard, KEY,
                                                   configuration=plugin_host.host().configuration),
                                               "0123456789ab" + "0" * 20) for vap in (one, two)]
    assert observed[0] == observed[1] == _digest(HEADER + one)
