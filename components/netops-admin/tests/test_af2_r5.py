"""FortiOS configuration grammar and volatile ciphertext allowlists.

The grammar and ciphertext exceptions use allowlists. A config
line names a measured table, an edit line names one object, next and end
stand alone, a set or unset line stands only inside a block, and a volatile ciphertext is left out of the digest only
for the measured model, firmware, table and attribute.
"""
from __future__ import annotations

from netops_core import api as plugin_api
import json
import re
from pathlib import Path

import pytest

from conftest import request_bytes
from netops_admin import plugin_host
from netops_admin import engine
from netops_core.plugins.ft.plan import fortios
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_admin.errors import Rejected
from netops_admin.request import parse_request
from test_af2_fortios_redaction import HEADER, KEY
from test_af2_r2_review import _device_access
from test_af2_r3_legatus import CLEAN, OBSERVED, _n1_access
from test_af2_r4 import SERVER_TEXT
from test_fortios_a1_services import a1  # noqa: F401 (the shipped registry of system dhcp server)

# the marks of these tests: lowercase as in the review (a lowercase word of rule 4 passed as a table name)
_MARK = re.compile(r"canary", re.I)


def _marked(text) -> bool:
    return _MARK.search(text) is not None


def _refused(text):
    """The read is refused with the fixed message; otherwise the failure names where the mark went."""
    try:
        public, marks, tags = fortios_redact.redact(text, KEY, configuration=plugin_host.host().configuration)
    except fortios_redact.SecretUnredacted as caught:
        assert caught.reason_codes == ["snapshot_secret_unredacted"]
        assert not _marked(str(caught)) and "ENC" not in str(caught)
        return
    where = [name for name, value in (("public", str(public)), ("marks", repr(marks)), ("tags", repr(tags)))
             if _marked(value)]
    pytest.fail("the read was not refused; mark in %s; public %r" % (where, str(public)))


# --- 1: a config line names a measured table; edit, next and end carry nothing more ------------------

@pytest.mark.parametrize("text", [
    # the counterexample of the review: one lowercase extra token of a rule 4 word and a mark, with and without prompt
    "config system global password-canary0r5\nend\n",
    "config router route-map\n    config rule canary0r5\n    end\nend\n",
    "lab # config system global password-canary0r5\nend\n",
    "config system global password-canary0r5\n    set password ENC canary1r5\nend\n",
    "lab # config system global password-canary0r5\n    set password ENC canary1r5\nend\n",
    # Other words of rules 2 and 4, including psk from rule 2.
    "config system global token-canary0r5\nend\n",
    "config system global secret-canary0r5\nend\n",
    "config system global psk-canary0r5\nend\n",
    "config system global community-canary0r5\nend\n",
    "config system snmp community canary0r5-community\nend\n",
    # a measured name with a word of rule 4 and anything more
    "config system password-policy canary0r5\nend\n",
    "config user password-policy password-canary0r5\nend\n",
    'config system "global"\nend\n',
    'config system replacemsg mail "canary0r5"\nend\n',
    'config redistribute "canary0r5"\nend\n',
    'config redistribute "connected" canary0r5\nend\n',
    # finding 5: edit, next and end with extra tokens
    'config firewall address\n    edit "a" ENC canary0r5\n    next\nend\n',
    'config firewall address\n    edit "a" password-canary0r5\n    next\nend\n',
    'config firewall address\n    edit "a" canary0r5\n    next\nend\n',
    'config firewall address\n    edit "a"\n    next password-canary0r5\nend\n',
    'config firewall address\n    edit "a"\n    next canary0r5\nend\n',
    'config firewall address\n    edit "a"\n    next\nend ENC canary0r5\n',
    'config firewall address\n    edit "a"\n    next\nend canary0r5\n',
    "config firewall address\n    edit\n    next\nend\n",
    'config firewall address\n    edit "ENC canary0r5"\n    next\nend\n',
    # an edit outside a table, an edit inside an object without its table
    'edit "canary0r5"\n    set comments x\nnext\n',
    'config firewall address\n    edit "a"\n    edit "canary0r5"\n    next\nend\n',
])
def test_r5_1_a_config_edit_next_or_end_line_with_anything_more_is_refused(text):
    _refused(text)


def test_r5_1_the_device_access_answers_no_part_of_such_a_line():
    for answer, reason in (
        ("lab # config system global password-canary0r5\nend\n", "snapshot_secret_unredacted"),
        ("config system global password-canary0r5\n    set password ENC canary1r5\nend\n", "snapshot_secret_unredacted"),
        ('config firewall address\n    edit "a"\n    next password-canary0r5\nend\n', "snapshot_secret_unredacted"),
    ):
        access = _device_access({"show system global": answer})
        with pytest.raises(Rejected) as caught:
            access.query("show system global")
        assert caught.value.reason_codes == [reason]
        assert not _marked(str(caught.value)) and not _marked(access.last_stderr)


HELPER = Path(__file__).resolve().parents[2] / "netops-helper" / "src" / "netops_helper"


def _measured_names():
    names = set()
    namespaces = set()
    for inventory in ("config-fortios-7.6.8.json", "config-fortios-8.0.2.json"):
        document = json.loads((HELPER / inventory).read_text())
        for path in [path for path, _ in document["fields"]] + document["edits"] + document["opaque"]:
            names.update(path)
            namespaces.add(path[0].split(" ", 1)[0])
    return names, namespaces


def test_the_allowlist_accepts_the_measured_table_names():
    measured, namespaces = _measured_names()
    assert fortios_redact._TABLE_NAMES == measured | set(fortios_redact.WRAPPERS)
    assert fortios_redact._TABLE_NAMESPACES == namespaces
    text = "".join('config %s\n    edit "x"\n        config %s\n        end\n    next\nend\n' % (name, name)
                   for name in sorted(measured))
    assert fortios_redact.public_text(text, KEY, configuration=plugin_host.host().configuration) == text


@pytest.mark.parametrize("text", [
    "config system sdn-connector-absent\nend\n",
    "config rule canary0r5\nend\n",
    'config system automation-action\n    edit "a"\n        config password-canary0r5\n        end\n    next\nend\n',
    "config a b c d canary0r5\nend\n",
])
def test_an_unmeasured_plain_table_name_is_refused(text):
    with pytest.raises(fortios_redact.UnknownTable) as caught:
        fortios_redact.public_text(text, configuration=plugin_host.host().configuration)
    assert caught.value.reason_codes == ["fortios_unknown_table"]
    assert "system sdn-connector-absent" not in str(caught.value) and not _marked(str(caught.value))


# --- 2: the search of the target of rule 7 validates no change -------------------------------------------------------

RESERVATION = ('        config reserved-address\n            edit 1\n                set ip 192.0.2.220\n'
               '                set mac 00:00:5e:00:53:01\n%s            next\n        end\n')
PSK = "                set psksecret canary0r5\n"


def _reservation_plan(monkeypatch, lines, changes, reservation=RESERVATION):
    monkeypatch.setattr(engine.fortios, "webhook_refusal", lambda *args: "an earlier refusal of the plan")
    request = parse_request(request_bytes(table=fortios.DHCP_TABLE, op="update", key="quarantine@00:00:5e:00:53:01",
                                          changes=changes))
    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", (HEADER + SERVER_TEXT % (reservation % lines)).encode(), request)
    assert not _marked(str(caught.value) + repr(caught.value.reasons))
    return caught.value.reason_codes


@pytest.mark.parametrize("changes", [{"mac": "00:00:5e:00:53:02"}, {"ip": "192.0.2.221"},
                                     {"mac": "00:00:5e:00:53:02", "ip": "192.0.2.221"}])
def test_r5_2_a_secret_of_a_nested_target_is_refused_by_rule_7_whatever_the_changes_name(monkeypatch, changes):
    assert _reservation_plan(monkeypatch, PSK, changes) == ["fortios_redacted_in_plan"]
    # the control: the same reservation without a secret is refused later, never by rule 7
    assert _reservation_plan(monkeypatch, "", changes) != ["fortios_redacted_in_plan"]


def test_r5_2_every_object_the_nested_key_names_is_checked_by_rule_7(monkeypatch):
    # two reservations of one MAC (the key names no single object): a secret of either is refused by rule 7 first
    two = RESERVATION.replace("            next\n        end\n",
                              "            next\n            edit 2\n                set ip 192.0.2.222\n"
                              "                set mac 00:00:5e:00:53:01\n            next\n        end\n")
    assert _reservation_plan(monkeypatch, PSK, {"ip": "192.0.2.221"}, two) == ["fortios_redacted_in_plan"]
    assert _reservation_plan(monkeypatch, "", {"ip": "192.0.2.221"}, two) != ["fortios_redacted_in_plan"]


def test_r5_2_the_search_of_the_target_keeps_resolve_nested_key_unchanged():
    snapshot = fortios.load(fortios_redact.public_text(HEADER + SERVER_TEXT % (RESERVATION % ""),
                                configuration=plugin_host.host().configuration), None,
                   requests=plugin_host.host().request)
    assert fortios.nested_targets(snapshot, fortios.DHCP_TABLE, "quarantine@00:00:5e:00:53:01") == ["3:1"]
    assert fortios.nested_targets(snapshot, fortios.DHCP_TABLE, "other@00:00:5e:00:53:01") == []
    assert fortios.nested_targets(snapshot, fortios.DHCP_TABLE, "3:1") == []
    with pytest.raises(plugin_api.Rejected):
        fortios.resolve_nested_key(snapshot, fortios.DHCP_TABLE, "quarantine@00:00:5e:00:53:01", "update",
                                   {"mac": "00:00:5e:00:53:02"})


# --- 3: a set or unset line outside any block is refused (the N1 variant of the author: set password) --------------

@pytest.mark.parametrize("tail", ["set password canary0r5\n", "    set password ENC canary0r5\n",
                                  "set comments canary0r5\n", "unset password\n", "lab # set password canary0r5\n"])
def test_r5_3_a_set_or_unset_line_after_the_last_end_refuses_every_reader(monkeypatch, tail):
    text = CLEAN + tail
    _refused(text)
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        _n1_access(monkeypatch, text)._snapshot(False)
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        _n1_access(monkeypatch, text)._snapshot(False, raw=True)
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        _n1_access(monkeypatch, text)._observe(OBSERVED)
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        _n1_access(monkeypatch, text).query("show")
    with pytest.raises(Rejected) as caught:
        _device_access({"show system global": text}).query("show system global")
    assert caught.value.reason_codes == ["snapshot_secret_unredacted"] and not _marked(str(caught.value))


def test_r5_3_a_set_line_only_in_the_vdom_answer_refuses_the_snapshot_and_the_observation(monkeypatch):
    access = _n1_access(monkeypatch, CLEAN)
    answers = {None: CLEAN, "root": CLEAN + "set password canary0r5\n"}
    access._context_raw = lambda domain, command, check=False, allow_not_found=False: answers[domain]
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        access._snapshot(False)
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        access._snapshot(False, raw=True)
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        access._observe({"schema_plan": {"operations": [{"operation": {"scope": "root"}}]},
                         "generated_bindings": {}})


def test_r5_3_a_set_line_before_the_first_block_is_refused_and_a_clean_read_stays():
    _refused("set password canary0r5\n" + CLEAN)
    assert fortios_redact.public_text(CLEAN, KEY, configuration=plugin_host.host().configuration) == CLEAN


# --- 4: the volatile ciphertext is bound to the measured model, firmware, table and attribute ------------------------

VAP = 'config wireless-controller vap\n    edit "v"\n        set sae-password ENC %s\n    next\nend\n'
ADDRESS = 'config firewall address\n    edit "srv"\n        set subnet 192.0.2.10 255.255.255.255\n    next\nend\n'
FG80F = HEADER.replace("FGT60F", "FGT80F")


def _digest(text, **options):
    return fortios_redact.public_text(text, KEY, **options, configuration=plugin_host.host().configuration).secret_digest


def test_only_entry_tables_are_listed_as_volatile():
    for filename in ("config-fortios-7.6.8.json", "config-fortios-8.0.2.json"):
        inventory = json.loads((HELPER / filename).read_text())
        assert fortios_redact.VOLATILE
        assert all([table] in inventory["edits"] for _, _, table, _ in fortios_redact.VOLATILE)

    # A value directly on the section does not use the measured exception for VAP entries.
    template = HEADER + "config wireless-controller vap\n    set sae-password ENC %s\nend\n"
    first, second = (_device_access({"show": template % value}).query("show") for value in ("first", "second"))
    assert first == second
    assert first.secret_digest != second.secret_digest


def test_r5_4_another_model_with_the_measured_build_binds_the_vap_ciphertext():
    one, two = VAP % "canary0r5", VAP % "canary1r5"
    assert "build3744" in FG80F and FG80F.startswith("#config-version=FGT80F-7.6.8-")
    # the measurement: the FG-60F, FortiOS 7.6.8 build3744
    assert _digest(HEADER + one) == _digest(HEADER + two)
    # the same build on the FG-80F was never measured: ENC A -> ENC B changes the digest
    assert _digest(FG80F + one) != _digest(FG80F + two)
    # the identity of a composed schema read names the model too (Version: FortiGate-60F v7.6.8,build3744)
    measured = fortios_redact.firmware_identity("FortiGate-60F", "7.6.8", "3744")
    assert measured == fortios_redact.firmware_identity("FGT60F", "7.6.8", "3744")
    assert _digest(one, firmware=measured) == _digest(two, firmware=measured)
    for model in ("FortiGate-80F", "FGT80F", "FortiWiFi-60F", "FortiGate-VM64-KVM", "FortiGate-60F-POE", ""):
        other = fortios_redact.firmware_identity(model, "7.6.8", "3744")
        assert other != measured and _digest(one, firmware=other) != _digest(two, firmware=other)
    # a firmware without a model is no measured identity either
    assert _digest(one, firmware="7.6.8 build3744") != _digest(two, firmware="7.6.8 build3744")


def test_r5_4_the_plan_and_verify_of_an_fg_80f_see_the_changed_ciphertext():
    def snapshot(header, value):
        return fortios_redact.public_text(header + VAP % value + ADDRESS, KEY,
                   configuration=plugin_host.host().configuration).encode()

    request = parse_request(request_bytes())
    plan = engine.build_plan("fortios", snapshot(FG80F, "canary0r5"), request)
    assert plan["plan_sha256"] != engine.build_plan("fortios", snapshot(FG80F, "canary1r5"), request)["plan_sha256"]
    verdict = engine.verify(plan, snapshot(FG80F, "canary1r5"), "before")
    assert verdict["result"] == "mismatch" and verdict["secrets"] == "changed" and not _marked(json.dumps(verdict))
    # the control: the measured FG-60F keeps its plan and verify over another ciphertext
    plan = engine.build_plan("fortios", snapshot(HEADER, "canary0r5"), request)
    assert plan["plan_sha256"] == engine.build_plan("fortios", snapshot(HEADER, "canary1r5"), request)["plan_sha256"]
    assert engine.verify(plan, snapshot(HEADER, "canary1r5"), "before")["result"] == "match"
