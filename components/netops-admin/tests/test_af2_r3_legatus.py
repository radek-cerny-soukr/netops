"""FortiOS secret handling through the production code paths.

The tests cover regressions and establish the limits of existing behavior.
"""
from __future__ import annotations

import errno
import re

import pytest

from netops_admin import plugin_host
from netops_admin import engine
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_core.plugins.ft.plan import schema_runtime
from netops_admin.errors import Rejected, StateUnreadable
from netops_admin.state import SECRET_TAG_FOUNDED, SECRET_TAG_KEY, Store
from test_af2_fortios_redaction import HEADER, KEY, SNMP, RedactingFortiOS, _legacy_plan, _snapshot, canary_text, leaks
from test_af2_r2_review import ADMIN, _device_access, _schema_access, _secret_library


def test_device_messages_keep_network_details_and_mask_credentials():
    message = "Command fail: invalid value on 192.0.2.42 password=CANARY_42"
    expected = "Command fail: invalid value on 192.0.2.42 password=<redacted-secret>"
    access = _device_access({"show system admin": ADMIN}, {"show system admin": message + "\n"})
    access.own_query("show system admin")
    assert expected in access.last_stderr
    answer = _device_access({"show system admin x": message + "\nCommand fail. Return code -3\n"})
    assert answer.query("show system admin x") == expected + "\nCommand fail. Return code -3\n"


# --- rule 7 over the target comes before every other refusal of a profile plan ---------------------------------

def _with_target(text):
    entry = ('    edit "l3-host"\n        set subnet 192.0.2.50 255.255.255.255\n'
             '        set psksecret ENC CANARY_42\n    next\n')
    if "\nconfig firewall address\n" in "\n" + text:
        return ("\n" + text).replace("\nconfig firewall address\n", "\nconfig firewall address\n" + entry, 1)[1:]
    return text + "config firewall address\n" + entry + "end\n"


def test_l3_a_secret_of_the_target_is_refused_before_any_other_refusal_of_the_plan(monkeypatch):
    from conftest import request_bytes
    from netops_admin.request import parse_request

    request = parse_request(request_bytes(table="firewall address", op="update", key="l3-host",
                                          changes={"subnet": "192.0.2.51/32"}))
    # an earlier refusal of the plan (the webhook check runs after rule 7 over the changes, before the steps)
    monkeypatch.setattr(engine.fortios, "webhook_refusal", lambda *args: "an earlier refusal of the plan")
    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", _snapshot(_with_target(canary_text())), request)
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"]
    assert "CANARY_42" not in str(caught.value)


# --- only the measured encrypted form is volatile on the measured firmware ---------

def test_l4_only_the_measured_encrypted_form_is_volatile_and_every_other_change_binds():
    # The exception holds only for a read of the measured firmware (FG-60F 7.6.8 build3744, its header);
    # test_af2_r4.test_r4_4 shows another firmware, no header and vpn certificate local binding
    template = (HEADER + 'config wireless-controller vap\n    edit "v"\n        set sae-password %s\n'
                '        set passphrase %s\n    next\nend\n')

    def digest(sae, passphrase):
        return fortios_redact.public_text(template % (sae, passphrase), KEY,
                   configuration=plugin_host.host().configuration).secret_digest

    base = digest("ENC CANARY-SECRET-301", "ENC CANARY-SECRET-302")
    # the designed exception: FortiOS shows another ciphertext of the VAP sae-password on each show
    assert digest("ENC CANARY-SECRET-303", "ENC CANARY-SECRET-302") == base
    # everything else of the same object is bound: another ENC attribute, the plain form, a change of form
    assert digest("ENC CANARY-SECRET-301", "ENC CANARY-SECRET-304") != base
    assert digest('"CANARY-SECRET-305"', "ENC CANARY-SECRET-302") != base
    other = 'config user local\n    edit "u"\n        set sae-password ENC %s\n    next\nend\n'
    assert (fortios_redact.public_text(other % "CANARY-SECRET-306", KEY,
                configuration=plugin_host.host().configuration).secret_digest
            != fortios_redact.public_text(other % "CANARY-SECRET-307", KEY,
                   configuration=plugin_host.host().configuration).secret_digest)


# --- a state of 1.0.13 has no key binding to lose (rejected) ---------------------------------------------------

def test_l5_a_1_0_13_state_founds_its_key_once_and_its_plans_bind_no_key(tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.save_baseline("lab", "a" * 64)
    assert not (tmp_path / SECRET_TAG_KEY).exists() and not (tmp_path / SECRET_TAG_FOUNDED).exists()
    store.secret_tag_key()
    assert (tmp_path / SECRET_TAG_FOUNDED).exists()
    (tmp_path / SECRET_TAG_KEY).unlink()
    with pytest.raises(StateUnreadable):
        Store(tmp_path).secret_tag_key()
    plan = _legacy_plan(SNMP, monkeypatch)
    with pytest.raises(Rejected, match="new preview"):
        engine._read_plan(plan)


# --- a composed schema snapshot checks every whole answer -------------------------------------------------------

CLEAN = 'config system global\n    set hostname "fixture"\nend\n'
TRAILING = CLEAN + 'password ENC CANARY_42\n'
OBSERVED = {"schema_plan": {"operations": [{"operation": {"scope": None}}]}, "generated_bindings": {}}


def _n1_access(monkeypatch, answer):
    """SchemaAccess over the given show answer, with a real library (as SchemaAccess.__init__ sets self.lib). The
    scoped views and the calibrated object comparison come after the composition and are outside N1."""
    access = _schema_access({"show": answer})
    access.lib = _secret_library()[0]
    monkeypatch.setattr(schema_runtime.scoped_fortios, "views", lambda lib, tree: None)
    monkeypatch.setattr(schema_runtime, "_generated", lambda tree, plan, expect: {})
    monkeypatch.setattr(schema_runtime, "targets", lambda inner: [])
    return access


def test_n1_text_after_the_last_end_refuses_the_schema_snapshot_as_the_schema_query_does(monkeypatch):
    # the control: the same composition without the trailing text reaches its end
    assert 'set hostname "fixture"' in _n1_access(monkeypatch, CLEAN)._snapshot(False)
    access = _n1_access(monkeypatch, TRAILING)
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        access.query("show")
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        access._snapshot(False)
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        access._snapshot(False, raw=True)


def test_n1_text_after_the_last_end_refuses_the_schema_observation(monkeypatch):
    assert _n1_access(monkeypatch, CLEAN)._observe(OBSERVED) == {"objects": []}
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        _n1_access(monkeypatch, TRAILING)._observe(OBSERVED)


# --- one secret attribute twice in one object is ambiguous ------------------------------------------------------

@pytest.mark.parametrize("lines", [
    "        set passwd ENC CANARY-SECRET-308\n        set passwd ENC CANARY-SECRET-309\n",
    '        set comment "token=CANARY-SECRET-310"\n        set comment "token=CANARY-SECRET-311"\n',
])
def test_n2_two_values_of_one_secret_attribute_in_one_object_are_refused(lines):
    text = 'config user local\n    edit "u"\n%s    next\nend\n' % lines
    access = _device_access({"show user local": text})
    with pytest.raises(Rejected) as caught:
        access.query("show user local")
    assert caught.value.reason_codes == ["snapshot_secret_unredacted"] and leaks(str(caught.value)) == []


# --- the audit messages over the raw text (rejected: no path of a secret found) ---------------------------------

def test_n3_a_gate_message_over_the_raw_device_text_names_no_hidden_value():
    raw = RedactingFortiOS().raw_snapshot()
    canaries = sorted(set(re.findall(r"CANARY-SECRET-[0-9]+", raw)))
    assert canaries
    message = "predicted audit findings: " + ", ".join(canaries)
    assert leaks(fortios_redact.scrub(message, raw, configuration=plugin_host.host().configuration)) == []
    # the fallback of the gate to the public snapshot only loses audit detail; that text holds no value either
    assert leaks(fortios_redact.public_text(raw, KEY, configuration=plugin_host.host().configuration)) == []


# --- a failing lock of the key is a controlled refusal ----------------------------------------------------------

def test_n4_a_failing_lock_of_the_secret_tag_key_is_state_unreadable(tmp_path, monkeypatch):
    from netops_admin import state

    store = Store(tmp_path)

    def refuse(descriptor, operation):
        raise OSError(errno.ENOLCK, "No locks available")

    monkeypatch.setattr(state.fcntl, "flock", refuse)
    with pytest.raises(StateUnreadable) as caught:
        store.secret_tag_key()
    assert caught.value.reason_codes == ["state_unreadable"]
