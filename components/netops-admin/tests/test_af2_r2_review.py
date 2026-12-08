"""AF2-r2: the regression tests of the review of AF2 (ref/RESULT-AF2-rv.md), one group per finding.

The review ran 20 synthetic checks (18 found an unmet contract, 2 were positive controls). Each check that makes sense
as a lasting test is here; the comment of a test names its finding and check. A canary is CANARY-SECRET-<n>; no canary
may reach a public text, a plan, a verdict, an error or the state.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
from types import SimpleNamespace

import pytest
from netops_core.schema import Library

from netops_admin import engine, exec_fortios, exec_schema_fortios, execute, fortios_redact, privileges
from netops_admin import schema_plan, schema_policy, schema_runtime
from netops_admin.access import DeviceAccess, SchemaAccess
from netops_admin.errors import Rejected, StateUnreadable
from netops_admin.state import SECRET_TAG_FOUNDED, SECRET_TAG_KEY, Store
from approved_apply import approved_apply
from test_af2_fortios_redaction import (HEADER, KEY, SNMP, RawReader, RedactingFortiOS, _keyed_runtime, _legacy_plan,
                                        _live, _request, _signed, _snapshot, canary_text, leaks)

ADMIN = ('config system admin\n    edit "netops-rw"\n        set accprofile "super_admin"\n'
         '        set password ENC CANARY-SECRET-201\n    next\nend\n')


def _refused(text):
    with pytest.raises(fortios_redact.SecretUnredacted) as caught:
        fortios_redact.redact(text, KEY)
    assert caught.value.reason_codes == ["snapshot_secret_unredacted"] and leaks(str(caught.value)) == []


# --- finding 1: rules 1, 2 and 6 -----------------------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    # check 1: ENC in one quoted token of a structured secret field
    'set psksecret "ENC CANARY-SECRET-202"',
    # check 2: ENC after a quoted name of a common attribute
    'set "comments" ENC CANARY-SECRET-204',
    'set "password" CANARY-SECRET-205',
    # check 3: unset with a value
    "unset password CANARY-SECRET-206",
    "unset comments CANARY-SECRET-207",
    # check 4: a secret attribute without a value; ENC without or with more than one word
    "set password",
    "set password ENC",
    "set password ENC CANARY-SECRET-208 CANARY-SECRET-209",
    "set comments other ENC CANARY-SECRET-210",
])
def test_rules_1_2_6_refuse_an_unreadable_form_instead_of_the_original_line(line):
    _refused('config firewall address\n    edit "a"\n        %s\n    next\nend\n' % line)


def test_the_snmp_community_name_without_a_value_is_refused():
    _refused("config system snmp community\n    edit 1\n        set name\n    next\nend\n")


def test_rule_1_comes_before_the_exceptions_of_rule_2_and_tabs_separate_like_spaces():
    text = ('config vpn ipsec phase1-interface\n    edit "p1"\n        set keylife ENC CANARY-SECRET-211\n'
            "        set\tpsksecret\tENC CANARY-SECRET-212\n    next\nend\n")
    public, marks, _tags = fortios_redact.redact(text, KEY)
    assert leaks(public) == []
    assert marks[("vpn ipsec phase1-interface/=p1", "keylife")] == "enc"
    assert marks[("vpn ipsec phase1-interface/=p1", "psksecret")] == "enc"


def test_a_reference_label_stays_visible_and_its_enc_value_is_masked():
    template = ('config vpn ipsec phase1-interface\n    edit "p1"\n'
                '        set psksecret-ref %s\n    next\nend\n')
    assert fortios_redact.public_text(template % '"vault-entry"') == template % '"vault-entry"'
    encrypted = fortios_redact.public_text(template % "ENC CANARY-SECRET-213")
    assert leaks(encrypted) == [] and "psksecret-ref ENC <redacted-secret>" in encrypted
    assert fortios_redact.plan_refusal(None, None, {"psksecret-ref": "vault-entry"},
                                       references=("psksecret-ref",)) == []


def test_an_enc_value_inside_a_description_is_masked_in_place():
    template = 'config firewall address\nedit a\nset comments "prefix ENC %s"\nnext\nend\n'
    assert fortios_redact.public_text(template % "CANARY-SECRET-203") == template % "<redacted-secret>"


# --- finding 2: every show answer and its errors --------------------------------------------------------------------

def _device_access(answers, errors=None):
    access = DeviceAccess.__new__(DeviceAccess)
    access.device = SimpleNamespace(name="fixture", platform="fortios", address="192.0.2.1", port=22, check_address=None)
    access.credential = SimpleNamespace(login="netops-rw")
    access.check_credential = SimpleNamespace(login="netops-check")
    access.read_seconds = None
    access.last_stderr = ""
    access.secret_tag_key = KEY

    @contextlib.contextmanager
    def session(credential, address=None):
        yield SimpleNamespace(context=None)

    def read(shell, command, seconds, **options):
        return SimpleNamespace(rc=0, stdout=answers[command].encode(), stderr=(errors or {}).get(command, "").encode(),
                               continuation=False, context=None)

    access._fortinet = session
    access._fortinet_read = read
    access._verify_fortinet_hostname = lambda shell, spec: None
    return access


@pytest.mark.parametrize("command", ["show\tsystem admin", "show  system admin", " show system admin",
                                     "SHOW system admin", "sh system admin", "sho\tsystem admin"])
def test_a_show_with_any_separator_case_or_abbreviation_passes_the_boundary(command):
    # check 6: the tab separator let the canary through DeviceAccess.query
    access = _device_access({command: ADMIN})
    for reader in (access.query, access.check_query, access.diagnose_query, lambda c: access.own_query(c, True)):
        assert leaks(reader(command)) == []


def test_the_error_channel_of_a_show_is_public_or_refused():
    # check 7: own_query joined the unredacted error channel
    access = _device_access({"show system admin": ADMIN},
                            {"show system admin": 'config system admin\n    edit "x"\n'
                                                  '        set password ENC CANARY-SECRET-214\n    next\nend\n'})
    assert leaks(access.own_query("show system admin")) == [] and leaks(access.last_stderr) == []
    diagnostic = _device_access({"show system admin": ADMIN},
                                {"show system admin": "Command fail: the password CANARY-SECRET-215 is wrong\n"})
    diagnostic.own_query("show system admin")
    assert diagnostic.last_stderr.strip() == "Command fail: the password <redacted-secret> is wrong"


def test_device_messages_mask_values_and_refuse_ambiguous_enc():
    assert fortios_redact.public_text("node_check_object fail! for password CANARY-SECRET-216\n") == (
        "node_check_object fail! for password <redacted-secret>\n")
    _refused("Command fail. ENC CANARY-SECRET-217\n")
    _refused("Command fail. -----BEGIN PRIVATE KEY-----\nCANARY-SECRET-217\n")
    assert fortios_redact.public_text('Parse error at "address on 192.0.2.9\n') == (
        'Parse error at "address on 192.0.2.9\n')
    assert fortios_redact.public_text("Command fail. Return code -3\n") == "Command fail. Return code -3\n"


def test_the_privilege_diagnosis_names_no_value_of_a_show_answer():
    # check 9: the diagnosis branch of privileges carried a value of show system admin into Rejected.reasons
    command = privileges._admin_command("netops-rw")
    access = _device_access({command: "Command fail. Return code -61\nnot found: password CANARY-SECRET-218\n"})
    with pytest.raises(Rejected) as caught:
        privileges._read(access, command, False, privileges.FORTIOS_FIELD, entry=True)
    assert leaks(str(caught.value.reasons)) == []


def test_an_interactive_reader_of_a_fortios_show_returns_the_public_text():
    # check 10: with_interactive_reader returned the decoded answer of the Fortinet branch
    access = _device_access({"show system admin": ADMIN})
    spec = SimpleNamespace(error=lambda text: None)
    assert leaks(access.with_interactive_reader(spec, lambda read: read("show system admin"))) == []


def _schema_access(answers):
    access = SchemaAccess.__new__(SchemaAccess)
    access.base = SimpleNamespace(secret_tag_key=KEY, operation=contextlib.nullcontext, fortios_redaction_values=())
    access.device = SimpleNamespace(schema={"vdoms": ["root"]})
    access._context_raw = lambda domain, command, check=False, allow_not_found=False: answers[command]
    return access


def test_the_schema_vdom_inventory_and_every_schema_show_are_public():
    # check 11: _require_vdom parsed the answer of _context directly
    vdoms = ('config system vdom-property\n    edit "root"\n        set description "token=CANARY-SECRET-219"\n'
             '    next\nend\n')
    access = _schema_access({"show full-configuration system vdom-property": vdoms, "show\tsystem admin": ADMIN})
    assert leaks(access._context(None, "show full-configuration system vdom-property")) == []
    access._require_vdom("root")
    assert leaks(access.query("show\tsystem admin")) == []
    assert "CANARY-SECRET-201" in access.raw_query("show\tsystem admin")


# --- finding 3: rule 7 before any step is built ----------------------------------------------------------------------

def _secret_library():
    document = {"format": 1, "platform": "fortios", "hardware": "FortiGate-VM64-KVM", "os_version": "8.0.0",
                "build": "0167", "config": {
                    "system snmp community": {"kind": "table", "key": "id", "scope": "global", "available": True,
                                              "attrs": {"id": {"type": "integer", "min": 1, "max": 99},
                                                        "name": {"type": "string"},
                                                        "status": {"type": "option", "options": ["enable", "disable"]}}},
                    "system global": {"kind": "section", "scope": "global", "available": True,
                                      "attrs": {"hostname": {"type": "string"}}}}}
    library = Library(document)
    objects = {}
    for path, node in document["config"].items():
        operations = {"update": [name for name in node["attrs"] if name != node.get("key")]}
        if node["kind"] == "table":
            operations.update(create=operations["update"], delete=operations["update"])
        objects[path] = {node["scope"]: {"operations": operations, "config_bytes_restored": True,
                                         "evidence_sha256": "e" * 64}}
    policy = schema_policy.Policy(library, {"format": schema_policy.FORMAT, "identity": list(library.identity),
                                            "schema_sha256": library.sha256, "objects": objects}, "c" * 64)
    return library, policy


SCHEMA_TEXT = ('config global\n config system global\n  set hostname "fixture"\n end\n'
               ' config system snmp community\n  edit 1\n   set name "CANARY-SECRET-220"\n   set status disable\n'
               '  next\n end\nend\nconfig vdom\n edit "root"\n next\nend\n')


@pytest.mark.parametrize("operation", [
    # check 12: a section attribute of rule 3 in the changes (the canary reached the commands of the plan)
    {"path": "system snmp community", "owners": ["2"], "op": "create", "scope": None,
     "changes": {"name": "CANARY-SECRET-221", "status": "disable"}},
    # the target holds a redacted value although the change itself names none
    {"path": "system snmp community", "owners": ["1"], "op": "update", "scope": None,
     "changes": {"status": "enable"}},
    {"path": "system snmp community", "owners": ["1"], "op": "delete", "scope": None, "changes": {}},
])
def test_a_schema_plan_refuses_a_secret_of_its_section_before_any_command(operation, monkeypatch):
    library, policy = _secret_library()
    rendered = []
    monkeypatch.setattr(schema_plan, "_render", lambda *args: rendered.append(args) or [])
    with pytest.raises(Rejected) as caught:
        schema_plan.build(library, policy, SCHEMA_TEXT, [operation])
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"] and leaks(str(caught.value)) == []
    assert rendered == []


def test_rule_7_names_the_secrets_of_nested_objects_of_the_target():
    from netops_core import fortios as core_fortios

    tree = core_fortios.parse(fortios_redact.public_text(
        'config system automation-action\n    edit "hook"\n        config http-headers\n            edit 1\n'
        '                set key "Authorization"\n                set value "Bearer CANARY-SECRET-220"\n            next\n        end\n    next\nend\n'))
    node = tree.section("system automation-action").entries["hook"]
    assert fortios_redact.node_redacted(node, "system automation-action") == ["value"]


@pytest.mark.parametrize("changes", [{"subnet": "192.0.2.30/32", "psksecret": "CANARY-SECRET-222"},
                                     {"subnet": "192.0.2.30/32", "comment": "ENC CANARY-SECRET-223"}])
def test_a_profile_request_with_a_secret_attribute_is_refused_with_the_af2_code(changes):
    # check 13: the profile path refused a direct secret attribute with a general code after its validation
    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", _snapshot(), _request(changes=changes))
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"] and leaks(str(caught.value)) == []


# --- finding 4: the exceptions of secret_digest -------------------------------------------------------------------

def test_an_object_that_merely_starts_with_netops_sg_keeps_its_secrets_in_the_digest():
    # check 14: a secret change of an unrelated object with the prefix kept public, snapshot, secret and plan hash
    template = ('config user local\n    edit "netops-sg-0123456789ab-a"\n        set passwd ENC %s\n    next\nend\n'
                'config firewall address\n    edit "netops-sg-other"\n        set comment "token=%s"\n    next\nend\n')
    first = fortios_redact.public_text(template % ("CANARY-SECRET-224", "CANARY-SECRET-225"), KEY)
    for changed in (template % ("CANARY-SECRET-226", "CANARY-SECRET-225"),
                    template % ("CANARY-SECRET-224", "CANARY-SECRET-227")):
        second = fortios_redact.public_text(changed, KEY)
        assert str(first) == str(second) and first.secret_digest != second.secret_digest
        assert fortios_redact.observed_digest(first, "0123456789ab" + "0" * 20) != fortios_redact.observed_digest(
            second, "0123456789ab" + "0" * 20)


def test_only_the_exact_objects_of_the_running_safeguard_stay_out_of_the_digest():
    guard = ('config system automation-action\n    edit "netops-sg-0123456789ab-a"\n'
             '        set action-type cli-script\n        set script "set password CANARY-SECRET-228"\n    next\nend\n')
    base = fortios_redact.public_text(SNMP, KEY)
    with_guard = fortios_redact.public_text(SNMP + guard, KEY)
    assert with_guard.secret_digest != base.secret_digest
    assert fortios_redact.observed_digest(with_guard, "0123456789ab" + "f" * 20) == base.secret_digest
    assert fortios_redact.observed_digest(with_guard, "0123456789ac" + "f" * 20) != base.secret_digest
    assert fortios_redact.observed_digest(with_guard, "../etc") == with_guard.secret_digest


def test_a_volatile_attribute_is_left_out_only_in_its_encrypted_form():
    # check 15: a plain value of an attribute of the volatile list kept the digest
    # AF2-r4 (L4): the measured firmware (the header of the read) is part of the exception
    template = HEADER + 'config wireless-controller vap\n    edit "v"\n        set sae-password %s\n    next\nend\n'
    enc = [fortios_redact.public_text(template % ("ENC CANARY-SECRET-%d" % n), KEY) for n in (229, 230)]
    plain = [fortios_redact.public_text(template % ('"CANARY-SECRET-%d"' % n), KEY) for n in (231, 232)]
    assert enc[0].secret_digest == enc[1].secret_digest
    assert plain[0].secret_digest != plain[1].secret_digest


def test_a_changed_secret_is_a_changed_rest_in_verify():
    # check 16: both verifiers changed only result and differences
    plan = engine.build_plan("fortios", _snapshot(), _request())
    changed = engine.verify(plan, _snapshot(canary_text().replace("CANARY-SECRET-09", "x")), "before")
    assert changed["result"] == "mismatch" and changed["rest_matches"] is False and changed["secrets"] == "changed"


def test_the_schema_account_fingerprint_binds_the_tags_of_the_administrator_table(monkeypatch):
    # check 17: the schema fingerprint bound only the public administrator table
    monkeypatch.setattr(exec_schema_fortios, "_fingerprint_text", lambda access, text: "")
    monkeypatch.setattr(exec_schema_fortios.fortios, "admin_fingerprint", lambda table, text, **options: "fp")

    def access(password):
        table = fortios_redact.public_text(ADMIN.replace("CANARY-SECRET-201", password), KEY)
        return SimpleNamespace(query=lambda command: table)

    device = SimpleNamespace(accounts=["netops-rw"])
    first = exec_schema_fortios.accounts_check(access("CANARY-SECRET-233"), device, "")
    assert first == exec_schema_fortios.accounts_check(access("CANARY-SECRET-233"), device, "")
    assert first != exec_schema_fortios.accounts_check(access("CANARY-SECRET-234"), device, "")
    assert callable(exec_schema_fortios.legacy_accounts_match)


# --- finding 5: the secret tag key --------------------------------------------------------------------------------

def test_the_first_upgrade_founds_the_key_and_notes_it(tmp_path):
    key = Store(tmp_path).secret_tag_key()
    path = tmp_path / SECRET_TAG_KEY
    assert len(key) == 32 and stat.S_IMODE(path.stat().st_mode) == 0o600 and path.read_bytes() == key
    note = json.loads((tmp_path / SECRET_TAG_FOUNDED).read_text())
    assert set(note) == {"format", "key_check"} and key.hex() not in json.dumps(note)
    assert Store(tmp_path).secret_tag_key() == key


def test_a_lost_key_after_its_founding_is_state_unreadable_and_no_new_key(tmp_path):
    # check 18: reopening the isolated state after removing the key founded another one silently
    store = Store(tmp_path)
    store.secret_tag_key()
    (tmp_path / SECRET_TAG_KEY).unlink()
    reopened = Store(tmp_path)  # the state of the other adapters stays usable
    with pytest.raises(StateUnreadable) as caught:
        reopened.secret_tag_key()
    assert caught.value.reason_codes == ["state_unreadable"] and "backup" in str(caught.value)
    assert not (tmp_path / SECRET_TAG_KEY).exists()


@pytest.mark.parametrize("damage", ["0400", "0644", "short", "other", "fifo"])
def test_a_damaged_or_replaced_key_is_state_unreadable(tmp_path, damage):
    Store(tmp_path).secret_tag_key()
    path = tmp_path / SECRET_TAG_KEY
    if damage in ("0400", "0644"):
        os.chmod(path, int(damage, 8))
    elif damage == "short":
        path.write_bytes(b"short")
    elif damage == "other":
        path.write_bytes(os.urandom(32))
    else:
        path.unlink()
        os.mkfifo(path, 0o600)
    with pytest.raises(StateUnreadable):
        Store(tmp_path).secret_tag_key()


def test_the_runtime_opens_the_key_for_a_fortios_access_only(tmp_path):
    from test_execute import make_runtime
    from fake_fortios import FakeFortiOS

    runtime = make_runtime(tmp_path, FakeFortiOS())
    (tmp_path / "state" / SECRET_TAG_KEY).unlink(missing_ok=True)
    (tmp_path / "state" / SECRET_TAG_FOUNDED).write_text(json.dumps({"format": "netops-admin-secret-tag-key/1",
                                                                      "key_check": "0" * 64}))
    other = SimpleNamespace(platform="exos")
    keyed = execute._keyed(lambda device: SimpleNamespace(), runtime.store)
    assert keyed(other) is not None
    with pytest.raises(StateUnreadable):
        execute._keyed(lambda device: RedactingFortiOS(), runtime.store)(SimpleNamespace(platform="fortios"))


# --- finding 6: records of 1.0.13 ----------------------------------------------------------------------------------

def _undo_preview(runtime, change_id):
    try:
        return execute.preview_undo(runtime, change_id, "return the host object")
    except Rejected as exc:
        return {"result": "rejected", "reasons": exc.reasons, "reason_codes": exc.reason_codes}


def test_the_undo_of_a_1_0_13_record_needs_legacy_match(tmp_path, monkeypatch):
    # check 19: preview_undo of a confirmed 1.0.13 record was ready after a change of an unmanaged SNMP value
    device = RedactingFortiOS()
    runtime = _keyed_runtime(tmp_path, device)
    raw_before = device.raw_snapshot()
    record = approved_apply(runtime, "lab", _request())
    assert record["result"] == "confirmed", record
    with monkeypatch.context() as patch:
        patch.setattr(fortios_redact, "public_bytes", lambda raw: raw)
        legacy = engine.build_plan("fortios", raw_before.encode(), _request(), device="lab")
    legacy = {name: value for name, value in legacy.items() if name not in ("snapshot_input", "secret_digest")}
    legacy.update(admin_version="1.0.13", device=record["plan"]["device"], safeguard_id=record["plan"]["safeguard_id"])
    legacy["plan_sha256"] = engine.plan_digest(legacy)
    assert engine.legacy_fortios(legacy)
    runtime.store.update(record["change_id"], lambda stored: stored.update(plan=legacy) or True)
    calls = []
    original = exec_fortios.legacy_match
    monkeypatch.setattr(exec_fortios, "legacy_match", lambda *args: calls.append(args[2]) or original(*args))
    ready = _undo_preview(runtime, record["change_id"])
    assert ready["result"] == "ready", ready
    assert "after" in calls
    device.snapshot_extra = [line.replace("CANARY-SECRET-05", "CANARY-SECRET-235") for line in device.snapshot_extra]
    refused = _undo_preview(runtime, record["change_id"])
    assert refused["result"] == "rejected" and leaks(json.dumps(refused)) == []
    assert "new-host" in device.addresses


def test_legacy_after_refuses_a_mismatch_an_identity_change_and_an_unreadable_comparison(monkeypatch):
    plan = {"platform": "fortios"}
    # a mismatch is refused as any undo whose object differs from its plan (no own code)
    for outcome, code in (({"result": "mismatch"}, ["unspecified_refusal"]),
                          ({"result": "unreadable"}, ["fortios_legacy_plan_offline"]),
                          ({"result": "match", "warnings": [{"code": "uuid_changed"}]}, ["unspecified_refusal"])):
        monkeypatch.setattr(exec_fortios, "legacy_match", lambda access, plan, expect, outcome=outcome: outcome)
        with pytest.raises(Rejected) as caught:
            execute._require_legacy_after(None, plan)
        assert caught.value.reason_codes == code
    monkeypatch.setattr(exec_fortios, "legacy_match", lambda access, plan, expect: {"result": "match"})
    execute._require_legacy_after(None, plan)


def test_a_1_0_13_batch_or_schema_record_is_refused_before_its_undo(monkeypatch):
    for plan in ({"format": schema_runtime.FORMAT}, {"batch_steps": []}):
        record = {"status": "finished", "result": "confirmed", "plan": plan, "device": "lab", "change_id": "0" * 32}
        monkeypatch.setattr(engine, "_read_plan", lambda value: value)
        monkeypatch.setattr(engine, "legacy_fortios", lambda value: "batch_steps" in value)
        with pytest.raises(Rejected) as caught:
            execute.undo_request(record, "undo")
        assert caught.value.reason_codes == ["fortios_legacy_plan_offline"]


def test_the_legacy_comparison_keeps_the_identity_evidence_and_nothing_else(monkeypatch):
    # check 20: recover lost warnings and fortios_object_uuid when the legacy verdict became match
    plan = _legacy_plan(SNMP, monkeypatch)
    uuid = "0f2a4c6e-1111-4222-8333-944455556666"
    warning = {"code": "uuid_changed", "original_uuid": uuid, "new_uuid": uuid.replace("0f", "1f")}
    public = fortios_redact.public_text(HEADER + SNMP, KEY)
    public.legacy_match = lambda plan, expect: {"result": "match", "fortios_object_uuid": uuid, "warnings": [warning],
                                                "snapshot_sha256": "0" * 64}
    verdict = engine.verify(plan, public.encode(), "after")
    assert verdict["result"] == "match" and verdict["fortios_object_uuid"] == uuid and verdict["warnings"] == [warning]
    assert "snapshot_sha256" not in verdict
    public.legacy_match = lambda plan, expect: {"result": "match", "fortios_object_uuid": "CANARY-SECRET-236"}
    verdict = engine.verify(plan, public.encode(), "after")
    assert verdict["legacy"] == "unreadable" and verdict["result"] == "mismatch" and leaks(json.dumps(verdict)) == []
    with pytest.raises(TypeError):
        engine.verify(plan, (HEADER + SNMP).encode(), "after", legacy=True)
    reader = RawReader(HEADER + SNMP)
    assert exec_fortios.legacy_match(reader, plan, "before") == {"result": "match"}
    assert engine.verify(plan, _live(reader), "before")["result"] == "match"


# --- finding 7: controlled refusal of invalid plan forms -------------------------------------------------------------

def test_a_partial_schema_plan_with_both_marks_is_refused_without_a_key_error():
    with pytest.raises(Rejected) as caught:
        schema_runtime.read_plan({"format": schema_runtime.FORMAT, "snapshot_input": "redacted-v1",
                                  "secret_digest": None})
    assert not isinstance(caught.value, KeyError)


def test_an_unmarked_profile_plan_of_1_0_14_requires_a_new_preview(monkeypatch):
    plan = _legacy_plan(SNMP, monkeypatch)
    newer = _signed(dict(plan), admin_version="1.0.14")
    with pytest.raises(Rejected, match="new preview") as caught:
        engine.verify(newer, (HEADER + SNMP).encode(), "before", offline=True)
    assert caught.value.reason_codes == ["redaction_version_changed"]
    assert not engine.legacy_fortios(newer)


def test_a_batch_whose_steps_name_another_input_form_is_unreadable():
    snapshot = _snapshot()
    from conftest import request_bytes
    from netops_admin.request import parse_request

    batch = parse_request(request_bytes(table="batch", op="update", key="batch", changes=[
        {"table": "firewall address", "op": "create", "key": "batch-a", "changes": {"subnet": "192.0.2.40/32"}},
        {"table": "firewall address", "op": "create", "key": "batch-b", "changes": {"subnet": "192.0.2.41/32"}}]))
    plan, _text = engine.build_batch("fortios", snapshot, batch, device="lab")
    step = {name: value for name, value in plan["batch_steps"][0].items()
            if name not in ("snapshot_input", "secret_digest")}
    step["admin_version"] = "1.0.13"
    step["plan_sha256"] = engine.plan_digest(step)
    changed = _signed(dict(plan, batch_steps=[step, *plan["batch_steps"][1:]]))
    with pytest.raises(StateUnreadable):
        engine._read_plan(changed)


# --- finding 8: the audit contract for a batch ---------------------------------------------------------------------

def test_a_batch_with_canaries_on_the_device_is_audited_raw_and_leaks_none(tmp_path, monkeypatch):
    from conftest import request_bytes
    from netops_admin import audit_gate
    from netops_admin.request import parse_request
    from test_af2_fortios_redaction import _everything

    device = RedactingFortiOS()
    runtime = _keyed_runtime(tmp_path, device)
    seen = []
    baseline = audit_gate.baseline

    def recording(platform, text, *args, **kwargs):
        seen.append(bool(leaks(text)))
        return baseline(platform, text, *args, **kwargs)

    monkeypatch.setattr(audit_gate, "baseline", recording)
    batch = parse_request(request_bytes(table="batch", op="update", key="batch", changes=[
        {"table": "firewall address", "op": "create", "key": "batch-a", "changes": {"subnet": "192.0.2.40/32"}},
        {"table": "firewall address", "op": "create", "key": "batch-b", "changes": {"subnet": "192.0.2.41/32"}}]))
    record = approved_apply(runtime, "lab", batch)
    assert record["result"] == "confirmed", record
    assert seen and all(seen)
    assert leaks(_everything(tmp_path, record)) == []


# --- finding 9: one placeholder, and the file verification says what it compared ---------------------------------------

def test_a_change_between_plain_and_enc_keeps_the_public_text():
    template = 'config user local\n    edit "u"\n        set passwd %s\n    next\nend\n'
    plain = fortios_redact.redact(template % '"CANARY-SECRET-237"', KEY)
    enc = fortios_redact.redact(template % "ENC CANARY-SECRET-237", KEY)
    assert str(plain[0]) == str(enc[0]) and plain[0].secret_digest != enc[0].secret_digest
    assert plain[1] != enc[1]


def test_schema_verify_says_that_it_compared_no_secret():
    from test_schema_plan import TEXT, fixture, op

    library, policy = fixture()
    plan = schema_plan.build(library, policy, TEXT, [op()])
    assert schema_plan.verify(library, plan, TEXT, "before")["secrets"] == "not-compared"


# --- the positive controls of the review ---------------------------------------------------------------------------

def test_an_snmp_canary_change_keeps_the_public_hash_and_changes_both_plan_digests():
    plan = engine.build_plan("fortios", _snapshot(), _request())
    changed = engine.build_plan("fortios", _snapshot(canary_text().replace("CANARY-SECRET-05", "CANARY-SECRET-238")),
                                _request())
    assert changed["snapshot_sha256"] == plan["snapshot_sha256"]
    assert changed["secret_digest"] != plan["secret_digest"] and changed["plan_sha256"] != plan["plan_sha256"]
    assert hashlib.sha256(bytes(_snapshot())).hexdigest() == plan["snapshot_sha256"]
    assert re.fullmatch(r"[0-9a-f]{64}", plan["secret_digest"])
