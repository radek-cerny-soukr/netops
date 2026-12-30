"""Public Admin results and query order with synthetic account, object and journal data."""
from types import SimpleNamespace

import pytest

from netops_admin import privileges, secret_object
from netops_admin.errors import ANSWER_UNREADABLE, Rejected
from netops_admin.slots import SECRET_CREATE


def account(*answers):
    replies = iter(answers)
    calls = []

    def query(command, *, check):
        calls.append((check, command))
        return next(replies)

    return SimpleNamespace(credential=SimpleNamespace(login="writer"), check_credential=SimpleNamespace(login="reader"),
                           own_query=query, calls=calls)


def test_account_queries_select_their_own_fields_and_stop_at_the_right_profile():
    access = account('set access-profile ignored\r\nset accprofile "limited"',
                     'set accprofile "view"\nset is-system-admin yes', 'set sysgrp "read"',
                     'set access-profile "pool"\nset accprofile ignored',
                     'set access-profile "audit"', 'set unrelated enable\nset pool read\nset network none')
    assert privileges.fortios_write(access, None) == ("ok", "access profile limited")
    assert privileges.fortios_check(access) == ("ok", "access profile view: read only")
    assert privileges.fortiadc_write(access) == ("ok", "access profile pool")
    assert privileges.fortiadc_check(access) == ("ok", "access profile audit: read only")
    assert access.calls == [
        (False, 'show system admin "writer"'),
        (True, 'show system admin "reader"'), (True, 'show system accprofile "view"'),
        (False, 'show system admin "writer"'),
        (True, 'show system admin "reader"'), (True, 'show system accprofile "audit"'),
    ]


def test_filtered_fields_keep_their_first_position_and_last_value():
    access = account('set wifi "read"\nset ignored read-write\nset cli-config enable\nset wifi read-write')
    fields = privileges._read(access, "query", True, privileges.FORTIOS_FIELD)
    assert list(fields.items()) == [("wifi", "read-write"), ("cli-config", "enable")]


@pytest.mark.parametrize("profile", ["super_admin", "prof_admin", "enroll"])
def test_oneshot_reads_the_full_profile_except_for_super_admin(profile):
    access = account(f'set accprofile "{profile}"', 'set wifi read-write\nset cli-config enable\nset cli-exec enable')
    assert privileges.fortios_oneshot_write(access) is None
    expected = [(False, 'show system admin "writer"')]
    if profile != "super_admin":
        expected.append((False, f'show full-configuration system accprofile "{profile}"'))
    assert access.calls == expected


@pytest.mark.parametrize("answer,code,detail", [
    ("entry not found in datasource", "object_missing",
     "entry not found in datasource (a wildcard, RADIUS or TACACS+ login has no local entry to verify)"),
    ("Permission denied (api-key CANARY)\r\nCommand fail. Return code -61", "account_rights_unreadable",
     "Permission denied (api-key <redacted-secret>) | Command fail. Return code -61"),
])
def test_account_refusal_keeps_only_the_public_diagnosis(answer, code, detail):
    access = account(answer)
    with pytest.raises(Rejected) as caught:
        privileges.fortios_check(access)
    assert access.calls == [(True, 'show system admin "reader"')]
    assert caught.value.reason_codes == [code]
    assert caught.value.reasons == ['the device refused show system admin "reader": ' + detail]
    assert caught.value.reason_details == []


def test_unverifiable_remote_account_is_distinct_from_insufficient_rights():
    access = account("set remote-auth enable", "set accprofile enroll", "set wifi read")
    with pytest.raises(Rejected) as missing:
        privileges.fortios_check(access)
    assert missing.value.reason_codes == [ANSWER_UNREADABLE]
    with pytest.raises(Rejected) as denied:
        privileges.fortios_oneshot_write(access)
    assert denied.value.reason_codes == ["fortiswitch_write_permission_required"]


VAP = {"table": "wireless-controller vap", "key": "demo"}
MISSING = "entry is not found in table\nCommand fail. Return code -3"
HOST = "config system snmp community\nedit 7\nconfig hosts\nedit 2\nset host-type query\nnext\nend\nnext\nend\n"


def test_nested_host_list_has_a_complete_outer_edit_and_preserves_field_order():
    calls = []
    attrs, answer = secret_object.read_target(lambda cmd: calls.append(cmd) or (0, HOST),
                                               {"table": secret_object.COMMUNITY, "key": "7"})
    assert calls == ["show system snmp community 7"]
    assert answer == HOST
    assert list(attrs.items()) == [("query-v1-status", "enable"), ("trap-v1-status", "enable"), ("hosts", "2=query")]


@pytest.mark.parametrize("status,text", [
    (0, HOST.replace("next\nend\n", "", 1)), (0, HOST.replace("next\n", "", 1)),
    (0, HOST.replace("end\n", "", 1)), (0, HOST[:-4]), (1, HOST), (2, MISSING), (1, MISSING + "\nCANARY"),
])
def test_ambiguous_absence_or_unbalanced_edits_never_include_input_in_the_error(status, text):
    with pytest.raises(Rejected) as caught:
        secret_object.read_target(lambda cmd: (status, text), {"table": secret_object.COMMUNITY, "key": "7"})
    assert caught.value.reason_codes == ["secret_target_read_unreadable"]
    assert caught.value.reasons == ["the targeted FortiOS read did not return a complete object or a confirmed absence"]


@pytest.mark.parametrize("status", [0, 1])
def test_missing_target_still_requires_the_derived_interface_read(status):
    calls = []
    replies = iter([(status, MISSING), (0, 'config system interface\nedit "demo"\nset type vap-switch\nnext\nend')])

    def query(command):
        calls.append(command)
        return next(replies)

    assert secret_object._target_now(SimpleNamespace(query_status=query), VAP) == (None, None, {"type": "vap-switch"})
    assert calls == ['show wireless-controller vap "demo"', 'show system interface "demo"']


def test_journal_lookup_and_update_separate_the_same_key_in_two_vdoms(monkeypatch):
    plan = dict(VAP, device="fixture", platform="fortios", op="update", vdom="blue", predicted={"after": {}})
    records = {}
    for domain, stamp in (("blue", 100), ("green", 200)):
        records[domain] = dict(kind=SECRET_CREATE, device="fixture", change_id=domain, result="confirmed",
                               finished_at_epoch=stamp, identity={}, plan=dict(VAP, vdom=domain, secret_refs={"ref": domain}))
    store = SimpleNamespace(records=records.values, update=lambda key, change: change(records[key]))
    runtime = SimpleNamespace(store=store)
    reads = []
    monkeypatch.setattr(secret_object, "_checked_bundle", lambda access, current, refs: reads.append(refs))
    secret_object.check_update(runtime, None, plan)
    secret_object.note_update(runtime, dict(plan=plan, device="fixture", result="confirmed", change_id="update"))
    assert reads == [{"ref": "blue"}]
    assert records["blue"]["identity"] == {"versions": [{"change_id": "update", "state": {}}]}
    assert records["green"]["identity"] == {}
