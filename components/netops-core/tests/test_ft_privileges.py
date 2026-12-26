"""Synthetic public inputs and pinned Admin outputs for Fortinet account and object checks."""
import json
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

import ft_redact_service
from netops_core.api import ANSWER_UNREADABLE, Rejected, SNAPSHOT_INCOMPLETE, SnapshotRejected
from netops_core.plugins.ft.adapter import secret_object as objects
from netops_core.plugins.ft.disclosure.fortios_redact import Public, public_text
from netops_core.plugins.ft.plan import fortios_secrets, privileges as checks

PINS = json.loads((Path(__file__).with_name("fixtures") / "ft_privileges.json").read_text(encoding="utf-8"))


def result(fn, *args, **kwargs):
    try:
        value = fn(*args, **kwargs)
    except Rejected as exc:
        return {"reasons": exc.reasons, "codes": exc.reason_codes}
    return list(value) if isinstance(value, tuple) else value


@pytest.mark.parametrize("name,fields,rights,firmware,row,commands,expected", PINS["cases"])
def test_profile(name, fields, rights, firmware, row, commands, expected):
    login = "example"
    assert checks._admin_command(login) == commands[0]
    if name.startswith("fortios"):
        profile = result(checks._fortios_profile, fields, login)
        if isinstance(profile, dict):
            assert profile == expected
            return
        if name == "fortios_write":
            actual = result(checks.fortios_write, login, profile, firmware, row)
        elif name == "fortios_oneshot_write":
            assert checks.oneshot_command(profile) == (commands[1] if len(commands) > 1 else None)
            actual = result(checks.fortios_oneshot_write, profile, rights)
        else:
            if len(commands) > 1:
                assert checks._profile_command(profile) == commands[1]
            actual = result(checks.fortios_check, login, profile, rights, row)
    elif name == "fortiadc_write":
        actual = result(checks.fortiadc_write, login, fields)
    else:
        if len(commands) > 1:
            assert checks._profile_command(fields["access-profile"]) == commands[1]
        actual = result(checks.fortiadc_check, login, fields, rights, row)
    assert actual == expected


def test_admin():
    assert checks._shown("  permission denied  ", configuration=ft_redact_service) == PINS["shown"]
    plan = PINS["admin"]
    before = tuple(PINS["before"])
    assert checks.audit_tolerance(plan)(before, before[:2], {"admin": "example", "unrestricted": "ipv4"}) == PINS["tolerance"]
    assert checks.audit_tolerance(PINS["plan"]) is None
    device = NS(host_key_fingerprint="one")
    assert result(checks.require_device, device, dict(plan, host_key_fingerprint="two")) == PINS["pin"]


@pytest.mark.parametrize("status,text,command,expected", PINS["targets"])
def test_read(status, text, command, expected):
    plan = PINS["plan"]
    assert objects.target_command(plan) == command
    assert result(objects.read_target, status, text, plan, missing=text == "entry is not found in table",
                  balanced=True, requests=None) == expected


def test_objects():
    plan = PINS["plan"]
    assert list(objects.derived(plan["table"])) == PINS["derived"]
    transition = dict(plan, predicted={"after": {"security": "wpa3-sae-transition"}})
    assert list(objects._secret_names(transition)) == PINS["names"]
    assert result(objects.matching_community_tag, Public(""), Public(""), "1") == PINS["tag"]
    public = Public("")
    public._community_tags = {"1": b"synthetic"}
    assert objects.matching_community_tag(public, public, "1") == PINS["matched"]


def test_observation_and_removal():
    plan = PINS["plan"]
    profile = NS(platform="fortios", table=plan["table"], attributes={}, fixed={}, volatile=(),
                 rollback_evidence=PINS["removal"]["rollback_evidence"])
    host = NS(request=None, profiles=NS(find_profile=lambda *args: profile))
    refs = objects.Observation(Public(PINS["ref_text"]), plan, host=host)
    assert refs.references() == PINS["references"]
    observed = objects.Observation(Public(PINS["snapshot"]), plan, host=host)
    assert list(observed.state()) == PINS["state"]
    assert observed.rest() == PINS["rest"]
    identity, inputs = observed.secret_identity()
    assert inputs is None
    marks = observed.secret_marks("wireless-controller vap/=demo")
    document = objects.remove_plan(observed, {"identity": {}, "change_id": "example"}, plan,
                                   "request", "reason", "undo", expected_mark="enc", rule=None,
                                   in_use_code="fortios_derived_object_in_use", secret_identity=identity,
                                   marks=marks, rest_secrets=observed.rest_secrets({}))
    assert document == PINS["removal"]


def test_a_snapshot_without_the_section_is_refused_as_incomplete():
    # FortiOS always shows this section. The missing section of a table that may be empty reads as no object instead.
    plan = dict(PINS["plan"], table="system interface")
    host = NS(request=None, profiles=NS(find_profile=lambda *args: NS()))
    text = PINS["snapshot"].split("\n", 1)[0] + "\nconfig system global\nend\n"
    with pytest.raises(SnapshotRejected, match="snapshot holds no system interface section") as caught:
        objects.Observation(Public(text), plan, host=host)
    assert caught.value.category == SNAPSHOT_INCOMPLETE
    assert caught.value.reason_codes == [ANSWER_UNREADABLE]


def test_admin_mismatch():
    text, plan = PINS["admin_text"], PINS["admin"]
    assert result(checks.bind_plan, text, NS(), plan, None) == PINS["binding"]
    assert result(checks.verify_fresh, text, plan, "before") == PINS["fresh"]


def test_target_state():
    profile = NS(platform="fortios", table="wireless-controller vap", attributes={}, volatile=(), fixed={})
    host = NS(profiles=NS(find_profile=lambda *args: profile))
    plan = PINS["plan"]
    text = PINS["targets"][0][1]
    attributes, answer = objects.read_target(0, text, plan, missing=False, balanced=True, requests=None)
    checked = objects._check_read(attributes, answer, plan, "wireless-controller vap/=demo",
                                  host=host, collect_unsupported=True)
    assert list(checked) == PINS["checked"]
    identity, inputs = objects._target_now(attributes, answer, plan)
    assert inputs is None
    assert [attributes, identity] == PINS["target"][:2]


def test_truncated_quoted_target_is_unreadable():
    text = PINS["targets"][0][1] + '\nset comment "unfinished'
    with pytest.raises(Rejected) as caught:
        objects.read_target(0, text, PINS["plan"], missing=False, balanced=True, requests=None)
    assert caught.value.reason_codes == [objects.TARGET_UNREADABLE]


def test_bundle_refuses_public_prediction_with_private_value():
    marker = "PRIVATE_INPUT_CANARY"
    bundle = fortios_secrets.SecretBundle({}, {"entry": marker}, profiles=NS())
    plan = {"commands": [], "inverse": [], "predicted": {"after": {"comment": marker}}}
    with pytest.raises(objects.VaultValueInPlan) as caught:
        objects._checked_bundle(bundle, plan)
    assert marker not in str(caught.value)
    assert caught.value.reason_codes == [PINS["tagged"]["unusable"]]


def test_tagged_snapshot_and_target():
    expected = PINS["tagged"]
    path = "wireless-controller vap/=demo"
    plan = dict(PINS["plan"], predicted={"after": {"security": "wpa2-only-personal"}})
    text = PINS["snapshot"].replace("next", "set passphrase ENC synthetic\nnext")
    public = public_text(text, b"x" * 32, configuration=ft_redact_service)
    host = NS(request=None, profiles=NS(find_profile=lambda *args: NS()))
    observed = objects.Observation(public, plan, host=host)
    assert observed.secret_marks(path) == expected["marks"]
    assert observed.rest_secrets({}) == expected["rest"]
    target = public_text(text.split("\n", 1)[1], b"x" * 32, configuration=ft_redact_service)
    attrs, answer = objects.read_target(0, target, plan, missing=False, balanced=True, requests=None)
    for identity, inputs in (observed.secret_identity(), objects._target_now(attrs, answer, plan)):
        assert identity is None
        tags, names, known = inputs
        assert set(tags) == {(path, "passphrase")}
        assert tags == public._tags
        assert list(names) == expected["names"]
        assert list(known) == expected["known"]
    host.engine = NS(observed_state=lambda request, values: (request["key"], sorted(values)))
    assert objects._check_read(attrs, answer, plan, path, host=host) == (
        ("demo", ["passphrase"]), expected["marks"], [])
    marks = expected["marks"]
    assert objects.unverified_marks(plan, observed, marks, marks, answer, "enc", None) == []
    assert objects.unverified_marks(plan, observed, marks, {}, answer, "enc", None) == ["passphrase"]


def test_distinct_community_reads():
    first, second = Public(""), Public("")
    first._community_tags = {"1": b"first"}
    second._community_tags = {"1": b"second"}
    assert result(objects.matching_community_tag, first, second, "1") == PINS["tag"]
    plan = {"table": objects.COMMUNITY, "key": "1", "secret_tags": {"name": b"first"}}
    assert objects._tag_inputs(first, {}, objects.COMMUNITY, "1", ("name",)) == (b"first", None)
    for answer, expected in ((first, []), (second, ["name"])):
        assert objects.unverified_marks(plan, NS(secret_names=("name",)), {"name": "plain"},
                                        {"name": "plain"}, answer, "plain", b"first") == expected


def test_remove_checks_identity_marks_activity_references_and_scope():
    pins = PINS["tagged"]
    plan = PINS["plan"]
    profile = NS(platform="fortios", table=plan["table"], attributes={}, fixed={}, volatile=(),
                 rollback_evidence=PINS["removal"]["rollback_evidence"])
    host = NS(request=None, profiles=NS(find_profile=lambda *args: profile))
    observed = objects.Observation(Public(PINS["snapshot"]), plan, host=host)
    original = {"identity": {"secret": "bound"}, "change_id": "example"}

    def remove(read=observed, identity="bound", marks=None, rule=None):
        return objects.remove_plan(read, original, dict(plan, vdom="blue"), "request", "reason", "undo",
                                   expected_mark="enc", rule=rule, in_use_code="fortios_derived_object_in_use",
                                   secret_identity=identity, marks=marks or {}, rest_secrets=None)

    assert remove()["commands"] == pins["commands"]
    references = objects.Observation(Public(PINS["ref_text"]), plan, host=host)
    for options, code in (({"identity": "different"}, "changed"), ({"marks": pins["marks"]}, "changed"),
                          ({"read": references}, "in_use")):
        with pytest.raises(Rejected) as caught:
            remove(**options)
        assert caught.value.reason_codes == [pins[code]]
    profile.attributes["status"] = NS(type="enum", default="enable")
    with pytest.raises(Rejected) as caught:
        remove(rule=("status", "enable"))
    assert caught.value.reason_codes == [pins["active"]]


def test_update_and_removal_identity():
    plan = dict(PINS["plan"], op="update", predicted={"before": {}})
    assert objects.tracks_update({"result": "confirmed", "plan": plan})
    assert not objects.tracks_update({"result": "failed", "plan": plan})
    original = {"identity": {"secret": "bound"}}
    assert objects.removal_matches(plan, original, {}, {}, "bound", {})
    assert not objects.removal_matches(plan, original, {}, {}, "bound", None)
    assert not objects.removal_matches(plan, original, {}, {}, "different", {})
    attribute = NS(type="secret-ref", writes="passphrase")
    assert objects.bundle_references(NS(attributes={"ref": attribute}), {"passphrase": "entry"}) == {
        "passphrase": ("entry", attribute)}


def test_current_admin_slots_match():
    trust = PINS["tagged"]["trust"]
    device = NS(accounts={}, rescue_admin={"name": "rescue"}, host_key_fingerprint="pin")
    plan = dict(PINS["admin"], key="other", predicted={"before": {}, "after": {}})
    _, fields, names = checks.bind_plan(PINS["admin_text"], device, plan, NS(trust=trust, accounts="accounts"))
    assert fields == dict(accounts_fp="accounts", trust_before=trust, trust_after=trust, host_key_fingerprint="pin")
    assert names == ["other"]
    checks.verify_fresh(PINS["admin_text"], plan, "before")
