"""Synthetic profile inputs for the common contract, independent of adapter tables."""
import json
from dataclasses import replace

import pytest

from netops_core.profile_request import ProfileBatch, canonical_value, inverse_profile_changes, parse_request
from netops_core.profile_support import LiveBuilds, profile_operation
from netops_core.profiles import ProfileError, ProfileRules, parse_profile, secret_value_valid


def document():
    return dict(platform="linux", table="example", versions=["1"], ops=["update"],
                key_pattern="^.+$", protected_keys=[], fixed={}, volatile=[], reserved_values={},
                attributes={"count": dict(type="integer", minimum=1, maximum=3, update=True,
                                          required_on_create=False, unset=False, referenced_update=False)},
                inverse_identity_changes={}, rollback_evidence="status", measured=True,
                measured_evidence=[dict(platform="Example", version="1", date="2024-02-29",
                                        operations=["apply", "undo"])])


@pytest.mark.parametrize("change", [
    {"date": "2023-02-29"}, {"version": "2"}, {"operations": ["undo"]},
    {"operations": ["apply", "apply"]}, {"lab": True}, {"neighbor_class": "downstream_switch"},
])
def test_bad_evidence(change):
    data = document()
    data["measured_evidence"][0].update(change)
    with pytest.raises(ProfileError, match="measured_evidence"):
        parse_profile(data, ProfileRules())


def test_build_and_provenance():
    data = document()
    data["measured_evidence"][0].update(version="1-extra", lab=True, date="2024-02",
                                        change_id="a"*32, plan_sha256="b"*64, device="example")
    rules = ProfileRules(build_version=lambda version: version.removesuffix("-extra"))
    record, = parse_profile(data, rules).measured_evidence
    assert (record.version, record.profile_version, record.lab) == ("1-extra", "1", True)
    data["measured_evidence"][0]["plan_sha256"] = "short"
    with pytest.raises(ProfileError, match="invalid lab plan_sha256"):
        parse_profile(data, rules)


def test_attributes_and_inverse():
    data = document()
    attr = parse_profile(data, ProfileRules()).attributes["count"]
    assert canonical_value(attr, "003", reject=ValueError) == "3"
    for value in (True, 4):
        with pytest.raises(ValueError):
            canonical_value(attr, value, reject=ValueError)
    assert inverse_profile_changes("update", {"a": "x", "b": "y"}, {"a": "x", "c": "z"}) == (
        "update", {"b": "y", "c": None})
    data["fixed"]["count"] = "3"
    with pytest.raises(ProfileError, match="listed twice"):
        parse_profile(data, ProfileRules())


def test_vault_rules_are_explicit():
    data = document()
    data["attributes"] = {"value-ref": dict(type="secret-ref", writes="value", alphabet="letters",
                                          length=[2, 4], update=False, required_on_create=True,
                                          unset=False, referenced_update=False)}
    rules = ProfileRules(alphabets={"letters": str.isalpha})
    with pytest.raises(ProfileError, match="vault-backed"):
        parse_profile(data, rules)
    rules = replace(rules, vault_backed=True)
    attr = parse_profile(data, rules).attributes["value-ref"]
    assert secret_value_valid(attr, "abc", rules)
    assert not secret_value_valid(attr, "a1", rules)
    assert not secret_value_valid(attr, "a", rules)


def test_operation_and_table_builds_do_not_leak():
    profile = parse_profile(document(), ProfileRules())
    key = profile.platform, profile.table
    builds = LiveBuilds({key: ("1", "2")}, {(*key, "update"): (("M", "3"),)})

    def operation(version, model="M"):
        return profile_operation(profile, version, "update", builds=builds, name="Example",
                                 match_model=True, model=model)

    assert operation("2").support()["tested_versions"] == ["1", "2"]
    assert operation("2").support(unmeasured_operation=True)["tested_versions"] == []
    result = operation("3").support(unmeasured_operation=True)
    assert result["status"] == "tested" and result["model"] is None
    assert operation("3", "N").support(unmeasured_operation=True)["status"] == "untested"
    assert operation("3").support(unmeasured_change=True, unmeasured_operation=True)["status"] == "untested"
    profile = replace(profile, measured=False, measured_evidence=(), versions=("4",))
    assert operation("4").support()["tested_versions"] == []
    assert operation("2").support()["status"] == "tested"
    assert operation(123).support()["status"] == "unknown"


def test_batch_validates_children_and_binds_order():
    def parse(steps):
        raw = json.dumps(dict(table="batch", op="update", key="batch", changes=steps,
                              reason="edit", user_request="edit", request_id="example1")).encode()
        return parse_request(raw, loads=lambda payload, label: json.loads(payload),
                             parse_operations=pytest.fail, reject=ValueError)

    first = dict(table="example", op="update", key="a", changes={"count": 2})
    second = dict(first, key="b")
    batch = parse([first, second])
    assert isinstance(batch, ProfileBatch)
    assert batch.fingerprint() != parse([second, first]).fingerprint()
    assert batch.fingerprint() == parse([first, second]).fingerprint()
    with pytest.raises(ValueError, match="endpoint_impact"):
        parse([first, dict(second, endpoint_impact="a")])
    with pytest.raises(ValueError, match="attribute count"):
        parse([first, dict(second, changes={"count": True})])
