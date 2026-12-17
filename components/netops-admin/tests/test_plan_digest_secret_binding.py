"""plan_sha256 of save plans and the secret_digest binding of plans that name their snapshot input.

The Ruckus redacted-v2 marker added in 1.0.18 must not change what plan_digest binds for other platforms:
the save plans of IOS, IOS XE, EOS and NX-OS keep the hash of the base 0a63685d5 (computed there with the
same literal plans and pinned below), and every non-Ruckus plan that carries ``snapshot_input`` still binds
``secret_digest``, so a secret that changes between preview and apply changes the plan_sha256.
"""
from __future__ import annotations

import pytest

from netops_admin import engine

DIFF = ["--- startup-config", "+++ running-config", "+ntp server 192.0.2.123", "+snmp-server community <REDACTED> RO"]


def _save_plan(platform, before, after):
    return {"device": "sw1", "platform": platform, "firmware": "fixture-1", "commands": ["write memory"],
            "inverse": [], "table": "startup-config", "key": "startup-config", "op": "save",
            "rest_sha256": "2" * 64, "snapshot_sha256": "2" * 64, "request_sha256": "3" * 64,
            "safeguard_id": None, "predicted": {"before": before, "after": after}}


def _ios_like(platform):
    before = {"startup_sha256": "0" * 64, "running_sha256": "1" * 64, "diff": DIFF, "snapshot_input": "redacted-v2"}
    after = {"startup_sha256": "1" * 64, "running_sha256": "1" * 64, "diff": [], "snapshot_input": "redacted-v2"}
    return _save_plan(platform, before, after)


def _diff_based(platform):
    before = {"diff_sha256": "4" * 64, "diff": DIFF, "snapshot_input": "redacted-v2"}
    after = {"diff_sha256": "5" * 64, "diff": [], "snapshot_input": "redacted-v2"}
    return dict(_save_plan(platform, before, after), commands=["copy running-config startup-config"])


SAVE_PLANS = {"ios": _ios_like("ios"), "iosxe": _ios_like("iosxe"),
              "eos": _diff_based("eos"), "nxos": _diff_based("nxos"),
              # plans that carry the form and the tags of their secrets at the top level
              "fortios+secret_digest": dict(_ios_like("fortios"), snapshot_input="redacted-v2", secret_digest="a" * 64),
              "ios+secret_digest": dict(_ios_like("ios"), snapshot_input="redacted-v2", secret_digest="a" * 64)}
# engine.plan_digest of SAVE_PLANS at 0a63685d5 (before the Ruckus snapshot_input change of plan_digest)
BASE_SHA256 = {
    "ios": "148bd4972c8ca78806417bc8de45793df9d54fe450eb5ea1a054a28b0bca91fd",
    "iosxe": "e5f1196f5f7621afdb0d11a2df6976d4304ab23c286b6811d232b168e38e9946",
    "eos": "9541008ed7699fd18dd619fb749375427389ce3241d47acb0d149395785ba952",
    "nxos": "0cd0ea96d3ccd814f04e59def5ba70e1d1dd802604b2a816ad69c6a5ffc8f1d0",
    "fortios+secret_digest": "bd988e2f787995305af8ed205b30f0780188197764ee2ce5cd38a344ef75508f",
    "ios+secret_digest": "0597531bb05e1bd7f88324ae2f6f72235a3acb82b25a7bd91a54cdd97a68514a",
}


@pytest.mark.parametrize("platform", sorted(SAVE_PLANS))
def test_save_plan_sha256_is_the_hash_of_the_base(platform):
    assert engine.plan_digest(SAVE_PLANS[platform]) == BASE_SHA256[platform]


@pytest.mark.parametrize("platform", ["fortios", "ios", "iosxe", "eos", "nxos", "exos", "junos", "fabric_engine"])
def test_secret_digest_stays_bound_outside_ruckus(platform):
    plan = dict(SAVE_PLANS.get(platform) or _ios_like(platform), snapshot_input="redacted-v2", secret_digest="a" * 64)
    digest = engine.plan_digest(plan)
    assert engine.plan_digest(dict(plan, secret_digest="b" * 64)) != digest
    assert engine.plan_digest(dict(plan, secret_digest=None)) != digest
    # as before 1.0.18, a missing secret_digest reads as None
    assert engine.plan_digest({key: value for key, value in plan.items() if key != "secret_digest"}) == (
        engine.plan_digest(dict(plan, secret_digest=None)))


def test_ruckus_plan_binds_its_form_but_carries_no_secret_tags():
    plan = dict(_ios_like("ruckus"), table="wlan", key="wlan1", op="update", ruckus_rest_bound=True,
                snapshot_input="redacted-v2")
    digest = engine.plan_digest(plan)
    assert engine.plan_digest({key: value for key, value in plan.items() if key != "snapshot_input"}) != digest
    assert engine.plan_digest(dict(plan, secret_digest="b" * 64)) == digest


def test_batch_digest_binds_the_input_form_and_tags():
    step = dict(_ios_like("ios"), plan_sha256="1" * 64)
    plan = dict(step, batch_steps=[step], snapshot_input="redacted-v2", secret_digest="a" * 64)
    digest = engine.plan_digest(plan)
    assert engine.plan_digest(dict(plan, snapshot_input="other")) != digest
    assert engine.plan_digest(dict(plan, secret_digest="b" * 64)) != digest
