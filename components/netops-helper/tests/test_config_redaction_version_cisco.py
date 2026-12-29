"""Redaction version 2 of the IOS, IOS XE, NX-OS and EOS captures (docs/security/redaction-versions.md).

A saved backup or snapshot of redaction version 1 (the allowlist profile with opaque-line markers) is never
paged, compared or used as a drift base: config_read and config_diff refuse it with the fresh-capture advice
(``config_snapshot_redaction_changed``) and config_drift lists it as ``redaction_changed``.  The public
bridge, the store and the real anonymised running configurations of test_config_backup are used; only the
SSH transport is replaced.
"""
from __future__ import annotations

import json

import pytest

from netops_helper import configuration
import test_config_diff_ios_family as family
from test_config_diff_ios_family import env  # noqa: F401
from test_config_backup import (archive_paths, backup, call, capture_specs, drift, read,  # noqa: F401
                                restart, small_store)
from test_config_history_fortios import fortios_spec  # noqa: F401
from test_fortiadc_adc_health import adc_spec  # noqa: F401

PLATFORMS = ("cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos")


def _adapter(platform):
    import importlib
    package = "netops_core.plugins.ar.read" if platform == "arista_eos" else "netops_core.plugins.cs.read"
    return importlib.import_module(f"{package}.config_{platform}_adapter")


@pytest.mark.parametrize("platform", PLATFORMS)
def test_profiles_name_version_two_and_recognize_version_one(platform):
    adapter = _adapter(platform)
    assert adapter.PROFILE.startswith(platform + "-full-2:") and len(adapter.PREVIOUS_PROFILES) == 1
    assert adapter.PREVIOUS_PROFILES[0].startswith(platform + "-full-1:")
    assert "secret-classes-2" in adapter.POLICY_DESCRIPTOR[2]
    configuration._snapshot_profile(adapter.PROFILE, platform)
    with pytest.raises(configuration.HistoryRedactionChanged, match=r"\(config_snapshot_redaction_changed\)"):
        configuration._snapshot_profile(adapter.PREVIOUS_PROFILES[0], platform)
    # Another platform's old profile is still an invalid profile, not a version change.
    other = _adapter("cisco_nxos" if platform != "cisco_nxos" else "arista_eos")
    with pytest.raises(ValueError, match="invalid configuration profile"):
        configuration._snapshot_profile(other.PREVIOUS_PROFILES[0], platform)


@pytest.mark.parametrize("env", PLATFORMS, indirect=True)
def test_saved_backup_of_redaction_version_one_is_refused_with_fresh_capture_advice(env, archive_paths, monkeypatch):
    first = backup(env)
    second = backup(env)
    assert first["history_retained"] and second["history_retained"], (first, second)
    old_path = next(path for path in archive_paths[0].glob("*/*.json")
                    if json.loads(path.read_bytes())["snapshot_id"] == first["snapshot_id"])
    record = json.loads(old_path.read_bytes())
    assert record["profile"] == _adapter(env["platform"]).PROFILE
    record["profile"] = _adapter(env["platform"]).PREVIOUS_PROFILES[0]
    old_path.write_text(json.dumps(record))
    env["bridge"] = restart(monkeypatch)

    page = read(env, snapshot_id=first["snapshot_id"])
    assert page["isError"]
    assert page["structuredContent"]["error_code"] == "config_snapshot_redaction_changed"
    diff = call(env, "config_diff", base_snapshot=first["snapshot_id"], other_snapshot=second["snapshot_id"])
    assert diff["isError"] and diff["structuredContent"]["error_code"] == "config_snapshot_redaction_changed"
    assert "take a new config_read capture" in json.dumps(diff["structuredContent"])
    assert drift(env)["unreadable"] == [{"snapshot_id": first["snapshot_id"], "reason": "redaction_changed"}]
    # The record of version 2 stays readable.
    assert not read(env, snapshot_id=second["snapshot_id"])["isError"]
    family._assert_clean(diff, env["spec"]["b_secret"])
