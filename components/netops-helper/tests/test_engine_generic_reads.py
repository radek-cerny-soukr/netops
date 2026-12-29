"""Native readers must work with a host that has no Fortinet operations."""
import asyncio
from dataclasses import replace
from threading import Event
import time

import pytest

from netops_core import config_compare, registry
from netops_core.api import Family
from netops_helper import engine, plugin_host, sanitize, sources
import test_config_diff_ios_family as family
from test_config_diff_ios_family import env as family_env  # noqa: F401
import test_config_junos_junos_config as junos
from test_config_cisco_ios_public import _engine_auth, _read, env  # noqa: F401


@pytest.fixture(autouse=True)
def clear_rules_after_registry_change():
    yield
    engine._diff_platforms.cache_clear()
    engine._audit_rules.cache_clear()
    sanitize._forti_rule.cache_clear()


def without_fortinet(monkeypatch):
    plugins = tuple(plugin for plugin in plugin_host.registry().plugins if plugin.id != Family.FORTINET)
    monkeypatch.setitem(vars(registry), "PLUGINS", plugins)
    view = plugin_host.registry.__wrapped__()
    assert "fortios" not in view.systems and "cisco_ios" in view.systems
    monkeypatch.setattr(plugin_host, "registry", lambda: view)
    engine._diff_platforms.cache_clear()
    # The audit rules are built on the first audited read; a rule set cached by an earlier test with the Fortinet
    # plugin must not hide a failure of this host.
    engine._audit_rules.cache_clear()
    sanitize._forti_rule.cache_clear()


def test_audit_fields_of_other_family_without_fortinet(monkeypatch):
    without_fortinet(monkeypatch)
    arguments = dict(platform="cisco_ios", query="version", recipe="ping", address="2001:db8::1")
    fields = engine._audit_fields(arguments, {}, "cisco_ios")
    assert fields["platform"] == "cisco_ios" and fields["query"] == "version"
    assert "destination_address" not in fields


def test_ios_stat(env, monkeypatch):
    auth = replace(_engine_auth(env), sftp_roots=("/safe",))
    without_fortinet(monkeypatch)

    def stat(address, port, login, credential, known_hosts_line, path, **options):
        assert address == auth.host and path == "/safe/item" and options["roots"] == auth.sftp_roots
        return engine.core_sftp.Entry("file", 0o600, 42, None, "item", None, "", "", "")

    monkeypatch.setattr(engine.core_sftp, "stat", stat)
    result = asyncio.run(engine.sftp_stat(auth, "/safe/item"))
    assert result["ok"] and result["size"] == 42


def test_ios_pin(env, monkeypatch):
    auth = replace(_engine_auth(env), fortios_rest_certificate_sha256="b" * 64)
    without_fortinet(monkeypatch)
    assert engine._pin_match(auth, "b" * 64, 443, auth.host) is True
    assert engine._pin_match(auth, "a" * 64, 443, auth.host) is False
    assert engine._pin_match(auth, "b" * 64, 444, auth.host) is None


def test_ios_planned_ssh(env, monkeypatch):
    env["wire"].version += "\ntest-secret-value\n"
    auth = replace(_engine_auth(env), output_secrets=("test-secret-value",))
    without_fortinet(monkeypatch)
    spec = dict(id="identity", tool="ssh_read", cost=1, sources=[sources.source("cisco_ios", "version")],
                arguments=dict(platform="cisco_ios", query="version"))
    result = engine.read_planned_step(auth, spec, Event(), time.monotonic() + 10)
    assert result["ok"] and result["status"] == "ok" and result["commands"] == 1
    assert env["wire"].commands() == ["show version"]
    assert "test-secret-value" not in result["text"]


def test_ios_config_diff(env, monkeypatch):
    auth = _engine_auth(env)
    auth = replace(auth, read_inventory={**auth.read_inventory, "config_access": ("read", "compare")})
    without_fortinet(monkeypatch)
    first = _read(auth)["snapshot_id"]
    env["wire"].config = env["wire"].config.replace(b"hostname lab-r1", b"hostname lab-r2")
    second = _read(auth)["snapshot_id"]
    with pytest.raises(engine.SnapshotIncomparable) as caught:
        engine.config_diff(replace(auth, login="different"), "cisco_ios", first, second)
    assert caught.value.code == "config_snapshot_incomparable" and not caught.value.restartable
    diff = engine.config_diff(auth, "cisco_ios", first, second)
    assert not diff["identical"] and "+hostname lab-r2" in diff["untrusted_device_output"]


def test_ios_approved_baseline_after_eviction(env, monkeypatch, tmp_path):
    from netops_helper import configuration

    monkeypatch.setenv("NETOPS_CONFIG_BASELINE_DIR", str(tmp_path / "baseline"))
    auth = _engine_auth(env)
    auth = replace(auth, read_inventory={**auth.read_inventory, "config_access": ("read", "compare")})
    without_fortinet(monkeypatch)
    assert engine._DIFF_PLATFORMS["cisco_ios"] == "cisco_ios" and "fortios" not in engine._DIFF_PLATFORMS
    first = _read(auth)
    approved = _read(auth, snapshot_id=first["snapshot_id"], approve_baseline=True,
                     content_sha256=first["content_sha256"])
    assert approved["baseline_approved"]
    configuration.discard_snapshot(first["snapshot_id"])
    env["wire"].config = env["wire"].config.replace(b"hostname lab-r1", b"hostname lab-r2")
    other = _read(auth)["snapshot_id"]
    diff = engine.config_diff(auth, "cisco_ios", "baseline", other)
    assert not diff["identical"] and "+hostname lab-r2" in diff["untrusted_device_output"]
    with pytest.raises(ValueError, match="not found or expired"):
        engine.config_diff(auth, "cisco_ios", "cfg_" + "0" * 32, other)


@pytest.fixture
def junos_spec(monkeypatch):
    monkeypatch.setitem(family.SPECS, "juniper_junos", {
        "enrolled": "juniper_junos", "queries": ["version"], "command": junos.adapter.COMMAND,
        "identity": {"show version": junos.VERSION, "show version | no-more": junos.VERSION,
                     junos.adapter.VISIBILITY_COMMAND: "Count: 0 lines\n"},
        "config": junos.CONFIG, "b_secret": junos.B_SECRET,
    })


@pytest.mark.parametrize("registered", (False, True))
@pytest.mark.parametrize("family_env", ("cisco_ios", "exos", "juniper_junos"), indirect=True)
def test_retained_backup_and_drift_do_not_query_fortinet(junos_spec, family_env, monkeypatch, tmp_path, registered):
    from netops_helper import configuration
    from netops_helper.backup import backup, drift

    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(tmp_path / "history"))
    monkeypatch.delenv("NETOPS_HISTORY_DIR", raising=False)
    monkeypatch.delenv("NETOPS_HELPER_AUDIT_PATH", raising=False)
    platform = family_env["platform"]
    auth = family._engine_auth(family_env)
    if not registered:
        without_fortinet(monkeypatch)
    engine._diff_platforms.cache_clear()
    capability = plugin_host.capability

    def checked(name, *args, **kwargs):
        assert name != "config_read.DIFF_PLATFORMS"
        return capability(name, *args, **kwargs)

    monkeypatch.setattr(plugin_host, "capability", checked)
    arguments = {"platform": platform}
    saved = engine.config_backup(auth, arguments, backup.capture, Event(), time.monotonic() + 10)
    assert saved["history_retained"] and saved["snapshot_id"] not in configuration._SNAPSHOTS
    if platform == "cisco_ios":
        wire = family_env["wire"]
        wire.config = wire.config.replace("hostname lab-r1", "hostname lab-r2")
    current = engine.config_read(auth, platform, "all", True)
    diff = engine.config_diff(auth, platform, saved["snapshot_id"], current["snapshot_id"])
    if platform == "cisco_ios":
        assert not diff["identical"] and "+hostname lab-r2" in diff["untrusted_device_output"]
    else:
        assert diff["identical"]
    other = engine.config_backup(auth, arguments, backup.capture, Event(), time.monotonic() + 10)
    assert other["history_retained"]
    result = drift.compare(auth, arguments)
    assert result["ok"] and result["platform"] == platform
    assert (result["base_snapshot"], result["other_snapshot"]) == (saved["snapshot_id"], other["snapshot_id"])


def test_ios_store_checks_empty_hidden_records_in_core(env, monkeypatch):
    seen = []
    check = config_compare.check_store

    def observe(hidden, *args, **kwargs):
        seen.append(len(hidden))
        return check(hidden, *args, **kwargs)

    monkeypatch.setattr(config_compare, "check_store", observe)
    _read(_engine_auth(env))
    assert seen == [0]
