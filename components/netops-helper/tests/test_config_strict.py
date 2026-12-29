"""config_read and config_backup in the strict disclosure mode.

Real captures of every configuration platform (the specs of test_config_backup: ExtremeXOS, IOS, IOS XE, NX-OS,
EOS, Junos, FortiOS, FortiADC; Ruckus Unleashed through its public fixture) go through the real root
``netops.worker.HelperBridge.call`` -> ``Proxy.request`` -> FastMCP ``server.config_read`` / ``config_backup`` ->
``engine`` -> the platform redactor, snapshot store and configuration archive; only the physical SSH exec backend
is replaced. The strict view is checked against the standard text with the Core subset check (provenance of every
output line and idempotence).
"""
import hashlib
import json
import sys
import time
import types
from unittest import mock
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path

import pytest

from netops_core import disclosure_strict, security_modes
from netops_core.disclosure_strict import markers
from netops_core.platforms import normalize as core_platform
from support.history_patch import patch_clock, patch_history_count, patch_utc_now  # noqa: F401
from netops_core.plugins.cs.read import config_cisco_projection
from netops_helper import config_visibility, configuration, disclosure
import test_config_diff_ios_family as family
from test_config_backup import CAPTURES, archive_paths, backup, call, capture_specs, restart, small_store  # noqa: F401
from test_config_backup import env  # noqa: F401
from test_config_fortios_policy_upgrade import assert_history_refused, install as install_1_0_17
from test_config_fortios_values_upgrade import install as install_1_0_18
from test_config_history_fortios import fortios_spec  # noqa: F401
from test_fortiadc_adc_health import adc_spec  # noqa: F401
from test_wireless_network_services_ruckus import (  # noqa: F401
    CAPTURE_OPTIONS, SYSINFO, fixture as ruckus_fixture, public_ruckus, unleashed,
)

ROOT = Path(__file__).resolve().parents[3]
PLATFORMS = [*CAPTURES, "fortios", "fortiadc", "juniper_junos_els"]
# The whole anonymized configuration of a FortiGate-60F 7.6.8: every field of it is in the public field tables, so
# its strict view is the standard text (as the 1.0.17 read of it had no marker). SYNTHETIC: the FortiOS 7.6.8 blocks
# of the Core port check for the rules the real captures do not reach (unlisted fields and sections, labels of a
# backup, scripts). The identity is the version record of the 60F (DERIVED: its two first lines).
FORTIGATE_60F = (ROOT / "tests/v1/fixtures/fortios_60f_7_6_8_show.conf").read_text()
FORTIGATE_SYNTHETIC = (ROOT / "components/netops-core/tests/fixtures/disclosure-strict/forti/synthetic-7.6.8.conf"
                       ).read_text()
FORTIGATE_60F_STATUS = "Version: FortiGate-60F v7.6.8,build3744,260929 (GA.M)\nVirtual domain configuration: disable\n"
# Fields added to every reply by the proxy and worker.
REPLY_FIELDS = {"device_output_trust"}
STRICT = disclosure.Input({"schema": security_modes.SCHEMA})  # no disclosure key: the default (strict)
STANDARD = disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "standard"})
LIMIT = 4096
# The record codec of the 1.0.19 Helper (fixtures/config_record_1_0_19/PROVENANCE.md).
CODEC_1_0_19 = ROOT / "components/netops-helper/tests/fixtures/config_record_1_0_19/record_codec.py"
CODEC_1_0_19_SHA256 = "ed7705fa69311aa30cac99df12c007198e763c9fdd3d8cee00821841c46e852e"


def _fortigate(env, monkeypatch, config):
    """The fortios spec with a FortiGate-60F configuration and identity."""
    assert env["platform"] == "fortios"
    env["wire"].config = config
    monkeypatch.setitem(env["spec"], "identity", {"show version": FORTIGATE_60F_STATUS,
                                                 "get system status": FORTIGATE_60F_STATUS})
    return env


@pytest.fixture
def fortigate(env, monkeypatch):
    return _fortigate(env, monkeypatch, FORTIGATE_SYNTHETIC)


def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _lines(text):
    return text.count("\n") + (bool(text) and not text.endswith("\n"))


def read(env, **arguments):
    options = {"section": "all", "include_all": True, "include_defaults": env["platform"] == "fortiadc",
               "redaction": "full", **arguments}
    return call(env, "config_read", **options)


def _in(mode, function, *args, **arguments):
    with disclosure.use(mode):
        return function(*args, **arguments)


def _ok(reply):
    assert not reply["isError"], reply
    return reply["structuredContent"]


def _pages(env, mode, limit=LIMIT, **arguments):
    """The first page and the whole text of one read, paged to its end with the first page's tokens."""
    first = page = _ok(_in(mode, read, env, limit=limit, **arguments))
    parts = [page["untrusted_device_output"]]
    while page["next_offset"] is not None:
        page = _ok(_in(mode, read, env, snapshot_id=first["snapshot_id"], offset=page["next_offset"],
                       content_sha256=first["content_sha256"], limit=limit, **{
                           key: value for key, value in arguments.items() if key != "snapshot_id"}))
        assert page["content_sha256"] == first["content_sha256"] and page["snapshot_id"] == first["snapshot_id"]
        parts.append(page["untrusted_device_output"])
    text = "".join(parts)
    assert _sha(text) == first["content_sha256"] and len(text.encode()) == first["total_bytes"]
    return first, text


def _stored(identity):
    snapshot = configuration._SNAPSHOTS[identity]
    return snapshot, snapshot.text.page(0, snapshot.text.total)[0]


def _meta(snapshot, origin="read"):
    return {"firmware": list(snapshot.firmware), "origin": origin}


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
@pytest.mark.parametrize("release", ["v1", "v1-with-placeholder", "1.0.18", "1.0.19"])
def test_retained_read_pages_in_both_modes(env, fortigate, archive_paths, monkeypatch, tmp_path, release):
    history = archive_paths[0]
    version_one = release.startswith("v1")
    if release == "1.0.19":
        captured, _ = _pages(env, STANDARD)
        identity = captured["snapshot_id"]
        path, = history.glob(f"*/{identity}-*.json")
        original = path.read_bytes()
        record = json.loads(original)
        encode, _ = _codec_1_0_19()
        snapshot, _ = _stored(identity)
        assert encode(snapshot, record["target"], identity, record["approved_at"], origin="read") == original
    else:
        install = install_1_0_17 if version_one else install_1_0_18
        ids, installed = install("tlvs" if version_one else "values", archive_paths, tmp_path / "baselines")
        identity = ids["read"]
        path, = history.glob(f"*/{identity}-*.json")
        original = installed[path]
        record = json.loads(original)

    if release == "v1-with-placeholder":
        # Derive a mixed value from the archived field, with the placeholder already stored in the record.
        prefix = "    set med-tlvs "
        public_field = next(line for line in record["text"].splitlines() if line.startswith(prefix))
        masked_field = f"{public_field} <REDACTED:credential#1>"
        record["text"] = record["text"].replace(public_field, masked_field, 1)
        record["content_sha256"] = _sha(record["text"])
        original = json.dumps(record).encode("ascii")
        path.write_bytes(original)

    configuration._STRICT_VIEWS.clear()
    env["bridge"] = restart(monkeypatch)
    calls = len(env["wire"].calls)
    if release != "1.0.19":
        for mode in (STANDARD, STRICT):
            assert_history_refused(_in(mode, read, env, snapshot_id=identity))
        assert path.read_bytes() == original and len(env["wire"].calls) == calls
        return
    standard, standard_text = _pages(env, STANDARD, limit=256, snapshot_id=identity)
    strict, strict_text = _pages(env, STRICT, limit=256, snapshot_id=identity)
    assert len(env["wire"].calls) == calls
    assert path.read_bytes() == original and not list(path.parent.glob("*.disclosure"))
    loaded = configuration._scoped_snapshot(family._engine_auth(env), identity, "all", "fortios")
    assert loaded.historical and loaded.disclosure_at_capture == disclosure.STANDARD
    assert standard["next_offset"] is not None and strict["next_offset"] is not None
    assert "strict_layer" not in standard and strict["strict_layer"] == disclosure_strict.strict_layer()
    assert standard["redaction_version"] == strict["redaction_version"] == 2
    assert standard_text == record["text"] and standard["content_sha256"] == record["content_sha256"]
    expected = disclosure_strict.assert_projection("fortios", "config", standard_text,
                                                   meta=_meta(loaded, loaded.origin))
    assert expected.refused is None and strict_text == expected.text
    disclosure_strict.assert_subset(standard_text, strict_text, expected, platform="fortios")

    assert strict_text != standard_text and strict["content_sha256"] != standard["content_sha256"]
    for mode, other in ((STANDARD, strict), (STRICT, standard)):
        reply = _in(mode, read, env, snapshot_id=identity, offset=other["next_offset"], limit=256,
                    content_sha256=other["content_sha256"])
        assert reply["isError"]


@pytest.mark.parametrize("env", PLATFORMS, indirect=True)
def test_strict_read_is_the_projection_of_the_stored_standard_text(env):
    standard, standard_text = _pages(env, STANDARD)
    assert "strict_layer" not in standard and "strict_coverage" not in standard
    strict, strict_text = _pages(env, STRICT)
    snapshot, stored = _stored(strict["snapshot_id"])
    # The snapshot of the strict read keeps the standard text; the client receives its projection.
    assert stored == standard_text
    platform = core_platform(env["platform"])
    expected = disclosure_strict.assert_projection(platform, "config", standard_text, meta=_meta(snapshot))
    assert expected.refused is None and strict_text == expected.text
    # The Forti spec captures hold only public fields: their strict view is the standard text.
    assert (strict_text == standard_text) is (not expected.hidden) is (env["platform"] in ("fortios", "fortiadc"))
    assert strict["snapshot_sha256"] == strict["content_sha256"] == _sha(strict_text)
    assert standard["snapshot_sha256"] == standard["content_sha256"] == _sha(standard_text)
    assert strict["strict_layer"] == disclosure_strict.strict_layer()
    assert strict["strict_coverage"] == "allowlist" and "strict_refused" not in strict
    assert "unverified_fields" not in strict
    kept = {key for key in standard if key not in config_visibility.TEXT_FIELDS}
    assert kept <= set(strict) and all(strict[key] == standard[key] for key in kept - {"snapshot_id",
                                                                                         "recent_snapshots"})
    assert env["spec"]["b_secret"] not in strict_text


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
@pytest.mark.parametrize("config", ["60f", "synthetic"])
def test_strict_fortigate_read_hides_the_values_of_unlisted_fields(env, monkeypatch, config):
    _fortigate(env, monkeypatch, FORTIGATE_60F if config == "60f" else FORTIGATE_SYNTHETIC)
    standard, standard_text = _pages(env, STANDARD, limit=48000)
    strict, strict_text = _pages(env, STRICT, snapshot_id=standard["snapshot_id"], limit=48000)
    snapshot, stored = _stored(standard["snapshot_id"])
    assert stored == standard_text
    expected = disclosure_strict.assert_projection("fortios", "config", standard_text, meta=_meta(snapshot))
    assert expected.refused is None and strict_text == expected.text
    assert strict["strict_coverage"] == "allowlist" and "unverified_fields" not in strict
    if config == "60f":
        assert not expected.hidden and strict["content_sha256"] == standard["content_sha256"]
    else:
        assert expected.hidden and markers.FORTI_UNCLASSIFIED in strict_text
        assert markers.FORTI_UNCLASSIFIED not in standard_text
        assert strict["content_sha256"] != standard["content_sha256"]


@pytest.mark.parametrize("env", PLATFORMS, indirect=True)
def test_page_tokens_of_one_mode_do_not_continue_the_other(env, request):
    if env["platform"] == "fortios":
        request.getfixturevalue("fortigate")
    standard = _ok(_in(STANDARD, read, env, limit=200))
    identity = standard["snapshot_id"]
    strict = _ok(_in(STRICT, read, env, snapshot_id=identity, limit=200))
    assert strict["snapshot_id"] == identity and "strict_layer" in strict and "strict_layer" not in standard
    assert standard["next_offset"] is not None and strict["next_offset"] is not None
    # The FortiADC spec capture holds only public fields: both modes page the same text with the same token.
    assert (strict["content_sha256"] == standard["content_sha256"]) is (env["platform"] == "fortiadc")
    for mode, page, token in ((STRICT, strict, standard["content_sha256"]),
                              (STANDARD, standard, strict["content_sha256"])):
        if token != page["content_sha256"]:
            refused = _in(mode, read, env, snapshot_id=identity, offset=page["next_offset"], content_sha256=token,
                          limit=200)
            assert refused["isError"], refused
        own = _ok(_in(mode, read, env, snapshot_id=identity, offset=page["next_offset"],
                      content_sha256=page["content_sha256"], limit=200))
        assert own["offset"] == page["next_offset"] and own["content_sha256"] == page["content_sha256"]
    # The strict view of the standard snapshot is the one of a strict capture of the same device text.
    _, whole = _pages(env, STRICT, snapshot_id=identity)
    _, captured = _pages(env, STRICT)
    assert whole == captured


@pytest.mark.parametrize("env", ["cisco_ios", "arista_eos", "fortios"], indirect=True)
def test_a_filter_of_the_strict_view_finds_only_strict_lines(env, request):
    if env["platform"] == "fortios":
        request.getfixturevalue("fortigate")
    standard, standard_text = _pages(env, STANDARD)
    identity = standard["snapshot_id"]
    _, strict_text = _pages(env, STRICT, snapshot_id=identity)
    visible_lines = set(strict_text.splitlines())
    hidden = [line for line in standard_text.splitlines() if line.strip() and line not in visible_lines]
    word = next(word for line in hidden for word in line.split()
                if 3 <= len(word) <= 64 and word.isascii() and word.isprintable() and word not in strict_text)
    found = _ok(_in(STANDARD, read, env, snapshot_id=identity, contains=word))
    assert found["matched_lines"] >= 1 and word in found["untrusted_device_output"]
    strict = _ok(_in(STRICT, read, env, snapshot_id=identity, contains=word))
    assert strict["matched_lines"] == 0 and strict["untrusted_device_output"] == ""
    assert strict["filter_sha256"] != found["filter_sha256"]
    assert strict["total_lines"] == _lines(strict_text)
    # A visible line is found in the strict view with its own fingerprint.
    visible = next(line for line in strict_text.splitlines() if line.strip() and not markers.is_hidden_line(
        core_platform(env["platform"]), line) and 3 <= len(line.strip()) <= 64 and line.strip().isascii())
    matched = _ok(_in(STRICT, read, env, snapshot_id=identity, contains=visible.strip()))
    assert matched["matched_lines"] >= 1 and visible.strip() in matched["untrusted_device_output"]
    refused = _in(STRICT, read, env, snapshot_id=identity, contains=word, offset=1,
                  content_sha256=strict["content_sha256"], filter_sha256=found["filter_sha256"])
    assert refused["isError"]


@pytest.mark.parametrize(("env", "section"), [
    ("cisco_ios", "interface"), ("cisco_ios", "interface GigabitEthernet0/0"),
    ("cisco_xe", "interface"), ("cisco_nxos", "interface"),
], indirect=["env"])
def test_cisco_section_is_selected_from_the_strict_view_of_the_whole_capture(env, section):
    _, whole = _pages(env, STANDARD)
    standard, standard_text = _pages(env, STANDARD, section=section, include_all=False)
    strict, strict_text = _pages(env, STRICT, section=section, include_all=False)
    _, stored = _stored(strict["snapshot_id"])
    assert stored == standard_text and strict["strict_coverage"] == "allowlist"
    platform = env["platform"]
    if platform != "cisco_nxos":
        # IOS and IOS XE copy every line of the section capture, so its whole text is the read of section all.
        projected = disclosure_strict.project(platform, "config", whole, _meta(configuration._SNAPSHOTS[
            strict["snapshot_id"]]))
        selected, matches = config_cisco_projection.select(configuration.strict_content(projected.text), platform,
                                                           section, ())
        assert strict_text == selected.page(0, selected.total)[0] and strict["section_matches"] == matches
    # Every visible line of the strict section is a line of the standard section, in order.
    lines = iter(standard_text.splitlines())
    for line in strict_text.splitlines():
        if not markers.is_hidden_line(platform, line.strip()):
            assert any(line == candidate for candidate in lines), line
    assert strict["section_matches"] >= 1
    # The strict view of a section is made at its capture: without it the snapshot is not paged in strict.
    configuration._STRICT_VIEWS.clear()
    refused = _in(STRICT, read, env, snapshot_id=strict["snapshot_id"], section=section, include_all=False)
    assert refused["isError"], refused
    assert _ok(_in(STANDARD, read, env, snapshot_id=strict["snapshot_id"], section=section,
                   include_all=False))["content_sha256"] == standard["content_sha256"]


@pytest.mark.parametrize("env", ["cisco_ios"], indirect=True)
def test_strict_baseline_approval_names_the_strict_view_and_keeps_the_standard_text(
        env, tmp_path, monkeypatch, authorized):
    patch_utc_now(monkeypatch, lambda: "2026-01-01T00:00:00Z")
    monkeypatch.setenv("NETOPS_CONFIG_BASELINE_DIR", str(tmp_path / "baselines"))
    standard, standard_text = _pages(env, STANDARD)
    identity = standard["snapshot_id"]
    strict, strict_text = _pages(env, STRICT, snapshot_id=identity)
    assert strict_text != standard_text
    calls = len(env["wire"].calls)
    assert _in(STRICT, read, env, snapshot_id=identity, content_sha256=standard["content_sha256"],
               approve_baseline=True)["isError"]
    assert not (tmp_path / "baselines").exists()
    approved = _ok(_in(STRICT, read, env, snapshot_id=identity, content_sha256=strict["content_sha256"],
                       approve_baseline=True, limit=LIMIT))
    assert len(env["wire"].calls) == calls
    assert approved["baseline_approved"] is True and approved["baseline_sha256"] == strict["content_sha256"]
    assert approved["content_sha256"] == strict["content_sha256"] and approved["strict_coverage"] == "allowlist"
    assert approved["approved_view"] == {"disclosure": "strict", "strict_layer": strict["strict_layer"]}
    path, = (tmp_path / "baselines").glob("*.json")
    saved = path.read_bytes()
    auth = authorized[-1]
    stored = assert_readable_by_1_0_19(auth, path, env["platform"], history=False)
    assert stored["text"] == standard_text and stored["content_sha256"] == standard["content_sha256"]
    sidecar, = path.parent.glob("*.disclosure")
    assert json.loads(sidecar.read_bytes()) == {
        "approved_view": approved["approved_view"], "baseline_sha256": _sha(strict_text), "origin": "read"}
    loaded, _ = configuration._decode_saved_snapshot(path, path.stem, auth, env["platform"])
    assert loaded["approved_view"] == approved["approved_view"] and loaded["baseline_sha256"] == _sha(strict_text)
    configuration._STRICT_VIEWS.clear()
    env["bridge"] = restart(monkeypatch)
    fresh, _ = _pages(env, STANDARD)
    diff = _ok(_in(STANDARD, call, env, "config_diff", base_snapshot="baseline", other_snapshot=fresh["snapshot_id"]))
    assert diff["identical"] is True and diff["baseline_snapshot"] == identity
    # A standard approval of the same snapshot replaces both the approval metadata and its fingerprint.
    approved = _ok(_in(STANDARD, read, env, snapshot_id=identity, content_sha256=standard["content_sha256"],
                       approve_baseline=True))
    assert path.read_bytes() == saved
    assert assert_readable_by_1_0_19(auth, path, env["platform"], history=False) == stored
    loaded, _ = configuration._decode_saved_snapshot(path, path.stem, auth, env["platform"])
    assert loaded["approved_view"] == approved["approved_view"] == {"disclosure": "standard", "strict_layer": None}
    assert loaded["baseline_sha256"] == approved["baseline_sha256"] == standard["content_sha256"]

    # A downgrade can write a new baseline while the sidecar of the previous approval still exists.
    _ok(_in(STRICT, read, env, snapshot_id=identity, content_sha256=strict["content_sha256"], approve_baseline=True))
    encode, _ = _codec_1_0_19()
    path.write_bytes(encode(_stored(fresh["snapshot_id"])[0], path.stem, fresh["snapshot_id"], stored["approved_at"]))
    loaded, _ = configuration._decode_saved_snapshot(path, path.stem, auth, env["platform"])
    assert loaded["snapshot_id"] == fresh["snapshot_id"] and loaded["approved_view"] == approved["approved_view"]
    assert loaded["baseline_sha256"] == loaded["content_sha256"]


@pytest.mark.parametrize("env", ["cisco_ios"], indirect=True)
@pytest.mark.parametrize("legacy", [False, True], ids=["1.0.20", "1.0.19"])
def test_standard_baseline_projects_to_strict_after_restart(env, tmp_path, monkeypatch, legacy):
    monkeypatch.setenv("NETOPS_CONFIG_BASELINE_DIR", str(tmp_path / "baselines"))
    standard, standard_text = _pages(env, STANDARD)
    identity = standard["snapshot_id"]
    strict, strict_text = _pages(env, STRICT, snapshot_id=identity)
    assert strict_text != standard_text
    approved = _ok(_in(STANDARD, read, env, snapshot_id=identity, content_sha256=standard["content_sha256"],
                       approve_baseline=True))
    assert approved["approved_view"] == {"disclosure": "standard", "strict_layer": None}
    path, = (tmp_path / "baselines").glob("*.json")
    if legacy:
        encode, _ = _codec_1_0_19()
        record = json.loads(path.read_bytes())
        snapshot, _ = _stored(identity)
        path.write_bytes(encode(snapshot, record["target"], identity, record["approved_at"]))
        sidecar, = path.parent.glob("*.disclosure")
        sidecar.unlink()
    saved = path.read_bytes()
    configuration._STRICT_VIEWS.clear()
    env["bridge"] = restart(monkeypatch)
    current, _ = _pages(env, STANDARD)
    diff = _ok(_in(STANDARD, call, env, "config_diff", base_snapshot="baseline",
                   other_snapshot=current["snapshot_id"]))
    assert diff["identical"] is True and diff["baseline_snapshot"] == identity
    assert _stored(identity)[0].historical
    projected, projected_text = _pages(env, STRICT, snapshot_id=identity)
    current_strict, current_text = _pages(env, STRICT, snapshot_id=current["snapshot_id"])
    assert projected_text == strict_text == current_text
    assert projected["content_sha256"] == strict["content_sha256"] == current_strict["content_sha256"]
    assert path.read_bytes() == saved


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
@pytest.mark.parametrize("legacy", [False, True], ids=["current-backup", "1.0.17-backup"])
def test_baseline_of_strict_backup_keeps_its_projection_after_restart(env, fortigate, archive_paths,
                                                                      tmp_path, monkeypatch, authorized, legacy):
    baselines = tmp_path / "baselines"
    monkeypatch.setenv("NETOPS_CONFIG_BASELINE_DIR", str(baselines))
    if legacy:
        identities, installed = install_1_0_17("tlvs", archive_paths, baselines)
        identity = identities["backup"]
        path, = archive_paths[0].glob(f"*/{identity}-*.json")
        record = json.loads(installed[path])
        assert record["content_sha256"] == _sha(record["text"])
        view = disclosure_strict.assert_projection("fortios", "config", record["text"],
                                                   meta={"firmware": record["firmware"], "origin": "backup"})
        assert view.refused is None
        assert_history_refused(_in(STRICT, read, env, snapshot_id=identity, approve_baseline=True,
                                   content_sha256=_sha(view.text)))
        assert all(path.read_bytes() == data for path, data in installed.items())
        return
    identity = _in(STRICT, backup, env)["snapshot_id"]
    strict, backup_text = _pages(env, STRICT, snapshot_id=identity)
    assert _pages(env, STRICT)[1] != backup_text
    approved = _ok(_in(STRICT, read, env, snapshot_id=identity, content_sha256=strict["content_sha256"],
                       approve_baseline=True))
    assert approved["baseline_sha256"] == _sha(backup_text)
    path, = baselines.glob("*.json")
    auth, platform = authorized[-1], env["platform"]
    assert_readable_by_1_0_19(auth, path, platform, history=False)
    stored_snapshot = configuration._comparison_snapshot(auth, identity, platform)
    loaded, snapshot = configuration._decode_saved_snapshot(path, path.stem, auth, platform)
    assert loaded["baseline_sha256"] == approved["baseline_sha256"]
    assert snapshot.origin == "backup" and snapshot.profile == stored_snapshot.profile
    _backup_record(archive_paths, identity)[0].unlink()
    configuration._STRICT_VIEWS.clear()
    env["bridge"] = restart(monkeypatch)
    fresh, _ = _pages(env, STANDARD)
    reply = _in(STANDARD, call, env, "config_diff", base_snapshot="baseline", other_snapshot=fresh["snapshot_id"])
    diff = _ok(reply)
    assert diff["identical"] is True and diff["baseline_snapshot"] == identity
    restored, restored_text = _pages(env, STRICT, snapshot_id=identity)
    assert restored["content_sha256"] == approved["baseline_sha256"] and restored_text == backup_text


def _backup_record(archive_paths, identity):
    path, = archive_paths[0].glob(f"*/{identity}-*.json")
    return path, json.loads(path.read_bytes())


def _codec_1_0_19():
    source = CODEC_1_0_19.read_bytes()
    assert hashlib.sha256(source).hexdigest() == CODEC_1_0_19_SHA256
    namespace = dict(vars(configuration))
    exec(compile(source, str(CODEC_1_0_19), "exec"), namespace)
    return namespace["_encode_saved_snapshot"], namespace["_decode_saved_snapshot"]


def _config_fortios_1_0_19():
    """The Helper module the 1.0.19 decoder imports for a FortiOS record (`from . import config_fortios`). The Fortinet
    plugin serves it since the Helper copy was removed; its policy is reached as configuration reaches it (the plugin
    operation config.policy_for). Only for the decoder call, the codec itself stays unchanged."""
    from netops_helper import plugin_host

    module = types.ModuleType("netops_helper.config_fortios")
    module.policy_for = lambda firmware, backup=False: plugin_host.plugin_call(
        "config.policy_for", "fortios", dict(firmware=firmware, backup=backup))
    return module


def _config_exos_adapter_1_0_19():
    """The Helper module the 1.0.19 decoder imports for an EXOS backup (`from . import config_exos_adapter`). The
    Extreme plugin serves it since the Helper module moved (registry layer disclosure.config_exos_adapter). Only for
    the decoder call, the codec itself stays unchanged."""
    from netops_helper import plugin_host

    return plugin_host.xt_layer("disclosure.config_exos_adapter")


def assert_readable_by_1_0_19(auth, path, platform, *, history=True):
    """The record file is read by the 1.0.19 decoder, and the 1.0.19 encoder writes the same bytes for it."""
    from netops_core.plugins.cs.read import config_cisco_ios_adapter, config_cisco_xe_adapter
    from netops_core.plugins.ju.read import config_junos_adapter

    encode, decode = _codec_1_0_19()
    raw = path.read_bytes()
    target = path.parent.name if history else path.stem
    with mock.patch.dict(sys.modules, {"netops_helper.config_fortios": _config_fortios_1_0_19(),
                                       "netops_helper.config_cisco_ios_adapter": config_cisco_ios_adapter,
                                       "netops_helper.config_cisco_xe_adapter": config_cisco_xe_adapter,
                                       "netops_helper.config_junos_adapter": config_junos_adapter,
                                       # The 1.0.19 module path of the EXOS adapter, which V3 point 1025-p-xt-d1 moved
                                       # into P/xt (emulation of the 1.0.19 environment for its verbatim decoder).
                                       "netops_helper.config_exos_adapter": _config_exos_adapter_1_0_19()}):
        record, loaded = decode(path, target, auth, platform, history=history)
    assert record == json.loads(raw) and loaded.origin == ("backup" if history else "read")
    assert encode(loaded, target, record["snapshot_id"], record["approved_at"], origin=record.get("origin"),
                  started=record.get("started_at")) == raw
    return record


def _disclosure_file(path, identity):
    return path.parent / f"{identity}.disclosure"


@pytest.fixture
def authorized(monkeypatch):
    from netops_helper import server

    auth = []
    original = server._paged_auth
    monkeypatch.setattr(server, "_paged_auth", lambda *arguments: auth.append(original(*arguments)) or auth[-1])
    return auth


@pytest.mark.parametrize("env", [*CAPTURES, "fortios", "juniper_junos_els"], indirect=True)
def test_strict_backup_names_the_archive_and_stores_the_standard_text(env, archive_paths, request, authorized):
    if env["platform"] == "fortios":
        request.getfixturevalue("fortigate")

    standard, standard_text = _pages(env, STANDARD)
    captured = _in(STRICT, backup, env)
    identity = captured["snapshot_id"]
    assert set(captured) == {"ok", "target", "platform", "status", "reason", "snapshot_id", "strict_layer",
                             "strict_coverage", *REPLY_FIELDS}, captured
    assert captured["ok"] is True and captured["status"] == "incomplete"
    assert captured["strict_layer"] == disclosure_strict.strict_layer() and captured["strict_coverage"] == "allowlist"
    path, record = _backup_record(archive_paths, identity)
    # The file holds the standard text, byte for byte, in the record format of 1.0.19; the mode and the layer of
    # the capture are named in the disclosure file next to it.
    assert record["text"] == standard_text and record["content_sha256"] == standard["content_sha256"]
    assert assert_readable_by_1_0_19(authorized[-1], path, captured["platform"]) == record
    assert json.loads(_disclosure_file(path, identity).read_bytes()) == {
        "disclosure_at_capture": "strict", "strict_layer_at_capture": disclosure_strict.strict_layer()}
    # Read back after a restart: projected when read, as a backup (FortiOS hides its free-form labels).
    configuration._SNAPSHOTS.clear()
    configuration._STRICT_VIEWS.clear()
    first, strict_text = _pages(env, STRICT, snapshot_id=identity)
    snapshot = configuration._comparison_snapshot(authorized[-1], identity, first["platform"])
    assert snapshot.disclosure_at_capture == "strict" and snapshot.origin == "backup"
    expected = disclosure_strict.assert_projection(core_platform(env["platform"]), "config", standard_text,
                                                   meta=_meta(snapshot, "backup"))
    assert strict_text == expected.text and first["strict_coverage"] == "allowlist"
    if env["platform"] == "fortios":
        # A FortiOS backup also hides its free-form labels.
        assert strict_text != disclosure_strict.project("fortios", "config", standard_text, _meta(snapshot)).text
    assert _pages(env, STANDARD, snapshot_id=identity)[1] == standard_text
    # A backup of the standard mode is the record of 1.0.19 without a disclosure file; the disclosure file of the
    # strict backup is no unreadable archive.
    other = _in(STANDARD, backup, env)
    assert "strict_layer" not in other and other["history_retained"] is True
    assert "history_unavailable_count" not in other
    other_path, other_record = _backup_record(archive_paths, other["snapshot_id"])
    assert other_record["text"] == standard_text
    assert assert_readable_by_1_0_19(authorized[-1], other_path, other["platform"]) == other_record
    assert not _disclosure_file(other_path, other["snapshot_id"]).exists()
    configuration._SNAPSHOTS.clear()
    assert configuration._comparison_snapshot(authorized[-1], other["snapshot_id"],
                                              other["platform"]).disclosure_at_capture == "standard"


@pytest.mark.parametrize("env", ["cisco_ios"], indirect=True)
def test_backup_disclosure_file(env, archive_paths):
    identity = _in(STRICT, backup, env)["snapshot_id"]
    path, record = _backup_record(archive_paths, identity)
    disclosure_file = _disclosure_file(path, identity)
    # Without the file (a backup of the standard mode) the record is read and projected as before.
    named = disclosure_file.read_bytes()
    disclosure_file.unlink()
    configuration._SNAPSHOTS.clear()
    configuration._STRICT_VIEWS.clear()
    first, text = _pages(env, STRICT, snapshot_id=identity)
    assert first["strict_coverage"] == "allowlist" and text == disclosure_strict.project(
        "cisco_ios", "config", record["text"], {"firmware": list(record["firmware"]), "origin": "backup"}).text
    # A damaged file makes the record unreadable, like a damaged record.
    disclosure_file.write_bytes(named.replace(b'"strict"', b'"relaxed"'))
    configuration._SNAPSHOTS.clear()
    configuration._STRICT_VIEWS.clear()
    assert _in(STRICT, read, env, snapshot_id=identity)["isError"]
    # The file of a record that is gone is removed by the next backup of the target.
    disclosure_file.write_bytes(named)
    path.unlink()
    following = _in(STRICT, backup, env)["snapshot_id"]
    assert not disclosure_file.exists()
    assert _disclosure_file(path, following).exists()


@pytest.fixture
def ruckus(monkeypatch, public_ruckus, wire):
    capture = public_ruckus("system_info")
    sent = []
    original = ruckus_fixture("show_config.out")
    unleashed(monkeypatch, [original, SYSINFO.read_text()] * 4, sent)
    return capture


def _ruckus_pages(call, mode, **options):
    first = page = _in(mode, call, "config_read", **CAPTURE_OPTIONS, limit=LIMIT, **options)
    parts = [page["untrusted_device_output"]]
    while page["next_offset"] is not None:
        page = _in(mode, call, "config_read", **CAPTURE_OPTIONS, snapshot_id=first["snapshot_id"],
                   offset=page["next_offset"], content_sha256=first["content_sha256"], limit=LIMIT)
        parts.append(page["untrusted_device_output"])
    return first, "".join(parts)


def test_ruckus_unleashed_read_withholds_sections_and_backup_names_the_archive(ruckus):
    standard, standard_text = _ruckus_pages(ruckus, STANDARD)
    strict, strict_text = _ruckus_pages(ruckus, STRICT, snapshot_id=standard["snapshot_id"])
    _, stored = _stored(standard["snapshot_id"])
    assert stored == standard_text
    expected = disclosure_strict.assert_projection("ruckus_unleashed", "config", standard_text)
    assert strict_text == expected.text != standard_text and markers.RUCKUS_WITHHELD in strict_text
    assert strict["strict_coverage"] == "allowlist" and strict["content_sha256"] == _sha(strict_text)
    captured = _in(STRICT, ruckus, "config_backup")
    assert set(captured) <= {"ok", "target", "platform", "status", "reason", "snapshot_id", "strict_layer",
                             "strict_coverage", *REPLY_FIELDS} and captured["snapshot_id"]
    read_back, text = _ruckus_pages(ruckus, STRICT, snapshot_id=captured["snapshot_id"])
    assert text == strict_text and read_back["strict_coverage"] == "allowlist"


def _view(scope="t", text="hostname x\n"):
    return configuration.StrictView((scope, "p", "c", "s"), 0.0, "0" * 64, "strict-allowlist-1:000000000000",
                                    configuration.strict_content(text), ())


@pytest.fixture
def budget(monkeypatch):
    for name in ("_SNAPSHOTS", "_DIFFS", "_STRICT_VIEWS"):
        monkeypatch.setattr(configuration, name, OrderedDict())


def test_strict_views_yield_their_memory_before_the_budget_refuses(budget, monkeypatch):
    older, newer = _view(), _view(text="hostname y\n")
    configuration._STRICT_VIEWS.update({"cfg_" + "0" * 32: older, "cfg_" + "1" * 32: newer})
    configuration._STRICT_VIEWS.move_to_end("cfg_" + "0" * 32)  # used last
    monkeypatch.setattr(configuration, "_BYTE_BUDGET", older.memory_bytes + newer.memory_bytes + 10)
    configuration._budget(10)
    assert len(configuration._STRICT_VIEWS) == 2
    # The least recently used view yields first, then the next one; then the operation is refused.
    configuration._budget(11)
    assert list(configuration._STRICT_VIEWS) == ["cfg_" + "0" * 32]
    configuration._budget(newer.memory_bytes + 11)
    assert not configuration._STRICT_VIEWS
    with pytest.raises(configuration.ConfigurationBudgetError, match="budget exhausted; output withheld"):
        configuration._budget(configuration._BYTE_BUDGET + 1)


def test_strict_views_of_the_target_yield_to_its_budget(budget, monkeypatch):
    mine, other = _view("mine"), _view("other")
    configuration._STRICT_VIEWS.update({"cfg_" + "0" * 32: mine, "cfg_" + "1" * 32: other})
    monkeypatch.setattr(configuration, "_ACTIVE_TARGET", mine.scope)
    monkeypatch.setattr(configuration, "_TARGET_BUDGET", mine.memory_bytes + 10)
    configuration._budget(11)
    # Only the view of the target yields to the budget of the target.
    assert list(configuration._STRICT_VIEWS) == ["cfg_" + "1" * 32]
    with pytest.raises(configuration.ConfigurationBudgetError, match="exhausted for target"):
        configuration._budget(mine.memory_bytes + 11)
    assert list(configuration._STRICT_VIEWS) == ["cfg_" + "1" * 32]


@dataclass(frozen=True)
class _Heavy(configuration.StrictView):
    """A strict view counted with the given size."""
    weight: int = 0

    @property
    def memory_bytes(self):
        return self.weight


@pytest.mark.parametrize("env", ["cisco_ios"], indirect=True)
@pytest.mark.parametrize("same_target", [True, False], ids=["same-target", "other-target"])
def test_strict_views_do_not_refuse_a_standard_read(env, budget, same_target):
    first = _ok(_in(STRICT, read, env, limit=LIMIT))
    view = configuration._STRICT_VIEWS[first["snapshot_id"]]
    scope = view.scope if same_target else ("other-target", *view.scope[1:])
    # Strict views fill the whole budget (of the shared memory and of the target).
    weight = configuration._BYTE_BUDGET // configuration._STRICT_VIEW_ENTRIES + 1
    for number in range(configuration._STRICT_VIEW_ENTRIES):
        configuration._STRICT_VIEWS[f"cfg_{number:032x}"] = _Heavy(scope, time.monotonic(), "0" * 64, view.layer,
                                                                   view.text, (), weight=weight)
    standard = _ok(_in(STANDARD, read, env, limit=LIMIT))
    assert standard["snapshot_id"] in configuration._SNAPSHOTS and standard["untrusted_device_output"]
    # The oldest views yielded only the memory the read needed; the newest stay.
    left = [identity for identity, item in configuration._STRICT_VIEWS.items() if isinstance(item, _Heavy)]
    assert left and left == [f"cfg_{number:032x}" for number in range(16 - len(left), 16)]
    assert first["snapshot_id"] not in configuration._STRICT_VIEWS
    # Again in the strict mode: the view of the read is computed from the stored standard text.
    again = _ok(_in(STRICT, read, env, snapshot_id=first["snapshot_id"], limit=LIMIT))
    assert again["content_sha256"] == first["content_sha256"]
