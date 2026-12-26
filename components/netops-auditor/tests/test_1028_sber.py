"""The collection of the plugin families: the shared order in collect, the vendors in audit.collect_role of a plugin."""
import ast
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_auditor import collect, platforms, plugin_host
from netops_core import api, ssh_collection

LAYER = "audit.collect_role"
MOVED = {
    "fortios": ("fortiadc_failure", "delegated_target", "ssh_query", "unterminated_line", "missing_sections"),
    "ruckus": ("normalized", "delegated_target", "collect_ssh"),
    "exos": ("DELEGATED", "collect_ssh", "statements"),
    "linux": ("DELEGATED", "channel_options", "collect_channel"),
}
SHARED = ("collect_file", "check_delegated_target", "collect_ssh", "unterminated_line", "missing_sections")
CREDENTIAL = SimpleNamespace(kind="password", login="auditor", use=lambda: "synthetic-only")


def _functions(module):
    tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
    return {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}


def _collect(platform, **options):
    return collect.collect_ssh("example", platform, "192.0.2.1", 22, options.pop("credential", CREDENTIAL),
                               "SHA256:" + "A" * 43, **options)


@pytest.mark.parametrize("platform", MOVED)
def test_the_plugin_module_has_the_vendor_part(platform):
    module = plugin_host.family_layer(platform, LAYER)
    assert [name for name in MOVED[platform] if not hasattr(module, name)] == []


def test_the_shared_functions_compare_no_platform():
    functions = _functions(collect)
    assert "fortiadc_failure" not in functions
    for name in SHARED:
        used = {node.id for node in ast.walk(functions[name]) if isinstance(node, ast.Name)}
        assert not {item for item in used if item.startswith(("PLATFORM_", "ZONEFLEX_", "l1_", "linux_", "exos_collect"))}


def test_every_platform_asks_the_plugin_of_its_family():
    asked = {platform: module and module.__name__ for platform, module in collect.COLLECT_ROLE.items()}
    package = "netops_core.plugins.%s." + LAYER
    families = {"fortios": "ft", "fortiadc": "ft", "fortiswitch": "ft", "exos": "xt", "fabric-engine": "xt",
                "linux": "lx", "ruckus": "ru"}
    assert asked == {name: package % families[name] if name in families else None for name in platforms.PLATFORMS}
    assert {name for name, module in asked.items() if module is None} == set(collect.EXEC_PLATFORMS)


@pytest.mark.parametrize("platform", MOVED)
def test_the_plugin_module_imports_no_role_and_no_other_plugin(platform):
    module = plugin_host.family_layer(platform, LAYER)
    for node in ast.walk(ast.parse(Path(module.__file__).read_text(encoding="utf-8"))):
        names = [node.module or ""] if isinstance(node, ast.ImportFrom) else (
            [item.name for item in node.names] if isinstance(node, ast.Import) else [])
        assert not [name for name in names if name.startswith(
            ("netops_auditor", "netops_helper", "netops_admin", "netops_core.plugins"))]
        assert not isinstance(node, ast.ImportFrom) or node.level <= 2


@pytest.mark.parametrize("platform, size", [("ruckus", 0), ("cisco-ios", 6), ("unknown", 6)])
def test_an_undecodable_file_is_described_only_when_the_family_does_not_normalize_it(tmp_path, platform, size):
    path = tmp_path / "snapshot"
    path.write_bytes(b"\xff12345")
    with pytest.raises(collect.CollectError, match="not valid UTF-8") as caught:
        collect.collect_file("example", platform, str(path), "offline")
    digest = hashlib.sha256(path.read_bytes()[:size]).hexdigest()
    assert (caught.value.event.response_bytes, caught.value.event.response_sha256) == (size, digest)


def test_an_unknown_platform_of_a_file_is_still_collected(tmp_path):
    path = tmp_path / "snapshot"
    path.write_text("text\n")
    snapshot, _ = collect.collect_file("example", "unknown", str(path), "offline")
    assert snapshot.text == "text\n" and collect.unterminated_line("text\n", "unknown") is None


@pytest.mark.parametrize("platform, legacy, kind, allowed", [
    ("ruckus_unleashed", "rsa-sha1", "password", True), ("ruckus_zoneflex", "rsa-sha1", "password", False),
    ("ruckus_zoneflex", None, "password", True), ("ruckus_unleashed", None, "ssh-key", False),
    ("linux", None, "ssh-key", True), ("fabric_engine", None, "password", True), ("linux", "rsa-sha1", "ssh-key", False),
    ("exos", None, "password", False), ("cisco_ios", None, "password", False), ("fortiadc", None, "password", False),
    ("fortios", None, "password", True), ("unknown", None, "password", False),
])
def test_the_delegated_target_by_platform(platform, legacy, kind, allowed):
    record = SimpleNamespace(platform=platform, host_key="ssh-ed25519 AAAA", legacy_ssh=legacy)
    arguments = record, SimpleNamespace(channel=collect.CHANNEL_SSH), SimpleNamespace(kind=kind)
    if allowed:
        assert collect.check_delegated_target(*arguments) is None
        return
    text = "^Ruckus delegation requires" if platform.startswith("ruckus") else "^Delegation requires SSH on FortiOS"
    with pytest.raises(collect.CollectError, match=text):
        collect.check_delegated_target(*arguments)


def test_the_fortiswitch_checks_keep_their_order():
    link = SimpleNamespace(serial="S000", known_switches=(), controller="fw")
    with pytest.raises(collect.CollectError, match="FortiLink controller; name its serial"):
        _collect("fortiswitch", credential=None, legacy_ssh="unknown")
    with pytest.raises(collect.CollectError) as credential:
        _collect("fortiswitch", credential=None, legacy_ssh="unknown", fortilink=link)
    with pytest.raises(collect.CollectError) as profile:
        _collect("fortiswitch", legacy_ssh="unknown", fortilink=link, timeout=-1)
    assert "credential" in str(credential.value) and "credential" not in str(profile.value)
    assert "unknown" in str(profile.value) or "legacy" in str(profile.value)


def test_fortiadc_without_its_module_is_refused_before_the_query(monkeypatch):
    monkeypatch.setattr(platforms, "has_collector", lambda platform: False)
    with pytest.raises(collect.CollectError, match="^%s$" % collect.FORTIADC_MODULE_REQUIRED):
        _collect("fortiadc", credential=None)


@pytest.mark.parametrize("platform, enrolled", [("linux", True), ("cisco-ios", False)])
def test_only_linux_takes_the_enrolled_key_and_the_check_before_the_connection(monkeypatch, platform, enrolled):
    seen = {}

    def open_channel(*args, **options):
        seen.update(options)
        raise api.CollectError("stopped", "event")

    monkeypatch.setattr(ssh_collection, "open_channel", open_channel)
    before = object()
    with pytest.raises(collect.CollectError, match="^stopped$") as caught:
        _collect(platform, host_key="ssh-ed25519 AAAA", before_open=before)
    assert caught.value.events == ("event",) and seen["separate_log"] is True
    assert (seen.get("host_key"), seen.get("before_open")) == (("ssh-ed25519 AAAA", before) if enrolled else (None, None))


def test_the_sections_of_a_dump_come_from_the_plugin():
    exos = "#\n# Module vlan configuration.\n#\n"
    assert collect.missing_sections(exos, ("vlan", "aaa"), "exos") == ("aaa",)
    for platform in ("fortios", "fortiadc"):
        text = "config system global\n    set hostname a\nend\n"
        assert collect.missing_sections(text, ("system global", "system admin"), platform) == ("system admin",)
        assert collect.unterminated_line("config system global\n", platform) == 1
    assert collect.unterminated_line("config system global\n", "fortiswitch") is None
    with pytest.raises(collect.CollectError, match="linux, fabric-engine, ruckus, fortios, exos, fortiadc, got"):
        collect.missing_sections("", (), "fortiswitch")
