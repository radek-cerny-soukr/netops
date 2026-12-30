"""The role orders SSH page steps and loads their implementations from registered layers."""

import ast
import hashlib
import importlib
from pathlib import Path

import pytest

from conftest import _target
from netops_helper import engine, engine_page, plugin_host

SOURCE = Path(engine.__file__).parent
FAMILIES = {
    "family_cisco_page": {"cisco_ios", "cisco_xe", "cisco_nxos"},
    "family_eos_page": {"arista_eos"},
    "family_extreme_page": {"exos"},
    "family_fortinet_page": {"fortinet", "fortiadc"},
    "family_junos_page": {"juniper_junos", "juniper_junos_els"},
    "family_linux_page": {"linux"},
    "family_ruckus_page": {"ruckus_unleashed", "ruckus_zoneflex"},
}
# The four former adapters now select the plugin implementation directly.
PLUGINS = {
    "family_extreme_page": ("exos", "read.page_exos"),
    "family_fortinet_page": ("fortinet", "read.page_fortinet"),
    "family_linux_page": ("linux", "read.page_linux"),
    "family_ruckus_page": ("ruckus_unleashed", "read.page_ruckus"),
}
# What each family with a plugin did inside the common functions before the split.
MOVED = {
    "family_extreme_page": (
        'holder["exos_log_history"]', "exos_log_firmware", "_EXOS_TRACEROUTE_TIMEOUT", "read_exos_services",
        'holder["exos_model"]', "log_exos", 'result["platform"] == "exos" and not result["ok"]'),
    "family_fortinet_page": (
        "p.queries = queries()", "capture_flags(query=p.query)", "p.output += samples()", "p.labels = labels(",
        "p.output, fields = page(", "failure = check(", "p.ft_payload = project(", "other_vdom_records",
        'query == "certificate_inventory"', 'query in ("slb_vs_overview", "slb_rs_stat")'),
    "family_linux_page": ("redact_linux_radius_clients",),
    "family_ruckus_page": (
        "allowlist(p.output)", "redact_read(p.output)", "else firmware_identity()", "firmware_fields(*found)",
        "sanitize_object(p.ruckus_wifi)", 'cache_labels["_ruckus_wifi"]', 'frozenset({"ruckus_zoneflex"})'),
}


def _text(name):
    path = Path(_family(name).__file__)
    assert path.is_file(), path.name + " is missing"
    return path.read_text(encoding="utf-8")


def _family(name):
    if name in PLUGINS:
        return plugin_host.family_layer(*PLUGINS[name])
    packages = {"family_cisco_page": "netops_core.plugins.cs.read",
                "family_eos_page": "netops_core.plugins.ar.read", "family_junos_page": "netops_core.plugins.ju.read"}
    return importlib.import_module(packages.get(name, "netops_helper") + "." + name)


@pytest.mark.parametrize("name,line", [(name, line) for name, lines in MOVED.items() for line in lines])
def test_a_family_step_left_the_common_page(name, line):
    assert line in Path(plugin_host.family_layer(*PLUGINS[name]).__file__).read_text(encoding="utf-8")
    assert line not in _text("engine_page")


def test_the_steps_run_in_the_fixed_order():
    assert [step.__name__ for step in engine_page._FRESH_STEPS + engine_page._PAGE_STEPS] == [
        "_page_read", "_page_vendor_text", "_page_mask", "_page_masked_text",
        "_page_refusal", "_page_capture_state", "_page_structured"]


def test_every_family_step_has_its_place_and_every_place_a_family():
    hpage = Path(plugin_host.cs_layer("read.hpage").__file__)
    asked = {node.args[1].value for source in (_text("engine_page"), hpage.read_text(encoding="utf-8"))
             for node in ast.walk(ast.parse(source))
             if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "_family_step"}
    offered = {node.name for name in FAMILIES for node in ast.parse(_text(name)).body if isinstance(node, ast.FunctionDef) and not node.name.startswith("_")}
    # A read without the common steps is no step: the platforms that have one are in _STANDALONE_READS.
    assert asked and asked == offered - {"standalone_read"}
    assert {platform: read.__module__.rpartition(".")[2] for platform, read in engine_page._STANDALONE_READS.items()} == {
        "fabric_engine": "page_fabric_engine", "ruckus_zoneflex": "page_ruckus"}


def test_a_platform_has_at_most_one_family():
    for name, platforms in FAMILIES.items():
        assert _family(name).PLATFORMS == platforms
        for platform in platforms:
            assert [f for f in engine_page._FAMILIES if platform in f.PLATFORMS] == [_family(name)]
    assert engine_page._family_step("cisco_ios", "vendor_text") is None
    assert engine_page._family_step("linux", "payload") is None


def test_the_role_imports_no_family_steps():
    users = {path.name for path in SOURCE.rglob("*.py") for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
             if isinstance(node, (ast.Import, ast.ImportFrom)) and any(name in ast.unparse(node) for name in FAMILIES)}
    assert not users
    assert all(not (SOURCE / (name + ".py")).exists() for name in PLUGINS)


def _read(monkeypatch, platform, query, text, max_bytes=48000):
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    monkeypatch.setattr(engine, "_verified_read", text if callable(text) else lambda *args, **kwargs: (0, text))
    auth = _target(platform, query)
    return auth, engine._ssh_read_page(auth, platform, query, {}, 0, max_bytes)


@pytest.mark.parametrize("platform,query,name", [("linux", "uptime", "family_linux_page"),
                                                 ("exos", "ports", "family_extreme_page")])
def test_the_family_repairs_the_raw_text_and_the_hash_and_cache_see_the_masked_one(monkeypatch, platform, query, name):
    family, seen = _family(name), []
    secret = _target(platform, query).secret
    original = family.vendor_text

    def vendor_text(p, **services):
        seen.append(p.output)
        return original(p, **services)

    monkeypatch.setattr(family, "vendor_text", vendor_text)
    raw = "".join("line %d %s\n" % (number, secret) for number in range(400))
    auth, reply = _read(monkeypatch, platform, query, raw, max_bytes=2000)
    masked = engine._redact_output(raw, auth)
    assert seen == [raw] and secret not in masked
    assert reply["content_sha256"] == hashlib.sha256(masked.encode()).hexdigest()
    assert reply["next_offset"] is not None and len(engine._SSH_PAGE_CACHE) == 1
    assert secret not in repr(reply) and secret not in repr(engine._SSH_PAGE_CACHE)


def test_a_family_without_its_own_rule_gets_the_common_masking(monkeypatch):
    monkeypatch.setattr(_family("family_linux_page"), "mask", lambda p: None, raising=False)
    secret = _target("linux", "uptime").secret
    _, reply = _read(monkeypatch, "linux", "uptime", "up 3 days " + secret + "\n")
    assert reply["ok"] and secret not in repr(reply)


def test_a_finished_reply_of_a_step_ends_the_read(monkeypatch):
    finished = {"ok": False, "platform": "linux"}
    monkeypatch.setattr(_family("family_linux_page"), "vendor_text", lambda p: finished)
    _, reply = _read(monkeypatch, "linux", "uptime", "up 3 days\n" * 2000, max_bytes=2000)
    assert reply is finished and engine._SSH_PAGE_CACHE == {}


def test_the_steps_share_labels_holder_and_page(monkeypatch):
    family, holders = _family("family_extreme_page"), []

    def prepare(p):
        holders.append(p.holder)
        p.labels["from_prepare"] = True

    def firmware(p):
        assert p.holder is holders[0] is engine._READ_SCOPE.get()

    def capture_state(p):
        p.page["complete"] = "from_capture_state"

    for step in (prepare, firmware, capture_state):
        monkeypatch.setattr(family, step.__name__, step)
    _, reply = _read(monkeypatch, "exos", "ports", "Port Summary\n")
    assert holders and reply["from_prepare"] is True and reply["complete"] == "from_capture_state"


def test_the_firmware_step_runs_after_a_failed_read(monkeypatch):
    ran = []
    monkeypatch.setattr(_family("family_extreme_page"), "firmware", lambda p: ran.append(p.normalized))

    def fail(*args, **kwargs):
        raise TimeoutError("timed out")

    _, reply = _read(monkeypatch, "exos", "ports", fail)
    assert ran == ["exos"] and reply["ok"] is False and reply["error_code"] == "timeout"
