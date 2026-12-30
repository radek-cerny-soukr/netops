"""The Fortinet, Ruckus and Linux plugins hold their ssh_read page steps, triage_slb and the Wi-Fi reads; the role
binds the services used by each page step."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import _target
from netops_helper import engine, engine_page, plugin_host, sanitize

SOURCE = Path(engine.__file__).parent
PAGES = {
    "family_fortinet_page.py": ("fortinet", "read.page_fortinet", (
        "query_flags", "prepare", "read_command", "after_command", "firmware", "vendor_text", "masked_text", "refusal", "payload",
        "composed_read", "statistics")),
    "family_ruckus_page.py": ("ruckus_unleashed", "read.page_ruckus", (
        "vendor_text", "mask", "masked_text", "refused_text", "identity", "response", "cache_labels", "standalone_read")),
    "family_linux_page.py": ("linux", "read.page_linux", ("vendor_text",)),
}
SYMBOLS = {
    "read.wifi_live": ("_wifi_station_sample", "wifi_clients", "wifi_aps_live"),
    "read.triage_slb_run": ("triage_slb",),
}
MOVED = [(file, platform, layer, name) for file, (platform, layer, names) in PAGES.items() for name in names] + [
    ("engine.py", "fortinet", layer, name) for layer, names in SYMBOLS.items() for name in names]


@pytest.mark.parametrize("file,platform,layer,name", MOVED)
def test_the_plugin_defines_the_function(file, platform, layer, name):
    module = plugin_host.family_layer(platform, layer)
    assert getattr(module, name).__module__ == module.__name__


@pytest.mark.parametrize("file,platform,layer,name", MOVED)
def test_the_role_only_calls_the_plugin(file, platform, layer, name, monkeypatch):
    if file in PAGES:
        assert not (SOURCE / file).exists()
        module = plugin_host.family_layer(platform, layer)
        if name == "standalone_read":
            assert engine_page._STANDALONE_READS["ruckus_zoneflex"].__wrapped__ is module.standalone_read
            return
        assert module in engine_page._FAMILIES
        observed = object()
        monkeypatch.setattr(module, name, lambda *args, **kwargs: observed)
        step = engine_page._family_step(platform, name)
        p = SimpleNamespace(auth=_target(platform, "system_info"), normalized=platform)
        args = {"composed_read": (p.auth, platform, "query", {}, 0, 1000, None),
                "statistics": (platform, "query", {}, 0, {}), "cache_labels": (p, {}), "response": (p, {})}
        assert step(*args.get(name, (p,))) is observed
        return
    assert not (SOURCE / "family_fortinet_engine.py").exists()
    tree = ast.parse((SOURCE / file).read_text(encoding="utf-8"))
    # Each engine export is now one lazy binding. Require the exact call
    # and check that the binding resolves the declared layer at runtime.
    binding, = [node.value for node in tree.body if isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda)
                and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    assert isinstance(binding.body, ast.Call)
    assert binding.body.func.attr == name
    module = plugin_host.family_layer(platform, layer)
    observed = object()
    monkeypatch.setattr(module, name, lambda *args, **kwargs: observed)
    call = getattr(engine, name)
    args = ("VS",) if name == "triage_slb" else ()
    assert getattr(call, "__wrapped__", call)(SimpleNamespace(), *args) is observed


def test_a_replaced_rest_read_reaches_the_station_sample_and_the_access_points(monkeypatch):
    asked = []

    def rest(auth, reads, before_read=None):
        asked.append([name for name, _ in reads])
        return {"ok": True, "records": [{"radio": []}], "sources": [{"fetched_at": "now"}]}

    monkeypatch.setattr(engine, "_wifi_rest_result", rest)
    sample = engine._wifi_station_sample(SimpleNamespace(alias="gate"))
    assert sample["records"] == [{"radio": [], "captured_at": "now", "fetched_at": "now"}]
    engine.wifi_aps_live.__wrapped__(SimpleNamespace(alias="gate"))
    assert asked == [["records"], ["records", "summary"]]


def test_a_replaced_client_result_reaches_wifi_clients(monkeypatch):
    row = {"mac": "m", "ap": "AP1", "ap_serial": "AP1", "ap_id": "AP1", "ap_name": "one", "ap_detail": {}}
    monkeypatch.setattr(engine, "_wifi_clients_result", lambda *args, **keywords: {"ok": True, "records": [row]})
    assert engine.wifi_clients.__wrapped__(SimpleNamespace(alias="gate"))["records"] == [{"mac": "m", "ap": "AP1"}]


def test_triage_slb_refuses_another_platform_before_a_read(monkeypatch):
    monkeypatch.setattr(engine, "read_from_device", lambda *args: pytest.fail("the device was read"))
    with pytest.raises(ValueError, match="triage_slb requires a FortiADC target"):
        engine.triage_slb.__wrapped__(SimpleNamespace(ssh_platform="fortinet"), "VS")


def test_the_linux_step_masks_the_raw_text_of_linux_only():
    step = plugin_host.lx_layer("read.page_linux").vendor_text
    record = "192.0.2.0/24 Rk7clientSecret\n"
    linux, other = SimpleNamespace(normalized="linux", output=record), SimpleNamespace(normalized="exos", output=record)
    assert step(linux) is step(other) is None
    assert linux.output == "192.0.2.0/24 <REDACTED>\n" and other.output == record


def test_a_ruckus_settings_page_is_masked_with_the_secrets_of_the_session(monkeypatch):
    auth = _target("ruckus_unleashed", "system_info")
    page = plugin_host.ru_layer("read.page_ruckus")
    seen = []

    def redact(text, secrets):
        seen.append(tuple(secrets))
        return "masked"

    monkeypatch.setattr(sanitize, "redact_log_secrets", redact)
    p = SimpleNamespace(ruckus_settings=True, output="x", auth=auth)
    assert page.mask(p, services=plugin_host.page_services(p)) == "masked"
    assert seen == [tuple(engine._redaction_secret_forms(auth))]
    p.ruckus_settings = False
    assert page.mask(p, services=plugin_host.page_services(p)) is None
    assert len(seen) == 1
