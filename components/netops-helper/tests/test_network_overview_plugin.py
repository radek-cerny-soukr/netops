"""Both Fortinet adapters use the Helper registry only when called."""

import subprocess
import sys
from dataclasses import fields

import pytest

from netops_helper import plugin_host
from netops_helper.overview import adapter, model


@pytest.mark.parametrize("platform", ["fortinet", "fortiadc"])
def test_adapter_import_does_not_load_the_plugin(platform):
    source = f"""
import sys
from netops_helper.overview import adapter

module = adapter({platform!r})
assert callable(module.plan) and callable(module.assemble)
assert "netops_core.plugins.ft" not in sys.modules
"""
    subprocess.run([sys.executable, "-B", "-c", source], check=True)


@pytest.mark.parametrize("platform", ["fortinet", "fortiadc"])
def test_plan_and_assembly_use_the_registered_operations(monkeypatch, platform):
    module = adapter(platform)
    scope = model.Scope(platform, ("system_status",), {})
    calls = []
    invoke = plugin_host.plugin_call

    def check_data(value):
        if isinstance(value, (model.Scope, model.ReadSpec, model.ReadResult)):
            check_data(vars(value))
        elif isinstance(value, dict):
            for key, child in value.items():
                assert isinstance(key, str)
                check_data(child)
        elif isinstance(value, tuple):
            for child in value:
                check_data(child)
        else:
            assert value is None or type(value) in (str, int, bool)

    def observe(name, profile, *args, **kwargs):
        result = invoke(name, profile, *args, **kwargs)
        if name in ("overview.plan", "overview.assemble"):
            request, = args
            check_data(request)
            assert set(request) == ({"scope"} if name == "overview.plan" else {"scope", "reads"})
            assert request["scope"] is scope
            if name == "overview.assemble":
                assert request["reads"] is reads
                assert all(isinstance(value, model.ReadResult) for value in reads.values())
            if name == "overview.assemble" and profile == "fortinet":
                assert set(kwargs) == {"services"}
                assert set(vars(kwargs["services"])) == {"host"}
                host = kwargs["services"].host
                assert set(host) == {"parsers", "overview_model"}
                assert host["overview_model"] is model
                assert isinstance(host["parsers"], module.Parsers)
                from netops_helper import triage_health, wifi_parse
                from netops_core.plugins.ft.read import fortiswitch_ports, switch_mclag
                from netops_helper import tables, port_vlan
                parse = host["parsers"].switch_ports
                assert parse("interface", "") == fortiswitch_ports.parse(
                    "interface", "", tables=tables, port_vlan=port_vlan)
                assert {f.name: getattr(host["parsers"], f.name) for f in fields(module.Parsers)} == {
                    "triage_health": triage_health, "switch_ports": parse,
                    "mclag": switch_mclag.summarize, "wtp_status": wifi_parse.parse_wtp_status}
            else:
                assert not kwargs
            calls.append((name, profile, result))
        return result

    monkeypatch.setattr(plugin_host, "plugin_call", observe)
    specs = module.plan(scope)
    reads = {s.id: model.ReadResult(s, "refused", reason="permission_denied") for s in specs}
    facts = module.assemble(scope, reads)
    assert calls == [("overview.plan", platform, specs), ("overview.assemble", platform, facts)]
    assert isinstance(facts, model.DeviceFacts)


@pytest.mark.parametrize("platform, names", [
    ("fortinet", ("TESTED", "FUNCTION", "SWITCH_SLOT", "INTERFACE_SLOT", "TRUNK_SLOT",
                  "MAX_ENROLLED_INTERFACES", "MAX_ENROLLED_SWITCHES", "LINK_TYPES", "Parsers")),
    ("fortiadc", ("LINK_STATE", "LINK_ERRORS", "PORT", "VM_MODELS")),
])
def test_adapter_exports_are_the_registered_values(platform, names):
    module = adapter(platform)
    from release_pins import check_release
    values = {n: getattr(module, n) for n in names if n != "Parsers"}
    if platform == "fortinet":
        # Measured live after the release that wrote the pins.
        added = ("FortiGate-80F", "8.0.3", "0253")
        assert added in values["TESTED"]
        values["TESTED"] = tuple(item for item in values["TESTED"] if item != added)
    check_release(platform + "-exports", values)
    for name in ("EXPIRY_FINDINGS", *names):
        assert getattr(module, name) is plugin_host.capability("overview." + name, platform)
    assert module.EXPIRY_FINDINGS == {"fortiguard": "fortiguard"}
    assert not hasattr(module, "unknown_export")


def test_other_overview_families_do_not_dispatch():
    source = """
import sys
from netops_helper import plugin_host
from netops_helper.overview import ADAPTERS, adapter, model

def unexpected(name, *args, **kwargs):
    raise AssertionError(name)

plugin_host.plugin_call = unexpected
for platform in sorted(set(ADAPTERS) - {"fortinet", "fortiadc"}):
    module = adapter(platform)
    scope = model.Scope(platform, (), {})
    reads = {s.id: model.ReadResult(s, "refused", reason="permission_denied") for s in module.plan(scope)}
    assert isinstance(module.assemble(scope, reads), model.DeviceFacts)
    assert "netops_core.plugins.ft" not in sys.modules, platform
"""
    subprocess.run([sys.executable, "-B", "-c", source], check=True)


@pytest.mark.parametrize("broken", ["system_status", "performance", "ha_status", "autoupdate_versions", "link_state"])
def test_failed_parser_preserves_other_facts(broken):
    from test_network_overview_fortinet import QUERIES, capture
    module = adapter("fortinet")
    queries = tuple(q for q in QUERIES if q != "interface_list") + ("physical_interfaces",)
    scope = model.Scope("fortinet", queries, {})
    examples = dict(system_status="80f_ha_primary", performance="80f", ha_status="80f_active_passive",
                    autoupdate_versions="80f", system_interfaces="80f")
    reads = {}
    for step in module.plan(scope):
        if step.id == broken or step.query in examples:
            text = "unknown" if step.id == broken else capture(step.query, examples[step.query])
            reads[step.id] = model.ReadResult(step, "ok", text=text)
        else:
            reads[step.id] = model.ReadResult(step, "refused", reason="permission_denied")
    facts = module.assemble(scope, reads)
    assert broken in facts.incomplete_reads
    assert facts.fields["memory" if broken == "system_status" else "version"]


def test_fortiadc_broken_fields_preserve_measured_memory_and_uptime(monkeypatch):
    from test_network_overview_fortiadc import QUERIES, adc

    answers, _ = adc(monkeypatch)
    # Derived failures: unknown identity, a CPU label without a value and an invalid VM answer.
    performance = answers["get system performance"]
    lines = ["CPU usage" if line.strip().startswith("CPU usage:") else line for line in performance.splitlines()]
    texts = {"system_status": "unknown", "system_performance": "\n".join(lines), "vm_license": "unknown"}
    module = adapter("fortiadc")
    scope = model.Scope("fortiadc", QUERIES, {})
    reads = {s.id: model.ReadResult(s, "ok", text=texts[s.id]) if s.id in texts else
             model.ReadResult(s, "refused", reason="permission_denied") for s in module.plan(scope)}
    facts = module.assemble(scope, reads)
    assert set(texts) <= set(facts.incomplete_reads)
    assert facts.fields["memory"]["used_pct"] == 37 and facts.fields["uptime_seconds"] > 0
