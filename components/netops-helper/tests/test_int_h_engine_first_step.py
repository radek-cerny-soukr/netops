"""Findings of the review of the Helper integration that the engine integration closes first.

N1: the argument validation resolves the windows of the history and client packages by attribute; it must work in a
    fresh process where nothing else imported those submodules.
N2: the shared tool tables come from the Core and keep the values of the 1.0.23 registry.
N3: the other overview families run their parsers on successful reads without loading the Fortinet plugin.
N4: `locate_wifi.controllers` keeps the 1.0.23 comparison of the raw platform name.
"""

import subprocess
import sys
from types import SimpleNamespace

from netops_helper import locate_wifi, registry


def _fresh(source):
    return subprocess.run([sys.executable, "-B", "-c", source], check=True, capture_output=True, text=True)


def test_argument_validation_works_in_a_fresh_process():
    _fresh("""
from netops_helper import proxy
tool = sorted(proxy.TOOL_ARGUMENT_SCHEMAS)[0]
proxy.Proxy._validate_tool_arguments(tool, {})
assert hasattr(proxy.registry.history.kinds, 'window') and hasattr(proxy.registry.clients.report, 'window')
""")


def test_engine_import_does_not_activate_plugins():
    _fresh("""
import sys
import netops_helper.engine
assert not [name for name in sys.modules if name.startswith('netops_core.plugins')]
""")


def test_registry_tables_keep_the_1_0_23_values():
    assert dict(registry.MULTI_TARGET) == {"network_overview": 30, "history_capture": 16, "topology": 10}
    assert frozenset(registry.DISK_TOOLS) == frozenset({"history_changes", "config_drift", "client_inventory"})


def test_other_overview_families_parse_successful_reads_without_the_plugin():
    _fresh("""
import sys
from pathlib import Path
from netops_helper import plugin_host
from netops_helper.overview import adapter, model

def unexpected(name, *args, **kwargs):
    raise AssertionError(name)

plugin_host.plugin_call = unexpected
real = Path(%r) / 'real'
base = real / 'arista_eos' / 'ceos_4.36.1F'
module = adapter('arista_eos')
scope = model.Scope('arista_eos', ('version', 'cpu', 'interfaces'), {})
reads = {}
for step in module.plan(scope):
    path = base / (step.query + '.txt')
    reads[step.id] = (model.ReadResult(step, 'ok', text=path.read_text()) if step.query in ('version', 'cpu')
                      else model.ReadResult(step, 'refused', reason='permission_denied'))
facts = module.assemble(scope, reads)
assert facts.fields['model'] == 'cEOSLab' and facts.fields['cpu']['used_pct'] == 87.7, facts.fields
module = adapter('cisco_ios')
scope = model.Scope('cisco_ios', ('version', 'cpu', 'memory'), {}, ('router',))
reads = {}
for step in module.plan(scope):
    path = real / 'cisco_ios/router-health' / ('iosv-ro-' + step.query + '.out')
    reads[step.id] = (model.ReadResult(step, 'ok', text=path.read_text()) if step.query in scope.enabled_queries
                      else model.ReadResult(step, 'refused', reason='permission_denied'))
fields = module.assemble(scope, reads).fields
assert (fields['model'], fields['version']) == ('IOSv', '15.9(3)M12'), fields
assert fields['cpu']['used_pct'] == 13 and fields['memory']['used_bytes'] == 71717168, fields
assert not [name for name in sys.modules if name.startswith('netops_core.plugins.ft')], 'plugin loaded'
""" % str(__import__("pathlib").Path(__file__).parent / "fixtures"))


def test_controllers_compare_the_raw_platform_name_as_in_1_0_23():
    def target(platform):
        return SimpleNamespace(ssh_platform=platform, fortios_rest_token="t", fortios_rest_certificate_sha256="c",
                               tls_ca_certificate=None)

    kept = target("fortinet")
    assert locate_wifi.controllers([kept, target("fortios"), target("cisco_ios")]) == [kept]
