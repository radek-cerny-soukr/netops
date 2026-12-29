"""Importing the Helper loads no plugin except in the modules that already did so in 1.0.27."""

import json
import subprocess
import sys

# Measured on 1.0.27: these modules validate or build the catalogue of every family while they are imported.
LOADED_IN_1_0_27 = frozenset("""
    eos_chassis port_errors proxy read_policy registry server sources tables tables_families
    topology topology.collect topology.graph topology.plan
""".split())


def _fresh(source, *arguments):
    done = subprocess.run([sys.executable, "-B", "-c", source, *arguments], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return done.stdout


def test_no_module_loads_a_plugin_that_did_not_in_1_0_27():
    # One process: a module that loads nothing cannot hide the load of a later one. engine comes first, because its
    # parts can only be imported through it.
    found = json.loads(_fresh("""
import importlib, json, sys
from pathlib import Path
import netops_helper
known = set(json.loads(sys.argv[1]))
prefix, root = 'netops_helper.', Path(netops_helper.__file__).parent
# From the files: pkgutil.walk_packages would import the packages itself.
files = [path.relative_to(root).with_suffix('') for path in root.rglob('*.py')]
names = {'.'.join(path.parts).removesuffix('.__init__') for path in files} - {'__init__', '__main__'} - known
loaded, seen, imported = {}, set(), set()
for name in ['engine', *sorted(names - {'engine'})]:
    imported.add(importlib.import_module(prefix + name).__name__)
    now = {item for item in sys.modules if item.startswith('netops_core.plugins')}
    if now - seen:
        loaded[name] = sorted(now - seen)
    seen = now
assert imported == {prefix + name for name in names}
print(json.dumps({'count': len(imported), 'loaded': loaded}))
""", json.dumps(sorted(LOADED_IN_1_0_27))))
    assert found["loaded"] == {}
    assert found["count"] == 87


def test_the_names_of_the_plugins_stay_available_and_load_on_first_use():
    _fresh("""
import sys
from netops_core.api import Family
from netops_core.registry import layer
from netops_helper import configuration, engine, switch_dhcp
def plugins():
    return [name for name in sys.modules if name.startswith('netops_core.plugins')]
assert plugins() == []
page = layer(Family.EXTREME, 'read.page_exos')
for name in ('_EXOS_BLANK_STATUS_250_QUERIES', '_EXOS_LOG_QUERIES', '_EXOS_TRACEROUTE_QUERIES'):
    assert getattr(engine, name) is getattr(page, name)
leases = layer(Family.FORTINET, 'read.dhcp_fortinet')
for name in ('DHCP_BINDINGS_QUERY', 'FORTIOS_LEASES_QUERY'):
    assert getattr(engine, name) is getattr(leases, name)
routing = layer(Family.FORTINET, 'read.routing_parsers')
for name in ('BGP_NEIGHBOR_QUERIES', 'ROUTE_DATABASE_QUERIES'):
    assert getattr(engine, name) is getattr(routing, name)
assert engine.SENSORS_QUERY == layer(Family.FORTINET, 'read.health_parsers').SENSORS_QUERY
stream = layer(Family.FORTINET, 'disclosure.stream_redactor')
assert configuration.FullConfigPolicy is stream.FullConfigPolicy
assert configuration.StreamRedactor is configuration.StreamRedactor
assert configuration.StreamRedactor.__qualname__ == 'StreamRedactor'
for module in (configuration, engine, switch_dhcp):
    assert not hasattr(module, 'no_such_name')
""")


def test_normalization_loads_without_its_package():
    _fresh("""
import importlib.util, sys
from pathlib import Path
import netops_core
path = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location('normalization_alone', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
assert module.output_status and 'netops_helper' not in sys.modules
""", _fresh("import importlib.util; print(importlib.util.find_spec('netops_helper.normalization').origin, end='')"))
