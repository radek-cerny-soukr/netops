"""Native package discovery and individual layer imports remain lazy."""

import subprocess
import sys

import pytest

from netops_core import plugins, registry
from netops_core.api import Family

LOADED = ("print(sorted({name.split('.')[2] for name in sys.modules\n"
          "              if name.startswith('netops_core.plugins.') and name.count('.') >= 2}))\n")


def loaded_plugins(body: str) -> str:
    script = "import sys\n" + body + LOADED
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_the_plugin_list_loads_no_plugin_package_on_import():
    assert loaded_plugins("import netops_core.plugins\n") == "[]"


@pytest.mark.parametrize("name", ["read.query_catalog.extreme", "read.edp", "identity.fabric_engine",
                                  "disclosure.sanitize_exos"])
def test_a_layer_of_the_extreme_plugin_does_not_load_the_fortinet_plugin(name):
    body = ("from netops_core import registry\n"
            "from netops_core.api import Family\n"
            f"registry.layer(Family.EXTREME, {name!r})\n")
    assert loaded_plugins(body) == "['xt']"


def test_the_native_families_load_no_layer_of_the_other_plugins():
    body = """
from netops_core import plugins, registry
from netops_core.api import Family
order = (Family.FORTINET, Family.EXTREME, Family.LINUX, Family.RUCKUS, Family.ARISTA, Family.JUNIPER, Family.CISCO)
assert registry.native_families() == set(order)
assert tuple(p.FAMILY for p in plugins.PACKAGES) == order
assert not plugins._ROLES and "PLUGINS" not in vars(plugins)
assert not any(n.startswith("netops_core.plugins.") and n.count(".") > 2 for n in sys.modules)
"""
    assert loaded_plugins(body) == "['ar', 'cs', 'ft', 'ju', 'lx', 'ru', 'xt']"


def test_package_names_match_the_lazy_package_order():
    assert plugins.PACKAGE_NAMES == tuple(package.FAMILY.value for package in plugins.PACKAGES)
    assert plugins.PACKAGE_NAMES == tuple(package.__name__.rsplit(".", 1)[1] for package in plugins.PACKAGES)


def test_the_registry_reads_a_replaced_tuple(monkeypatch):
    # Bind PACKAGES first, so the lookups below read it and never the fallback of an unbound PACKAGES.
    assert plugins.PACKAGES and "PACKAGES" in vars(plugins)
    assert registry.layer(Family.EXTREME, "read.edp").__name__.endswith(".xt.read.edp")
    monkeypatch.setattr(plugins, "PACKAGES", ())
    with pytest.raises(KeyError):
        registry.layer(Family.EXTREME, "read.edp")
