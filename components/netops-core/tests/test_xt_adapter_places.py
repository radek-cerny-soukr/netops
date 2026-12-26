"""Check the Extreme adapter limits on the checkout and small, uninstalled role trees."""

from contextlib import redirect_stdout
import importlib.util
import io
import sys
from pathlib import Path

import pytest


SPEC = importlib.util.spec_from_file_location(
    "core_check_gates", Path(__file__).with_name("support") / "check_gates.py",
)
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)

ROLE = "components/netops-helper/src/netops_helper/adapter.py"


def write(root, relative, text):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def check(root, text, limits, path=ROLE):
    write(root, path, text)
    write(root, "components/netops-core/src/netops_core/platforms.py",
          '_PLATFORMS = (Platform("one", "extreme", "one", aliases=("other",), auditor="catalog"),\n'
          '              Platform("two", "another", "two"))\n')
    return gates.gate_xt_adapter_places(root / "components/netops-core", limits)


def test_current_adapter_places():
    assert gates.gate_xt_adapter_places(gates.ROOT) == []


def test_xt_platform_ids_match_manifest(monkeypatch):
    # Load the checked file even when another checkout supplies the installed package.
    path = gates.ROOT / "src/netops_core/platforms.py"
    spec = importlib.util.spec_from_file_location("netops_core._checked_platforms", path)
    platforms = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, platforms)
    spec.loader.exec_module(platforms)

    systems = {"exos", "fabric_engine"}
    expected = {alias for alias in platforms.ALIASES if platforms.normalize(alias) in systems}
    for system in systems:
        entry = platforms.MANIFEST[system]
        expected.update((entry.os, entry.helper, entry.admin, entry.auditor, *entry.auditor_aliases))
        expected.add(entry.auditor_id or entry.auditor)
    assert gates._xt_platform_ids(gates.ROOT) == expected


@pytest.mark.parametrize("vendor", ['"renamed"', 'VENDOR', 'vendor=VENDOR'])
def test_invalid_extreme_vendor_fails_closed(tmp_path, vendor):
    core = tmp_path / "components/netops-core"
    # Keep one valid Extreme row so a skipped row cannot trip the empty-table guard.
    write(core, "src/netops_core/platforms.py",
          'VENDOR = "extreme"\n'
          '_PLATFORMS = (Platform("exos", "extreme", "exos"),\n'
          f'              Platform("fabric_engine", {vendor}, family="fabric_engine"))\n')
    errors = gates.gate_xt_adapter_places(core, {})
    assert any("platforms.py" in error and "vendor" in error for error in errors)


def test_unlisted_call(tmp_path):
    errors = check(tmp_path, 'host.xt_layer("read")', {})
    assert any(ROLE in error and "xt_layer" in error for error in errors)


@pytest.mark.parametrize("call", ['registry.layer(api.Family.EXTREME, "read")', 'layer(Family.EXTREME, "read")'])
def test_a_direct_registry_request_counts_as_a_call(tmp_path, call):
    assert any("xt_layer 1 > 0" in error for error in check(tmp_path, call, {}))
    assert check(tmp_path, call.replace("EXTREME", "LINUX"), {}) == []


def test_exceeded_limits(tmp_path):
    errors = check(tmp_path, 'xt_layer("one"), host.xt_layer("other")', {ROLE: (1, 1)})
    assert any("xt_layer" in error and "2 > 1" in error for error in errors)
    assert any("literal" in error and "2 > 1" in error for error in errors)


def test_direct_import_even_at_listed_place(tmp_path):
    errors = check(tmp_path, "from netops_core.plugins import xt as plugin\n"
                   "import netops_core.plugins.xt.audit", {ROLE: (9, 9)})
    for line in (1, 2):
        assert any(f"{ROLE}:{line}" in error and "netops_core.plugins.xt" in error for error in errors)


def test_lower_counts_are_advisory(tmp_path):
    output = io.StringIO()
    with redirect_stdout(output):
        assert check(tmp_path, 'host.xt_layer("two")', {ROLE: (2, 1)}) == []
    assert ROLE in output.getvalue() and "lze zpřísnit" in output.getvalue()


def test_launcher_uses_table_aliases_and_catalog_keys(tmp_path):
    path = "src/netops/main.py"
    errors = check(tmp_path, 'names = ("other", "catalog", "two", "one.example")', {}, path)
    assert any(path in error and "literal" in error and "2 > 0" in error for error in errors)
