"""Use the shared Admin simulators and their test defaults for the plugin integration cases."""
import importlib.util
from pathlib import Path
import sys

import pytest

import ft_admin_pins

_admin = Path(__file__).resolve().parents[3] / "netops-admin/tests"
sys.path.append(str(_admin))
_spec = importlib.util.spec_from_file_location("admin_test_defaults", _admin / "conftest.py")
_defaults = importlib.util.module_from_spec(_spec)
# Admin registers its own guard under the same name. Keep the module used by Core's pytest hooks.
_core_guard = sys.modules["netops_sandbox_guard"]
try:
    _spec.loader.exec_module(_defaults)
finally:
    sys.modules["netops_sandbox_guard"] = _core_guard

request_bytes = _defaults.request_bytes
admin_gate_warn_unless_set = _defaults.admin_gate_warn_unless_set
approval_off_unless_set = _defaults.approval_off_unless_set
profiles_loaded_once = _defaults.profiles_loaded_once
watch_export_status = _defaults.watch_export_status


@pytest.fixture(autouse=True, scope="session")
def pin_basetemp(tmp_path_factory):
    """Pinned outputs name the test directories relative to the base temporary directory of this run."""
    ft_admin_pins.basetemp = tmp_path_factory.getbasetemp()
