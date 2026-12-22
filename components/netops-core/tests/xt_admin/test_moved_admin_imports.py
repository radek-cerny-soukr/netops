"""Import boundaries after the Fabric Engine (VOSS) modules moved to the Extreme plugin."""

from pathlib import Path
import runpy

import pytest


@pytest.mark.parametrize("name, statement, diagnostic", [
    ("fabric_engine_l2", "from netops_core import platforms", "imports platforms from netops_core"),
    ("fabric_engine_l3", "from netops_core import platforms", "imports platforms from netops_core"),
    ("exec_fabric_engine", 'opened = plugin_host.xt_layer("identity.fabric_engine_ssh").open_session',
     "takes open_session from netops_core.plugins.xt.identity.fabric_engine_ssh through xt_layer"),
    ("fabric_engine_pair", 'ssh = plugin_host.xt_layer("identity.fabric_engine_ssh")',
     "takes fabric_engine_ssh from netops_core.plugins.xt.identity through xt_layer"),
], ids=["fabric_engine_l2", "fabric_engine_l3", "exec_fabric_engine", "fabric_engine_pair"])
def test_former_admin_path_rejects_import(tmp_path, name, statement, diagnostic):
    admin = Path(__file__).resolve().parents[3] / "netops-admin"
    gates = runpy.run_path(str(admin / "tests/support/check_gates.py"))
    relative = f"src/netops_admin/{name}.py"
    assert not (admin / relative).exists()
    module = tmp_path / relative
    module.parent.mkdir(parents=True)
    module.write_text(statement + "\n", encoding="utf-8")
    errors = gates["import_errors"](tmp_path)
    assert any(error.startswith(f"{relative}:1 {diagnostic}") for error in errors), errors


def test_executor_uses_identity_prompt():
    from netops_core import api, registry

    executor = registry.layer(api.Family.EXTREME, "adapter.exec_fabric_engine")
    ssh = registry.layer(api.Family.EXTREME, "identity.fabric_engine_ssh")
    assert executor.Prompt is ssh.Prompt
