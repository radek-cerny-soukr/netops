"""Only the active planner's dependency closure may be loaded by its consumers."""
from pathlib import Path
import runpy


def test_adapter_importing_a_planner_with_interim_dependencies(tmp_path, monkeypatch):
    gates = runpy.run_path(str(Path(__file__).parents[1] / "support/check_gates.py"))
    core = tmp_path / "components/netops-core"
    package = core / "src/netops_core/plugins/xt"
    role = core.parent / "netops-admin/src/netops_admin"
    for folder in (package / "adapter", package / "plan", role):
        folder.mkdir(parents=True)
        (folder / "__init__.py").touch()
    for folder in (package, package.parent, package.parent.parent):
        (folder / "__init__.py").touch()
    (role / "active.py").touch()
    (role / "other.py").touch()
    planner = package / "plan/example.py"
    planner.write_text("from netops_admin import active\n")
    row = (1, "netops_admin.active", "remove")
    gate = gates["gate_runtime"]
    monkeypatch.setitem(gate.__globals__, "XT_INTERIM",
                        ((planner.relative_to(tmp_path).as_posix(), "add", "remove", (row,)),))
    adapter = package / "adapter/example.py"
    source = "from ..plan import example\n"
    adapter.write_text(source)
    assert gate(core) == []
    adapter.write_text(source + "from netops_admin import other\n")
    assert any("forbidden module: netops_admin.other" in message for message in gate(core))
