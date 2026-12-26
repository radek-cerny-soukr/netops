"""An error of the plugin during `collect` ends as `error: ...` with the exit code of 1.0.27, never as a traceback."""

import pytest

from netops_auditor import cli, plugin_host
from netops_core import api
from test_fortiadc_collect import answers, fake, run_collect


@pytest.mark.parametrize(("error", "shown"), [
    (api.CheckError, "error: %sunavailable"), (api.CollectError, "error: %sunavailable"),
    (api.PluginError, "error: %sunavailable"),
])
@pytest.mark.parametrize("step", ["present_sections", "attach"])
def test_a_plugin_error_during_collect_is_reported(tmp_path, monkeypatch, capsys, step, error, shown):
    def fail(*args, **kwargs):
        raise error("unavailable")

    fake.install(tmp_path, monkeypatch, answers())
    layer = plugin_host.family_layer("fortiadc", "audit.cli_role")
    owner = layer.fortiadc_audit if step == "present_sections" else layer.checks_fortiadc
    monkeypatch.setattr(owner, step, fail)
    code, out, err, runs, _events = run_collect(tmp_path, capsys)
    # As in 1.0.27: a refusal of the collection is named by the completeness step, a refusal of a check is not.
    prefix = "completeness: " if step == "present_sections" and error is not api.CheckError else ""
    assert code == cli.EXIT_ERROR and out == "" and not runs
    assert err.startswith(shown % prefix) and "Traceback" not in err
