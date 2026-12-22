"""Retired FortiADC member CLI commands cannot reach a device or issue an unaudited plan."""
from importlib.util import find_spec
import json

import pytest

from netops_admin import cli, config
from netops_core.plugins.ft.plan import fortiadc


def test_the_retired_direct_member_writers_are_absent():
    assert find_spec("netops_admin.fortiadc_member") is None
    assert not hasattr(fortiadc, "_write")


@pytest.mark.parametrize(("command", "flags"), [
    ("pool-member", ["--status", "maintain"]),
    ("pool-member-add", ["--real-server", "backend", "--service-port", "2525"]),
    ("pool-member-remove", []),
])
@pytest.mark.parametrize("approval", [[], ["--preview"], ["--expect-plan-sha256", "a" * 64]],
                         ids=["without-approval", "legacy-preview", "approved-legacy-plan"])
def test_retired_command_refuses_before_opening_device(monkeypatch, capsys, command, flags, approval):
    def unexpected_config(_path):
        pytest.fail("a retired command must refuse before loading configuration")

    monkeypatch.setattr(config, "load_config", unexpected_config)
    argv = [command, "--config", "unused", "--device", "adc", "--pool", "pool", "--member", "13",
            *flags, *approval]
    assert cli.main(argv) == cli.EXIT_REJECTED
    result = json.loads(capsys.readouterr().out)
    assert result["result"] == "rejected"
    reason, = result["reasons"]
    assert f"admin {command} is retired" in reason
    assert "admin preview and admin apply" in reason
    assert "docs/admin-configuration.md#fortiadc-pool-member" in reason
    assert "plan_sha256" not in result
