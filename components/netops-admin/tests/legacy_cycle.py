"""Test admission for constructing pre-1.0.14 cycle journals with the legacy runners."""
from dataclasses import replace
from functools import wraps

import pytest

from netops_admin import execute, mcp_server, oneshot, plugin_host
from netops_admin.errors import Rejected
from netops_core import api, registry
from netops_core.plugins.ar.adapter import eos_cycle
from netops_core.plugins.cs.adapter import ios_cycle

exos_poe = plugin_host.xt_layer("plan.exos_poe")


@pytest.fixture
def legacy_cycle(monkeypatch):
    planner = registry.layer(api.Family.EXTREME, "plan.exos_poe")
    current = oneshot.action_adapter
    monkeypatch.setattr(oneshot, "action_adapter",
                        lambda platform: current(platform) if platform == "fortios" else None)

    measured = execute._measured

    def legacy_measured(runtime, device, request, *, allow_lab=False):
        # The 1.0.13 bounce profiles carried live evidence for their timed implementations.
        if getattr(request, "table", None) == "port-bounce":
            return False
        return measured(runtime, device, request, allow_lab=allow_lab)

    monkeypatch.setattr(execute, "_measured", legacy_measured)
    monkeypatch.setattr(plugin_host.host().execute, "measured", plugin_host._service(legacy_measured))

    def legacy_admission(module):
        admission = module._admissible

        @wraps(admission)
        def check(runtime, name, action, *requests):
            admission(runtime, name, action, *requests)
            device = runtime.config.devices.get(name)
            if device is None:
                return
            if module is exos_poe:
                planner._margin(device, action)
            elif device.safeguard_seconds < module.required_safeguard_seconds(device, action):
                needed = module.required_safeguard_seconds(device, action)
                raise Rejected(["the legacy timer cannot cover the cycle"],
                               reason_codes=["safeguard_margin_insufficient"],
                               reason_details=[{"code": "safeguard_margin_insufficient",
                                                "required_safeguard_seconds": needed}])

        monkeypatch.setattr(planner if module is exos_poe else module, "_admissible", check)

    for module in (eos_cycle, ios_cycle, exos_poe):
        legacy_admission(module)

    exos_request = exos_poe.request
    exos_preview = exos_poe.preview
    cycle = mcp_server._cycle

    def request(*args, **kwargs):
        change = exos_request(*args, **kwargs)
        return replace(change, table="inline-power") if change.table == "poe-cycle" else change

    def preview(*args, **kwargs):
        result = exos_preview(*args, **kwargs)
        if "commands" in result:
            action = kwargs.get("action", exos_poe.ACTION)
            enable = "enable ports" if action == exos_poe.BOUNCE else "enable inline-power ports"
            result.update(operation=action, cycle_commands=[*result["commands"], f"{enable} {result['key']}"])
        return result

    def routed(runtime, body):
        module, action = cycle(runtime, body)
        if module is exos_poe and action == exos_poe.ACTION:
            body["table"] = "inline-power"
        return module, action

    monkeypatch.setattr(exos_poe, "request", request)
    monkeypatch.setattr(exos_poe, "preview", preview)
    monkeypatch.setattr(mcp_server, "_cycle", routed)
