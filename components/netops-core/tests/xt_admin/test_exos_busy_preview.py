"""Switch Engine (EXOS) preview accounting with concurrent access to the same journal."""
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest


@pytest.mark.parametrize("action", ["poe-cycle", "port-bounce"])
@pytest.mark.parametrize("entry", ["admin", "role", "host", "budget", "budget-limit"])
def test_busy_preview(tmp_path, action, entry):
    subprocess.run([sys.executable, "-B", __file__, str(tmp_path), action, entry], check=True)


def check_busy_preview(path, action, entry):
    from netops_admin import errors, mcp_server, plugin_host
    from netops_admin.request import parse_request
    from netops_core import api
    from netops_core.domain import Role
    from netops_core.host import current_host
    from test_exos_oneshot_endpoints import Port3Switch, poe_runtime

    device = Port3Switch()
    runtime = poe_runtime(path, device)
    body = dict(device="sw", table=action, op="update", key="3", changes={"admin-state": "disabled"},
                reason="endpoint maintenance", user_request="restart the endpoint on port 3",
                request_id="exos-busy-preview", endpoint_impact="3")
    request = parse_request(json.dumps(body).encode())
    before = runtime.store.rejections_since(0)
    if entry == "budget-limit":
        runtime.config.limits["rejections_per_hour"] = 1
        runtime.store.note_rejection(runtime.store.budget_now())
        result = mcp_server.exos_poe.preview(runtime, "sw", request, action=action)
        assert result["result"] == "rejected" and result["reason_codes"] == ["budget_exhausted"]
        assert runtime.store.rejections_since(0) == 1
    elif entry == "budget":
        # Exercise the raised case as well as the refusal returned by preflight.
        error = errors.BudgetExhausted(["hourly limit"])
        with patch.object(runtime.store, "lock", side_effect=error):
            with pytest.raises(errors.BudgetExhausted) as caught:
                mcp_server.exos_poe.preview(runtime, "sw", request, action=action)
        assert caught.value is error and runtime.store.rejections_since(0) == before
    else:
        with runtime.store.lock("sw"):
            if entry == "admin":
                with patch.object(mcp_server, "configured_runtime", return_value=runtime):
                    result = mcp_server._admin_preview("sw", body)
                assert result["result"] == "rejected"
                assert result["reasons"] == ["another operation holds the device lock"]
                assert runtime.store.rejections_since(0) == before + 1
            elif entry == "role":
                with pytest.raises(errors.DeviceBusy) as caught:
                    mcp_server.exos_poe.preview(runtime, "sw", request, action=action)
                assert type(caught.value) is errors.DeviceBusy
                assert caught.value.reasons == ["another operation holds the device lock"]
                assert runtime.store.rejections_since(0) == before + 1
            else:
                with plugin_host.converting():
                    with pytest.raises(errors.DeviceBusy) as caught:
                        current_host(Role.ADMIN).execute.preview_plan(runtime, "sw", request, action=action)
                    assert isinstance(caught.value, errors.Rejected)
                    assert not isinstance(caught.value, (api.Rejected, errors.BudgetExhausted))
                    assert plugin_host.to_api(caught.value) is caught.value
                assert runtime.store.rejections_since(0) == before
    assert not device.applied_blocks


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "netops-admin/tests"))
    from netops_admin import gate

    gate._FALLBACK["input"] = gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": "warn"})
    check_busy_preview(Path(sys.argv[1]), *sys.argv[2:])
