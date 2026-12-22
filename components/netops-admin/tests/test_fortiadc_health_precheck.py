"""FortiADC vs_stat health parsing and its read through the PTY (the profile pool-member path reads it the same way)."""
from __future__ import annotations

from netops_core import api as plugin_api
from pathlib import Path

import pytest
from fake_fortiadc import CHECK_ACCOUNT_REFUSAL

from types import SimpleNamespace

from netops_admin import access
from netops_core.plugins.ft.plan import fortiadc

REFUSED = CHECK_ACCOUNT_REFUSAL
MEASURED_VS_STAT = (Path(__file__).with_name("fortiadc_vs_stat_767_0676.txt")).read_text()


def test_measured_vs_stat_of_767_0676_parses_both_members_up():
    assert fortiadc.parse_vs_stat(MEASURED_VS_STAT) == {1: "UP", 2: "UP"}


@pytest.mark.parametrize("text", [REFUSED, "", "\n\n", "availability: HEALTHY\n", "garbage line\n",
                                  "availability: HEALTHY\n id:1 hc_state:MAYBE\n",
                                  "availability: HEALTHY\n hc_state:UP\n",
                                  "availability: HEALTHY\n id:1 hc_state:UP\n id:1 hc_state:UP\n",
                                  "availability: HEALTHY\navailability: HEALTHY\n id:4 hc_state:UP\n",
                                  "availability: HEALTHY\n id:1 hc_state:UP\n id:4 hc_state:UP\nCommand fail. Return code is -284\n"])
def test_unreadable_or_refused_vs_stat_is_not_parsed(text):
    with pytest.raises(plugin_api.Rejected) as caught:
        fortiadc.parse_vs_stat(text)
    assert "health of the pool members cannot be read" in caught.value.reasons[0]


def pty_access(monkeypatch, body=MEASURED_VS_STAT.encode() + b"\n", rc=0, error=None):
    from contextlib import nullcontext

    calls = []

    def run(command, **_options):
        calls.append(command)
        if error:
            raise access.session.SessionError("fixture transport ended without a prompt", code=error)
        return SimpleNamespace(rc=rc, stdout=body, continuation=False, context=None)

    shell = SimpleNamespace(run=run, context=None, _closed=False)
    monkeypatch.setattr(access.session, "fortinet_session", lambda *_args, **_options: nullcontext(shell))
    handle = access.DeviceAccess.__new__(access.DeviceAccess)
    handle.device = SimpleNamespace(name="fixture", address="192.0.2.1", check_address=None, port=22, platform="fortiadc")
    handle.credential = SimpleNamespace(login="admin")
    handle.check_credential = SimpleNamespace(login="netops-read")
    return handle, calls


def test_measured_vs_stat_body_from_the_pty_is_used_in_precheck(monkeypatch):
    handle, calls = pty_access(monkeypatch)
    assert fortiadc.read_health(handle, "VS_APP_HTTP") == {1: True, 2: True}
    assert calls == ["diagnose server-load-balance vs_stat vdom root vs VS_APP_HTTP"]


@pytest.mark.parametrize("body", [b"", REFUSED.encode(), b"garbage line\n",
                                  MEASURED_VS_STAT.encode() + REFUSED.encode()],
                         ids=["empty", "refused", "unknown", "partial-then-refused"])
def test_empty_refused_or_unrecognised_pty_body_refuses_the_health_read(monkeypatch, body):
    handle, _ = pty_access(monkeypatch, body=body)
    with pytest.raises(plugin_api.Rejected) as caught:
        fortiadc.read_health(handle, "VS_APP_HTTP")
    assert "health of the pool members cannot be read" in caught.value.reasons[0]


@pytest.mark.parametrize("error", ["output_limit", "disconnected", "idle_timeout"])
def test_vs_stat_without_a_complete_pty_frame_refuses_the_health_read(monkeypatch, error):
    handle, _ = pty_access(monkeypatch, error=error)
    with pytest.raises(plugin_api.Rejected):
        fortiadc.read_health(handle, "VS_APP_HTTP")


def test_vs_stat_with_a_rejected_pty_result_refuses_the_health_read(monkeypatch):
    handle, _ = pty_access(monkeypatch, rc=1)
    with pytest.raises(plugin_api.Rejected):
        fortiadc.read_health(handle, "VS_APP_HTTP")
