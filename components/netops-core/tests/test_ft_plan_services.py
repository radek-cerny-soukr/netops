"""Synthetic FortiOS examples derived from Admin's NTP, SD-WAN and IPv6 tests."""
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest

from netops_core.api import Rejected
from netops_core.plugins.ft.plan import (
    fortios, fortios_ntp as clock, fortios_path_profiles as paths, fortios_tab_ipv6 as ipv6,
    fortios_tab_ntp as ntp, fortios_tab_services as services, fortios_tables,
)


def test_registered_tables():
    modules = (paths, ipv6, ntp, services)
    registry = fortios_tables.build({module.__name__: module.TABLES for module in modules})
    assert len(registry) == 13
    assert registry[ntp.SERVER].parent == (ntp.TABLE, ntp.SECTION)
    assert registry[ntp.SERVER].readback_command({"key": "-:7"}) == "show system ntp"
    assert registry[paths.MEMBERS].readback_command({"key": "-:1"}) == "show system sdwan"
    assert registry[services.RANGE].prechecks is services.range_prechecks


def test_ntp_server_roundtrip():
    root = fortios.parse_snapshot("config system ntp\nset type custom\nend\n")
    state = {"server": "2001:db8::1"}
    plan = {"key": "-:7", "predicted": {"after": state}}
    lines = ntp.render_server(None, "create", "-:7", state, [])
    lines.insert(1, "set type custom")
    text = "\n".join(lines)
    ntp.predict_server(root, plan)
    assert ntp.readback_signature(text) == ntp.signature(*ntp.parent(root))
    assert ntp.readback_server(text, plan) == state
    with pytest.raises(Rejected) as exc:
        ntp.server_prechecks(SimpleNamespace(root=root), None, "delete", "-:7", state, None, {}, "-:7", False)
    assert exc.value.reason_codes == ["fortios_ntp_last_server"]
    with pytest.raises(Rejected, match="invalid IPv6"):
        ntp.server_prechecks(None, None, "create", "-:8", None, {"server": ":::"}, {}, None, False)


@pytest.mark.parametrize("module, section", [(paths, "system sdwan"), (ntp, "system ntp")])
@pytest.mark.parametrize("body", ["--More--", "edit 1"])
def test_incomplete_readback(module, section, body):
    with pytest.raises(Rejected) as exc:
        module._readback(f"config {section}\n{body}\nend")
    assert exc.value.reason_codes == ["fortios_service_readback_unreadable"]


def test_sdwan_member_order_and_readback():
    hooks = paths.TABLES[paths.MEMBERS]
    attrs = {"gateway": "192.0.2.1", "interface": "wan1"}
    lines = hooks.render(None, "create", "-:1", attrs, [])
    assert lines[3:5] == ['set interface "wan1"', "set gateway 192.0.2.1"]
    assert hooks.readback_parse("\n".join(lines), {"key": "-:1"}) == attrs


def test_invalid_addresses():
    assert ipv6._address6_fields({"type": "iprange", "start-ip": "bad", "end-ip": "::1"}) == [
        "the IPv6 range bounds are not IPv6 addresses"]
    assert services._address("bad") is None


def test_range_requires_parent_profile():
    root = fortios.parse_snapshot("config system dhcp server\nedit 7\nnext\nend\n")
    with pytest.raises(Rejected) as exc:
        services.range_prechecks(SimpleNamespace(root=root), None, "delete", "7:1", {}, None,
                                 {}, None, False, profiles=SimpleNamespace(load_profiles=dict))
    assert exc.value.reason_codes == [services.SCOPE]


def test_clock_unreadable_before_write():
    events = []
    execution = SimpleNamespace(step=lambda rt, record, name, *args: events.append(name),
                                spec=lambda record: {}, finish=lambda rt, record, result, why: result)
    access = SimpleNamespace(query=lambda command: "--More--")
    adapter = SimpleNamespace(remove_safeguard=lambda *args: False)
    result = clock.clock_checkpoint(SimpleNamespace(monotonic=lambda: 0), access, {}, {}, None, None,
                                    host=SimpleNamespace(execute=execution), exec_fortios=adapter, phase="before-write")
    assert result == "unknown"
    assert events == ["ntp_clock_unverified", "change_not_written", "safeguard_removal_unverified"]


def test_clock_rejects_elapsed_schedule():
    now = clock.utc_now()
    with pytest.raises(Rejected) as exc:
        clock.Clock(now, ZoneInfo("UTC"), now, 0).schedule(-1)
    assert exc.value.reason_codes == ["fortios_ntp_clock_unreadable"]
    assert not clock.autod_pending("", {}, "invalid")
    assert not clock.autod_fired("", {}, "invalid")


def test_settlement_checks_both_accounts_and_readback():
    text = "config system ntp\nset type fortiguard\nend\n"
    replies = {clock.ZONE: 'set timezone "UTC"', clock.STATUS: "System time: Tue Dec 15 12:00:00 2026"}
    access = SimpleNamespace(query=replies.__getitem__, snapshot=lambda: text, check_query=lambda command: text)
    runtime = SimpleNamespace(monotonic=lambda: 0)
    record = {"safeguard": {"timezone": "UTC", "fire_at": "2026-12-15 11:59:00",
                            "fire_at_utc": "2026-12-15T11:59:00+00:00", "clock_offset_seconds": 0}}
    steps = []
    deadline = SimpleNamespace(read=lambda conn, func, *args: func(conn, *args))
    execute = SimpleNamespace(Deadline=lambda *args: deadline, EXPIRY_WAIT_LIMIT_SECONDS=30,
                              step=lambda rt, rec, name, *args: steps.append(name),
                              finish=lambda rt, rec, result, why, **kw: (result, kw.get("block")))
    adapter = SimpleNamespace(safeguard_state=lambda *args: "fired-completed", safeguard_absent=lambda *args: True)
    accounts = SimpleNamespace(observe=lambda rt, mod, conn, dev, raw: (mod, raw),
                               match=lambda rec, observed: observed == (adapter, text))
    engine = SimpleNamespace(verify=lambda plan, raw, expect: {"result": "match" if expect == "before" else "diff"})
    host = SimpleNamespace(execute=execute, admin_accounts=accounts, engine=engine)
    assert clock.settle(runtime, access, record, {}, None, host=host, exec_fortios=adapter) == ("reverted", False)
    assert steps == ["ntp_safeguard_completed"]
    access.check_query = lambda command: "--More--"
    assert clock.settle(runtime, access, record, {}, None, host=host, exec_fortios=adapter) == ("unknown", None)
    assert steps[-1] == "ntp_safeguard_unverified"
