"""FortiOS planning contracts independent of the installed table groups."""
import json
from dataclasses import replace
from functools import partial
from types import SimpleNamespace

import pytest

from netops_core.api import Rejected
from netops_core.plugins.ft.plan import (
    fortios_ap as ap,
    fortios_lease as lease,
    fortios_scoped_actions as actions,
    fortios_tables as tables,
    fortios_write_scope as scope,
)
from netops_core.profile_request import Request, parse_request


def test_vdom_plan_and_command_scope():
    request = Request(None, "firewall address", "update", "office", {}, "edit", "edit", "request-1")
    scope.require_request("blue", request)
    commands = scope.wrap("blue", ["config firewall address", "end"])
    assert commands == ["config vdom", 'edit "blue"', "config firewall address", "end", "end"]
    assert scope.is_scoped_block(commands, "blue", scope.VDOM_TABLES)
    assert not scope.is_scoped_block(commands, "red", scope.VDOM_TABLES)
    with pytest.raises(Rejected) as exc:
        scope.require_request("blue", replace(request, table="system admin"))
    assert exc.value.reason_codes == ["fortios_vdom_scope"]
    with pytest.raises(Rejected) as exc:
        scope.require_plan(SimpleNamespace(vdom="red"), {"platform": "fortios", "vdom": "blue"})
    assert exc.value.reason_codes == ["fortios_vdom_scope"]


def test_hooks_and_excluded_attribute_refusal():
    item = tables.TableHooks("example", excluded=("private-*",), changeset_step=True)
    tables.validate(item, frozenset())
    with pytest.raises(tables.RegistryError, match="secret_attrs"):
        tables.validate(replace(item, secret_attrs=("slot",)), frozenset())
    entry = SimpleNamespace(attrs={"private-field": "hidden-value"}, sub={})
    with pytest.raises(Rejected) as exc:
        tables.plan_scope(None, item, None, "update", "office", entry, {})
    assert exc.value.reason_codes == ["fortios_service_scope"]
    assert exc.value.reasons == ["the configuration read by the plan holds attributes Admin does not manage: private-field"]


def test_lease_prediction_protection_and_readback():
    target = lease.target(lease.TABLE, "192.0.2.1", {})
    row = dict(ip=target.ip, interface="lan", mac="00:00:5e:00:53:01", server_id="1", detail="")
    other = dict(row, ip="192.0.2.2", mac="00:00:5e:00:53:02")
    before = lease.state({"leases": [row, other]}, target)
    after, _ = lease.prediction(target, before)
    assert after == {"target": target.ip, "leases": [other]}
    plan = {"predicted": {"after": after}}
    assert lease.readback(plan, after)[0]
    assert not lease.readback(plan, before)[0]
    with pytest.raises(Rejected) as exc:
        lease.prediction(target, before, {"lan"})
    assert exc.value.reason_codes == ["clear_protected_target"]


def test_station_target():
    assert ap.station_target("00:00:5e:00:53:AA", {}).key == "00:00:5e:00:53:aa"
    with pytest.raises(Rejected) as exc:
        ap.station_target("01:00:5e:90:10:aa", {})
    assert exc.value.reason_codes == ["clear_invalid_target"]


def test_runtime_plan_and_undo_through_bound_parser():
    ip = "192.0.2.1"
    entry = {"expiry-seconds": 60, "cause": "ADMIN"}
    plan = dict(table=actions.QUARANTINE, key=ip, op="create", safeguard_id=None,
                predicted={"before": None, "after": entry},
                commands=["diagnose user banned-ip add src4 192.0.2.1 60 admin"],
                inverse=["diagnose user banned-ip delete src4 192.0.2.1"])
    actions.check_plan(plan)
    with pytest.raises(Rejected) as exc:
        actions.check_plan(dict(plan, inverse=[]))
    assert exc.value.reason_codes == ["clear_invalid_target"]
    requests = SimpleNamespace(parse_request=partial(
        parse_request, loads=lambda raw, label: json.loads(raw), parse_operations=None, reject=Rejected))
    record = dict(device="edge", change_id="change-1", readback={"entry": entry})
    undo, expected = actions.undo_request(record, plan, "restore", request=requests)
    assert expected == entry
    assert undo == Request("edge", "banned-ip", "delete", ip, {}, "restore",
                           "undo of operation change-1", "undo-change-1")
    with pytest.raises(Rejected) as exc:
        actions.undo_request(dict(record, readback={}), plan, "restore", request=requests)
    assert exc.value.reason_codes == ["undo_identity_mismatch"]


def test_ban_timezone_resolution():
    assert actions.ban_zone("timezone : UTC").key == "UTC"
    with pytest.raises(Rejected) as exc:
        actions.ban_zone("timezone : Unknown/Zone")
    assert exc.value.reason_codes == ["undo_not_applicable"]
