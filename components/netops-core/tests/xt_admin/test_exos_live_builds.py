"""Switch Engine (EXOS) firmware evidence through the Admin planner and its host."""

import ast
import hashlib
import json
from pathlib import Path
from typing import get_type_hints

import pytest

from netops_admin import engine, errors, live_admin_builds, plugin_host
from netops_admin.request import parse_request
from netops_core import api, host, registry
from test_exos_plan import ADMIN, CASES, RecordedSwitch, UPDATES

VERSION = ADMIN.parent / "netops-helper/tests/fixtures/real/exos/x440g2-12p-10g4_33.7.1.6/version.txt"

# Plans and before-state verification recorded with the original build lookup.
EXPECTED = {
    "ports": "bbe52f4166419fa282f3d0cded285d28b1d6c3302b55ccb033dc8deabbaed1ff",
    "port-bounce": "28fc9535ec65444e8ce174f31c838d41faa1be08bf9cd3fe3a798a2b20a2f2e1",
    "inline-power": "b927531385f99b417cd9bef8d558fb63d0d802704bfdcef2c2f10239852ac669",
    "poe-cycle": "eda7133b83f3973081a8e563e67c083ed5f199bec879cbe94a47458fb23b89d5",
    "iproute": "98ccc24af2b6f49db493c5352bd01ca29ead1aaa33d5363df6a3249f586c2c32",
    "vrrp": "337df7b4fab94763f65c28371bce80950be8c57fba52385064d1e57f27d77cb4",
    "ospf-interface": "0527fb36b2f65e1a33243cf3b06e11539834e5a65a5c8e779e17a9925e298371",
}


def plan_for(table, **options):
    switch = RecordedSwitch(table)
    _, firmware = engine._adapters()["exos"].image_versions(VERSION.read_text())
    assert firmware == "33.7.1.6-patch1-11"
    raw = switch.query("show configuration").encode()
    key, changes, *impact = CASES[table]
    if table == "ports":
        changes = {"admin-state": "disabled"}
    body = dict(table=table, key=key, op="update" if table in UPDATES else "create", changes=changes,
                reason="Check live build evidence", user_request="Preview a switch change", request_id="switch-check-0001")
    if impact:
        body["endpoint_impact"] = impact[0]
    request = parse_request(json.dumps(body).encode())
    plan = engine.build_plan("exos", raw, request, firmware=firmware, ports=list(map(str, range(1, 13))),
                             device="sw", exos_model="X440G2-12p-10G4", **options)
    return plan, raw


@pytest.mark.parametrize("table", EXPECTED)
def test_live_build_plan(table):
    plan, raw = plan_for(table)
    check = engine.verify(plan, raw, expect="before")
    assert check["result"] == "match"
    assert plan["firmware_support"]["status"] == ("untested" if table == "inline-power" else "tested")
    # Keep the fingerprint independent of the package release.
    del plan["admin_version"]
    assert hashlib.sha256(json.dumps([plan, check], sort_keys=True).encode()).hexdigest() == EXPECTED[table]


def test_no_build_import():
    planner = registry.layer(api.Family.EXTREME, "plan.exos")
    tree = ast.parse(Path(planner.__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert node.module != "netops_admin.live_admin_builds"
            if node.module == "netops_admin":
                assert "live_admin_builds" not in {alias.name for alias in node.names}
        if isinstance(node, ast.Import):
            assert "netops_admin.live_admin_builds" not in {alias.name for alias in node.names}


def test_host_builds(monkeypatch):
    admin = plugin_host.host()
    assert "live_builds" in get_type_hints(host.AdminHost)
    builds = admin.live_builds
    assert isinstance(builds, get_type_hints(host.AdminHost)["live_builds"])
    assert builds.L3 is live_admin_builds.L3
    assert builds.versions.__wrapped__ is live_admin_builds.versions
    assert builds.support.__wrapped__ is live_admin_builds.support
    seen = []

    class Observe:
        def __getattr__(self, member):
            seen.append(member)
            return getattr(builds, member)

    monkeypatch.setattr(admin, "live_builds", Observe())
    plan_for("ports")
    assert seen == ["versions", "support"]
    seen.clear()
    plan_for("iproute")
    assert seen == ["L3", "support"]


def assert_refusal(error, code, *, from_host):
    plugin = error.__cause__
    assert isinstance(plugin, api.Rejected)
    chain = [error, plugin]
    if from_host:
        assert isinstance(plugin.__cause__, errors.Rejected)
        chain.append(plugin.__cause__)
    else:
        assert plugin.__cause__ is None
    for refusal in chain:
        assert refusal.reason_codes == [code]
        assert refusal.reasons == error.reasons
        assert refusal.reason_details == error.reason_details


def test_interim_routing_refusal():
    with pytest.raises(errors.Rejected) as caught:
        plan_for("ospf-interface", protected={"vlan": ["DATA"]})
    assert_refusal(caught.value, "exos_routing_scope", from_host=False)


def test_build_refusal(monkeypatch):
    # The evidence lookup has no refusal input. Bind a failing source through the real host.
    support = live_admin_builds.support

    def refuse(*args, **kwargs):
        if kwargs.get("function") != "the port admin state":
            return support(*args, **kwargs)
        raise errors.Rejected(["build unavailable"], reason_codes=["read_failed"], reason_details=[{"table": "ports"}])

    monkeypatch.setattr(live_admin_builds, "support", refuse)
    plugin_host.host.cache_clear()
    try:
        with pytest.raises(errors.Rejected) as caught:
            plan_for("ports")
        assert_refusal(caught.value, "read_failed", from_host=True)
    finally:
        plugin_host.host.cache_clear()
