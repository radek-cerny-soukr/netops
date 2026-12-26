"""The preview of a Linux change names its way back: the rollback_evidence of the profile, as on every platform.

Each preview is made by the product on the simulated host; the plan, its hash and the journal do not hold the text.
"""
from __future__ import annotations

import hashlib
import json

import pytest

pytest.importorskip("fastmcp")

from netops_admin import approval, execute, plugin_host  # noqa: E402
from netops_admin.profiles import load_profiles  # noqa: E402

from test_admin_approval import enforced  # noqa: E402,F401
from test_approval_listing import listed, request_body  # noqa: E402,F401
from test_linux_accounts import LOGIN, staged_key  # noqa: E402
from test_linux_admin import DEVICE, approved, enrolled, fake, request, runtime  # noqa: E402,F401
from test_linux_firewall import RULE  # noqa: E402

linux_accounts = plugin_host.lx_layer("plan.linux_accounts")
linux_admin = plugin_host.lx_layer("adapter.linux_admin")
KEY = LOGIN + ":work"
CREATED = {
    "ip-address": ("eth1:192.0.2.20/24", {}),
    "vlan": ("eth1.42", {}),
    "static-route": ("203.0.113.192/27", {"via": "192.0.2.1", "interface": "eth1"}),
    "ntp-server": ("192.0.2.123", {}),
    "syslog-host": ("192.0.2.50", {"port": 514, "protocol": "udp"}),
    "firewall-rule": ("web", RULE),
    "local-user": (LOGIN, {}),
    "ssh-key": (KEY, {}),
}


@pytest.fixture(autouse=True)
def check_entries(fake):  # noqa: F811
    fake.update(check_sudo=[linux_admin.CHECK_SUDO_ENTRY, linux_admin.CHECK_NFT_ENTRY, linux_accounts.CHECK_ENTRY])


def text(table):
    return load_profiles()["linux", table].rollback_evidence


def test_every_table_of_the_profiles_is_covered():
    assert set(CREATED) == {table for platform, table in load_profiles() if platform == "linux"}


@pytest.mark.parametrize("table", CREATED)
def test_the_preview_and_the_approval_listing_return_the_text_of_the_profile(runtime, fake, listed, table):  # noqa: F811
    key, changes = CREATED[table]
    if table == "ssh-key":
        assert approved(runtime, request("local-user", "create", LOGIN))["result"] == "confirmed"
        staged_key(fake)
    item = request(table, "create", key, changes)
    answer, summary = listed(runtime, "admin_preview", request_body(DEVICE, item))
    assert answer["rollback_evidence"] == summary["rollback_evidence"] == text(table)
    # the operator CLI uses the same preview
    direct = execute.preview(runtime, DEVICE, item)
    assert direct["rollback_evidence"] == text(table)
    # the hash is the one of the plan, which does not hold the text
    plan = {name: value for name, value in direct["plan"].items() if name != "plan_sha256"}
    assert "rollback_evidence" not in plan
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    assert hashlib.sha256(canonical).hexdigest() == direct["plan_sha256"] == answer["plan_sha256"]
    # nor does the journal of the approved change
    record = execute.apply(runtime, DEVICE, item, expected_plan_sha256=answer["plan_sha256"])
    assert record["result"] == "confirmed", record.get("reason_codes")
    assert record["plan"] == direct["plan"]
    assert "rollback_evidence" not in json.dumps(runtime.store.operation(record["change_id"]))
    undo = execute.preview_undo(runtime, record["change_id"], "return", endpoint_impact=key)
    assert undo["result"] == "ready" and undo["rollback_evidence"] == text(table)
    assert "rollback_evidence" not in undo["plan"]


def test_a_summary_over_the_limit_keeps_the_way_back(runtime, listed, monkeypatch):  # noqa: F811
    monkeypatch.setattr(approval, "MAX_SUMMARY_BYTES", 100)
    key, changes = CREATED["ntp-server"]
    _answer, summary = listed(runtime, "admin_preview",
                              request_body(DEVICE, request("ntp-server", "create", key, changes)))
    assert summary["truncated"] is True and summary["rollback_evidence"] == text("ntp-server")
