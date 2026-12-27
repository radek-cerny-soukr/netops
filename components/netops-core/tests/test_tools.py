"""Contracts shared by the tool host and role implementations."""

import json
from types import SimpleNamespace

import pytest

from netops_core import config, tools


def test_publication_requires_implementation_and_current_capture_scope():
    def backup(auth, arguments):
        raise AssertionError("Publication must not run a backup")

    def changes(plan, arguments, cancelled, deadline):
        raise AssertionError("Publication must not read history")

    def capture_plan(scope, arguments):
        raise AssertionError("Publication must not run the planner")

    package = SimpleNamespace(TOOLS={"history_changes": changes, "config_backup": backup})
    packages = dict.fromkeys(("history_capture", "history_changes", "config_backup"), package)
    assert tools.published(packages) == {"config_backup"}
    assert tools.implementation("config_backup", packages) is backup
    package.PLANNERS = {"history_capture": capture_plan}
    assert tools.planner("history_changes", packages) is capture_plan
    assert tools.implementation("history_changes", packages) is changes
    assert tools.published(packages) == {"history_changes", "config_backup"}
    assert tools.unpublished(packages) == tools.NEW_TOOLS - {"history_changes", "config_backup"}


def test_selection_and_reservations():
    assert tools.selection_tool("client_inventory")
    assert tools.disk_mode("topology", {})
    assert not tools.live_multi_target("topology", {})
    assert tools.live_multi_target("topology", {"source": "live"})
    assert tools.multi_target_command_cap("topology") == 10
    assert tools.multi_target_command_cap("topology", overrides={"topology": 27}) == 27
    assert tools.multi_target_command_cap("history_capture", overrides={"topology": 27}) == 16


def test_inventory_group_validation_is_shared():
    assert tools.valid_inventory_group is config.valid_inventory_group
    assert tools.target_inventory_groups is config.target_inventory_groups


def test_selection_arguments():
    assert tools.target_inventory_groups({}) == frozenset()
    assert tools.target_inventory_groups({"inventory_groups": ["east"]}) == {"east"}
    for groups in ([], ["east", "east"], ["switch"], ["invalid group"], [1]):
        assert tools.target_inventory_groups({"inventory_groups": groups}) is None
    assert tools.valid_kind("clients_2")
    assert tools.valid_since("1h") and not tools.valid_since("0h")
    assert tools.valid_utc("2024-02-29T12:00:00.1Z")
    assert not tools.valid_since("2025-02-29T12:00:00Z")
    assert tools.valid_snapshot_id("cfg_" + "a" * 32)
    assert tools.valid_sha256("f" * 64)


def test_progress_binding_and_step_limits():
    events = []

    async def sink(done, total, message):
        pass

    token = tools.bind(lambda *event: events.append(event))
    transport = tools.bind_transport(sink)
    try:
        assert tools.transport() is sink
        steps = tools.Steps("triage_health", total=1)
        steps.read("first")
        steps.read("extra")
        tools.report(2, 2, "finished")
    finally:
        tools.unbind_transport(transport)
        tools.unbind(token)
    assert tools.transport() is None
    tools.report(3, 3, "ignored")
    assert events == [(0, 1, "triage_health: 0 of at most 1 reads (started)"),
                      (1, 1, "triage_health: 1 of at most 1 reads (first)"),
                      (1, 1, "triage_health: 1 of at most 1 reads (extra)"),
                      (2, 2, "finished")]
    assert tools.PROGRESS_TOOLS == tools.TRIAGE_PROGRESS | tools.TARGET_PROGRESS == set(tools.TRIAGE_READS)


def test_progress_channel_failure_does_not_interrupt_steps():
    def broken(*args):
        raise OSError

    token = tools.bind(broken)
    try:
        steps = tools.Steps("triage_routing")
        steps.read("route")
        assert (steps.done, steps.total) == (1, 5)
    finally:
        tools.unbind(token)


def test_page_roundtrip_preserves_order_and_cleaned_content():
    page = dict(ok=True, offset=0, text="data", total_bytes=8, returned_bytes=4,
                next_offset=4, complete=False, content_sha256="b" * 64)
    metadata = tools.page_metadata(page)
    result = {"structuredContent": page, "content": [{"type": "text", "text": json.dumps(page)}]}
    stripped, restore = tools.strip_page_metadata(result, metadata)
    assert stripped["structuredContent"] == json.loads(stripped["content"][0]["text"]) == dict(ok=True, text="data")
    stripped["structuredContent"]["text"] = "clean"
    stripped["content"][0]["text"] = '{"ok":true,"text":"clean"}'
    restored = restore(stripped)
    for document in (restored["structuredContent"], json.loads(restored["content"][0]["text"])):
        assert list(document.items()) == list(dict(page, text="clean").items())
    assert page["text"] == "data"
    assert tools.page_metadata(dict(page, offset=True)) is None
    assert tools.page_metadata(dict(page, complete=0)) is None
    del page["complete"]
    assert tools.page_metadata(page, "config_diff") == {k: page[k] for k in tools.CONFIGURATION_PAGE_METADATA}
    assert tools.page_metadata(dict(page, filter_sha256="bad"), "config_diff") is None


def test_history_and_counter_metadata():
    fields = dict(as_of="2025-02-28T12:00:00Z", selection_sha256="a" * 64,
                  offset=1, next_offset=2, returned=1, total=3)
    assert tools.page_metadata(dict(fields, ok=True), "history_changes") == fields
    assert tools.page_metadata(dict(fields, ok=True, next_offset=1), "client_inventory") is None
    token = {"counter_baseline": "nb1.abcdefgh"}
    assert tools.page_metadata(dict(token, ok=True), "switch_read") == token
    assert tools.page_metadata(dict(token, ok=False), "switch_read") is None


@pytest.mark.parametrize("role,name,payload,failed", [
    ("helper", "ssh_read", {"ok": False}, True),
    ("helper", "ssh_read", {"ok": True}, False),
    ("admin", "admin_changeset_undo", None, True),
    ("admin", "admin_changeset_undo", {"result": "reverted"}, False),
    ("admin", "admin_changeset_undo", {"result": "reverted", "record_persisted": False}, True),
    ("admin", "admin_status", {"result": "rejected"}, False),
    ("admin", "admin_doctor", {"scope": "local", "local_ready": False}, True),
    ("admin", "admin_undo", {"kind": "secret-remove", "result": "not_removed"}, True),
])
def test_failure_classification(role, name, payload, failed):
    assert tools.tool_failed(role, name, {"structuredContent": payload}) is failed
    assert tools.tool_failed(role, name, {"isError": True}) is True
