"""The published result schemas of history_capture and config_backup against replies of the real server.

The ``history`` fixture and ``test_config_diff_ios_family._call`` check every successful reply of both tools in the
whole suite with ``support.result_schema.check``. This module adds the shapes a client sees behind the gateway, the
strict disclosure, the masked values and the paging cursor.
"""

import asyncio
import copy
from dataclasses import replace

from jsonschema import Draft202012Validator
import pytest

from history_support import exos, history, structured  # noqa: F401
from netops import gateway
from netops_core import security_modes
from netops_helper import configuration, disclosure, engine, server
from netops_helper.history import store
from support import result_schema
from test_config_backup import (  # noqa: F401
    archive_paths, call, capture_specs, small_store,
)
from test_config_diff_ios_family import env  # noqa: F401
from test_config_history_fortios import fortios_spec  # noqa: F401
from test_fortiadc_adc_health import adc_spec  # noqa: F401

# The gateway adds these to the replies of every tool; tools/list does not name them.
GATEWAY_FIELDS = {"security_modes", "disclosure_summary"}
STRICT = disclosure.Input({"schema": security_modes.SCHEMA})


def delivered(name, reply, mode):
    """The reply as the gateway delivers it, checked like a client and for undescribed fields."""
    message = {"jsonrpc": "2.0", "id": 1, "result": copy.deepcopy(reply)}
    modes = security_modes.resolve(security_modes.Config({"schema": security_modes.SCHEMA, "disclosure": mode},
                                                         None, None, True))
    assert gateway.with_security_modes(message, modes)
    result = message["result"]["structuredContent"]
    schema = result_schema.published()[name]
    Draft202012Validator(schema).validate(result)
    if name in result_schema.DESCRIBED:
        own = {key: value for key, value in result.items() if key not in GATEWAY_FIELDS}
        Draft202012Validator(result_schema.closed(schema)).validate(own)
    return result


@pytest.mark.parametrize("name", result_schema.DESCRIBED)
def test_published_schema_describes_every_object(name):
    schema = result_schema.published()[name]
    Draft202012Validator.check_schema(schema)
    assert result_schema.generic(schema) == []
    # The gateway adds its own fields, and FastMCP drops an undeclared key of a closed type.
    assert all(node["additionalProperties"] is True for _, node in result_schema.nodes(schema)
               if "properties" in node)


def test_published_schema_names_required_and_optional_fields():
    capture = result_schema.published()["history_capture"]
    assert set(capture["required"]) == {"status", "started_at", "finished_at", "selection", "devices", "pending",
                                        "retention"}
    device = capture["properties"]["devices"]["items"]
    assert set(device["properties"]) - set(device["required"]) == {"reason"}
    unit = device["properties"]["units"]["items"]
    assert set(unit["properties"]) - set(unit["required"]) == {"managed_switch", "captured_at", "reason"}
    stored = result_schema.published()["config_backup"]
    assert set(stored["required"]) == {"ok", "target", "platform", "status"}


@pytest.mark.parametrize("mode", ["strict", "standard"])
def test_capture_pages_fit_the_schema_behind_the_gateway(history, mode):
    history.configure(exos("exos-a", 10, groups=["lab"]), exos("exos-b", 11, groups=["lab"]))
    with disclosure.use(disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": mode})):
        first = history.call("history_capture", {"kinds": ["mac", "poe"], "limit": 1,
                                                 "inventory_groups": ["lab", "other"]})
        page = delivered("history_capture", first, mode)
        assert page["selection"]["next_after"] == "exos-a" and page["selection"]["remaining"] == 1
        assert page["selection"]["unknown_inventory_groups"] == ["other"]
        assert page["devices"][0]["missing"][0]["required"] is True
        assert (page["strict_layer"] is None) == (mode == "standard")
        last = delivered("history_capture", history.call("history_capture", {"kinds": ["mac"], "after": "exos-a"}),
                         mode)
        assert last["selection"]["next_after"] is None


def test_failed_targets_and_an_empty_store_fit_the_schema(history):
    history.configure(exos("exos-a", 10))
    result = structured(history.call("history_capture", {"targets": ["exos-a", "ghost"], "kinds": ["poe"]}))
    ghost = next(device for device in result["devices"] if device["target"] == "ghost")
    assert ghost["platform"] is None and ghost["status"] == "failed" and ghost["reason"] == "unknown_target"
    assert result["retention"]["used_bytes"] is None and result["retention"]["budget_bytes"] is None


def test_a_masked_value_stays_valid(history):
    # The credential equals a kind name: the reply masks it, so the schema must not enumerate text values.
    history.configure(exos("exos-a", 10), secret="interface")
    reply = history.call("history_capture", {"targets": ["exos-a"], "kinds": ["interface"]})
    unit, = delivered("history_capture", reply, "standard")["devices"][0]["units"]
    assert "interface" not in unit["kind"]


@pytest.mark.parametrize("env", ["exos"], indirect=True)
def test_backup_replies_fit_the_schema_behind_the_gateway(env, monkeypatch):
    actual = configuration._scoped_snapshot

    def complete_visibility(*args, **kwargs):
        snapshot = actual(*args, **kwargs)
        metadata = {**dict(snapshot.metadata), "configuration_complete": True, "visibility_limitations": ()}
        return replace(snapshot, metadata=tuple(sorted(metadata.items())))

    partial = delivered("config_backup", call(env, "config_backup"), "standard")
    assert partial["status"] == "incomplete" and partial["reason"] and partial["strict_layer"] is None
    monkeypatch.setattr(configuration, "_scoped_snapshot", complete_visibility)
    first, second = (delivered("config_backup", call(env, "config_backup"), "standard") for _ in range(2))
    assert second["status"] == "complete" and second["identical_to"] == first["snapshot_id"]
    with disclosure.use(STRICT):
        strict = delivered("config_backup", call(env, "config_backup"), "strict")
        assert strict["strict_layer"] and "retention" not in strict and "captured_at" not in strict
        monkeypatch.setattr(store, "BUDGET_BYTES", 1)
        refused = delivered("config_backup", call(env, "config_backup"), "strict")
    assert refused["ok"] is False and refused["error_code"] == "history_capacity"
    refused = delivered("config_backup", call(env, "config_backup"), "standard")
    assert refused["history_retained"] is False and "snapshot_id" not in refused


@pytest.mark.parametrize("env", ["exos"], indirect=True)
def test_an_undescribed_field_is_never_dropped_from_a_reply(env, monkeypatch):
    actual = engine.config_backup
    monkeypatch.setattr(engine, "config_backup", lambda *args: {**actual(*args), "later_field": {"kept": 1}})
    reply = asyncio.run(env["bridge"].call(server.mcp, "config_backup", {"target": "router-b", "platform": "exos"}))
    assert reply["structuredContent"]["later_field"] == {"kept": 1}


def test_client_inventory_in_the_standard_disclosure_fits_its_schema(history):
    """The gateway adds ``strict_layer: null`` to a reply without a strict layer."""
    history.configure(exos("exos-a", 10))
    structured(history.call("history_capture", {"targets": ["exos-a"], "kinds": ["mac"]}))
    reply = history.call("client_inventory", {"as_of": store.utc_text(history.clock.now)})
    assert delivered("client_inventory", reply, "standard")["strict_layer"] is None
