"""Small rewirings of the Helper onto the Core and the Fortinet plugin."""
import itertools

import pytest

from netops_core import tools
from netops_helper import engine, plugin_host, registry, sources


def test_the_plan_argument_error_of_the_role_is_the_cores():
    assert registry.PlanArgumentError is tools.PlanArgumentError
    error = registry.PlanArgumentError("kind", "hint")
    assert (error.field, error.hint, str(error)) == ("kind", "hint", "kind") and isinstance(error, ValueError)


def _released_needs_fortios_scope(item):
    # H/sources.py of 1.0.23.
    return item["profile"] == "fortinet" and (
        item["transport"] == "https" or item["query"] != "system_status")


def test_the_scope_rule_of_the_plugin_is_the_released_rule_of_the_role():
    """Decision 3.10 (the plan's `needs_fortios_scope` is the plugin's, the role's copy is deleted): the same answer
    for every profile, transport and query that a planned source can carry."""
    profiles = ("fortinet", "fortiadc", "linux", "cisco_ios", "exos", "ruckus_unleashed", "")
    transports = ("ssh", "https", "snmp", "")
    queries = ("system_status", "interface", "sdwan_health", "")
    for profile, transport, query in itertools.product(profiles, transports, queries):
        item = {"profile": profile, "transport": transport, "query": query, "parameters": {}}
        assert sources._fortinet().needs_fortios_scope(item) is _released_needs_fortios_scope(item), item
    assert sources._fortinet().needs_fortios_scope({"profile": "fortinet", "transport": "ssh", "query": "interface"}) is True
    assert sources._fortinet().needs_fortios_scope({"profile": "fortinet", "transport": "ssh", "query": "system_status"}) is False


@pytest.mark.parametrize("reason,platform,fragment", [
    ("identity_refused", "fortinet", "refused the identity command"),
    ("identity_os_mismatch", "fortinet", "did not identify itself as the selected product (fortios)"),
    ("junos_non_els_identity_unqualified", "juniper_junos", "did not identify itself as the selected product"),
])
def test_a_refused_identity_is_translated_by_its_reason_not_by_its_text(reason, platform, fragment):
    from netops_core.plugins.ft.identity.scope import ProductIdentityRefused

    refused = ProductIdentityRefused(platform, 3, reason)
    # The text of the plugin's message is of no use: whatever it says, the role's error is built from the fields.
    refused.args = ("a text that names no reason",)
    with pytest.raises(engine._ProductIdentityError) as raised:
        with plugin_host.converting():
            raise refused
    assert raised.value.rc == 3 and fragment in str(raised.value)
    assert str(raised.value) == str(engine._ProductIdentityError(platform, 3, reason))
    assert raised.value.__cause__ is refused


def test_the_triage_parsers_of_the_host_refuse_with_the_errors_the_plugin_catches():
    """The plugin's triage catches `api.Unparsed`; the role's parsers raise their own classes of the same text, and the
    host group of the production adapter turns them into the api ones (identity: `api.UnsupportedPlatform`)."""
    from netops_core import api
    from netops_helper import triage_health

    group = plugin_host.host().triage_health
    with pytest.raises(triage_health.UnsupportedPlatform) as role:
        triage_health.identity("not a status")
    with pytest.raises(api.UnsupportedPlatform) as refused:
        group.identity("not a status")
    assert str(refused.value) == str(role.value) and refused.value.__cause__ is not None
    with pytest.raises(triage_health.Unparsed):
        triage_health.ha_status("")
    with pytest.raises(api.Unparsed):
        group.ha_status("")
    assert group.vdom_scope("") == triage_health.vdom_scope("")


def test_the_overview_model_of_the_role_is_the_cores_with_the_released_values():
    from netops_core import domain_schema
    from netops_core.read import query as core_query
    from netops_helper.overview import model
    from netops_helper.query_catalog import model as catalog_model

    assert model.ReadSpec is domain_schema.ReadSpec and model.Scope is domain_schema.Scope
    assert model.ReadResult is domain_schema.ReadResult and model.DeviceFacts is domain_schema.DeviceFacts
    # The released values of H/overview/model.py (1.0.23).
    assert (model.MAX_TARGETS, model.MAX_DETAILS, model.MAX_OUTPUT, model.MAX_MESSAGE) == (64, 64, 256 * 1024, 4 * 1024 * 1024)
    assert (model.TARGET_SECONDS, model.READ_SECONDS, model.DEFAULT_TIMEOUT, model.MAX_PARALLEL) == (30, 10, 45, 4)
    assert model.REASONS == frozenset({
        "not_applicable", "not_enrolled", "unknown_target", "group_unverified", "unsupported_platform",
        "policy_scope", "auth_failed", "host_key_failed", "identity_unverified", "timeout", "unreachable",
        "rate_limited", "read_limit", "source_limit", "permission_denied", "rest_unavailable", "unparsed",
        "truncated", "output_limit", "internal_error",
        "privileged_user_active"})  # added in 1.0.28
    assert model.FACT_FIELDS[:3] == ("version", "model", "uptime_seconds") and len(model.FACT_FIELDS) == 15
    # The query model of the catalogues is the Core's, so `isinstance` of the Core read policy holds.
    assert catalog_model.Query is core_query.Query and catalog_model.SequenceQuery is core_query.SequenceQuery
    assert catalog_model.Slot is core_query.Slot
    from netops_helper.query_catalog import READ_QUERIES
    assert all(type(query) in (core_query.Query, core_query.SequenceQuery)
               for catalogue in READ_QUERIES.values() for query in catalogue.values())


def _plain(value):
    import dataclasses
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {"type": type(value).__name__, **{f.name: _plain(getattr(value, f.name)) for f in dataclasses.fields(value)}}
    if hasattr(value, "items"):
        return {str(k): _plain(v) for k, v in sorted(value.items())}
    if isinstance(value, (set, frozenset)):
        return sorted(_plain(v) for v in value)
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


# The queries added since the pinned release.
ADDED_QUERIES = {"fortinet": {"dhcp_range_usage"}, "fabric_engine": {
    "khi_performance_cpu", "khi_performance_memory", "khi_resource_scaling", "sys_info_power", "sys_info_fan",
    "port_errors_all", "poe_main", "poe_power_measurement"}}


def test_the_query_catalogue_is_the_released_one_whole():
    """The catalogue of the role against an independent fingerprint of the released one: every (platform, query name)
    and every field of every query (command, sequence, slots with their `slot_contract` and `lookup_only`, optional
    and filter slots, flags, permission, visibility). The pin (`fixtures/catalog_pins_1_0_23.json`) was computed
    independently over the tree before the model classes came from the Core."""
    import hashlib
    import json
    from pathlib import Path
    from netops_helper.query_catalog import READ_QUERIES

    pinned = json.loads((Path(__file__).parent / "fixtures" / "catalog_pins_1_0_23.json").read_text(encoding="utf-8"))
    current = {platform: {name: hashlib.sha256(json.dumps(_plain(query), sort_keys=True, separators=(",", ":"))
                                               .encode()).hexdigest() for name, query in catalogue.items()}
               for platform, catalogue in READ_QUERIES.items()}
    assert sorted(current) == sorted(pinned["queries"])
    for platform, names in pinned["queries"].items():
        added = ADDED_QUERIES.get(platform, set())
        assert not added & names.keys()
        assert set(current[platform]) == names.keys() | added, platform  # no query lost, none added unnamed
        assert {name: current[platform][name] for name in names} == names, platform
    assert sum(map(len, current.values())) - sum(map(len, ADDED_QUERIES.values())) == pinned["count"] > 1000
