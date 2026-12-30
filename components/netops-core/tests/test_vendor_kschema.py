"""Public schema and audit policy contracts across vendor layers."""

import json

import pytest

from netops_core import schema, schema_report
from netops_core.config import audit_policy, policy
from netops_core.plugins.ft.identity import fortios


def document():
    return {
        "format": 1, "platform": "fortios", "hardware": "VM", "os_version": "7.0.0", "build": "0001",
        "config": {
            "items": {"kind": "table", "scope": "global+vdom", "available": True, "key": "name",
                      "attrs": {"name": {"type": "string"}}},
            "items detail": {"kind": "section", "scope": "global", "attrs": {"size": {"type": "integer"}}},
        },
    }


def test_domain_order_owners_and_unknown_descendants():
    text = """config items
 edit same
 next
end
config vdom
 edit z
  config items same
  end
 next
 edit a
  config items same
   config detail
    config extra
    end
   end
  end
 next
end
config global
 config items same
 end
end
"""
    library = schema.Library(document())
    tree = fortios.parse(text)
    owner = (("items", "same"),)
    expected = [("items", "root", owner), ("items", None, owner), ("items", "a", owner),
                ("items detail", None, owner), ("items detail extra", None, owner), ("items", "z", owner)]
    for unknown in (True, False):
        rows = schema.config_instances(library, tree, include_unknown=unknown)
        assert [(row.path, row.scope, row.owners) for row in rows] == [
            item for item in expected if unknown or item[0] != "items detail extra"]


@pytest.mark.parametrize("parent,child,expected", [
    ("global+vdom", "global+vdom", "global+vdom"), ("global+vdom", "vdom", "vdom"),
    ("global", "global+vdom", "global"), ("vdom", "global", None), (None, "vdom", None),
])
def test_parent_scope_intersection(parent, child, expected):
    data = document()
    data["config"]["items"]["scope"] = parent
    data["config"]["items detail"]["scope"] = child
    library = schema.Library(data)
    assert library.scope("items detail") == expected
    if expected is None:
        with pytest.raises(schema.SchemaError, match="^write availability and scope must be measured$"):
            library.validate("items detail", {"size": 1})
    else:
        assert library.validate("items detail", {"size": 1}) == {"size": ("1",)}


def test_read_path_and_identity_error_order():
    data = document()
    library = schema.Library(data)
    assert library.read_command("items detail") == "show full-configuration items"
    for path, error in [("items missing", "the configuration path is absent from the measured schema"),
                        ("items\nend", "schema contains an invalid CLI name")]:
        with pytest.raises(schema.SchemaError) as exc:
            library.read_command(path)
        assert str(exc.value) == error
    with pytest.raises(schema.SchemaError, match="^this schema runtime requires FortiOS$"):
        schema.Library(dict(data, platform="exos", build=None))
    with pytest.raises(schema.SchemaError, match="^schema identity is invalid$"):
        schema.Library(dict(data, build=None, config={}))


def test_reference_contexts_count_bytes_and_reject_duplicates():
    data = document()
    ref = {"tables": ["items"], "measured_contexts": ["global", "vdom:" + "é" * 64]}
    data["config"]["items detail"]["attrs"]["size"]["ref"] = ref
    assert schema.Library(data).node("items detail")["attrs"]["size"]["ref"] == ref
    for contexts in (["vdom:" + "é" * 64 + "a"], ["vdom:"], ["global", "global"], ["vdom:x\n"], [None]):
        ref["measured_contexts"] = contexts
        with pytest.raises(schema.SchemaError, match="^schema measured reference contexts are invalid$"):
            schema.Library(data)


def test_redacted_snapshot_rebuilds_only_changed_attributes():
    rules = schema_report.SchemaRules(
        text_redact=lambda text, secrets: text, product_redact=lambda value, secrets: (value, 0),
        sanitize_object=lambda value, secrets: value, sanitize_text=lambda text: text.replace('"private"', '"masked"'),
        json_object=json.loads, refuse=ValueError)
    report = {"attributes": {"title": ['a"b', "é"], "private": "example"}, "show": "old"}
    output = json.loads(schema_report.redact_schema_report(report, (), rules))
    assert output["show"] == 'set private "[REDACTED]"\nset title "a\\"b" "é"'
    del report["attributes"]["private"]
    assert json.loads(schema_report.redact_schema_report(report, (), rules)) == report


FACTS = audit_policy.PolicyFacts(frozenset(), {}, "certificate_expiry_warning_days", 3650, None)
NETWORKS = ["192.0.2.0/24"]


@pytest.mark.parametrize("platform,fields", [
    ("fortios", {"protected_groups": ["group-1"], "address_networks": NETWORKS,
                 "dhcp_networks": {"1": NETWORKS, "9999999999": ["192.0.2.1/32"]}}),
    ("exos", {"vlan_tags": [[1, 4094], [2, 2]], "description_glob": "é" * 128,
              "port_vlans": {"1:2": {"untagged": [], "tagged": ["blue", "green"]}}}),
    ("ruckus", {"syslog_required": True}),
])
def test_policy_document_and_order(platform, fields):
    data = {"platform": platform, **fields, "version": 1}
    original = json.dumps(data)
    result = audit_policy.validate_policy(data, platform, FACTS)
    assert result is not data and json.dumps(result) == original == json.dumps(data)
    assert policy.policy_digest(result) == policy.policy_digest(data)


@pytest.mark.parametrize("fields,error", [
    ({"address_networks": [], "protected_groups": ["a", "a"]}, "invalid protected object list"),
    ({"address_networks": ["192.0.2.1/24"], "dhcp_networks": []}, "invalid policy network"),
    ({"address_networks": ["::/0", "bad"]}, "only IPv4 policy networks are supported"),
    ({"address_networks": NETWORKS * 1025}, "networks must be a nonempty list"),
    ({"dhcp_networks": []}, "dhcp_networks must map server IDs to networks"),
    ({"dhcp_networks": {"0": []}}, "invalid DHCP server ID"),
    ({"dhcp_networks": {"01": NETWORKS}}, "invalid DHCP server ID"),
    ({"dhcp_networks": {"10000000000": NETWORKS}}, "invalid DHCP server ID"),
    ({"dhcp_networks": {"1": [1]}}, "network must be a string"),
])
def test_network_policy_first_error(fields, error):
    with pytest.raises(policy.PolicyError) as exc:
        audit_policy.validate_policy({"version": 1, "platform": "fortios", **fields}, "fortios", FACTS)
    assert str(exc.value) == error


@pytest.mark.parametrize("fields,error", [
    ({"vlan_tags": []}, "vlan_tags must be nonempty"),
    ({"vlan_tags": [[0, 1]], "port_vlans": []}, "invalid VLAN tag range"),
    ({"vlan_tags": [[1, 4095]]}, "invalid VLAN tag range"),
    ({"vlan_tags": [[True, 1]]}, "invalid VLAN tag range"),
    ({"port_vlans": {"0": {}}}, "invalid policy port"),
    ({"port_vlans": {"1": {"tagged": []}}, "description_glob": ""}, "invalid port VLAN allowlist"),
    ({"port_vlans": {"1": {"tagged": [], "untagged": ["x", "x"]}}}, "invalid port VLAN allowlist"),
    ({"description_glob": ""}, "description_glob must be a bounded glob"),
    ({"description_glob": "é" * 129}, "description_glob must be a bounded glob"),
])
def test_vlan_policy_first_error(fields, error):
    with pytest.raises(policy.PolicyError) as exc:
        audit_policy.validate_policy({"version": 1, "platform": "exos", **fields}, "exos", FACTS)
    assert str(exc.value) == error
