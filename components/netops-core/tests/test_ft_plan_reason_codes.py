"""Reason codes of FortiOS plan refusals whose code depends on what the check found."""
from types import SimpleNamespace as Record

import pytest

from ft_plan_inputs import HEADER, Requests
from netops_core.api import Rejected, without_own_code
from netops_core.plugins.ft.plan import (
    build_input_fortinet, fortios, fortios_path_profiles, fortios_tab_snmp, fortios_tables, normalize, readiness,
)

MAC = "00:00:5e:00:53:01"
SNAPSHOT = """config system interface
edit lan
set ip 192.0.2.1 255.255.255.0
next
edit wan
set mode dhcp
next
end
config system dhcp server
edit 1
set interface lan
next
edit 2
set interface guest
next
edit 3
set interface guest
next
end
config system dns-database
edit example.org
config dns-entry
edit 1
set hostname twin
next
edit 2
set hostname twin
next
end
next
end
"""
DHCP, DNS = fortios.DHCP_TABLE, fortios.DNS_TABLE


def snapshot():
    return fortios.Snapshot(HEADER + SNAPSHOT, requests=Requests)


def refused(call, *args, **kwargs):
    with pytest.raises(Rejected) as caught:
        call(*args, **kwargs)
    return caught.value


@pytest.mark.parametrize(("table", "key", "code", "reason"), [
    (DHCP, "absent@" + MAC, "object_missing", "interface absent has no DHCP server"),
    (DHCP, "guest@" + MAC, "value_invalid",
     "interface guest has several DHCP servers; name the reservation by server and id"),
    (DHCP, "lan@" + MAC, "object_missing",
     "interface lan names no object with mac %s; address the object by its numeric key 1:<id>" % MAC),
    (DNS, "example.org@absent", "object_missing",
     "zone example.org names no object with hostname absent; address the object by its numeric key example.org:<id>"),
    (DNS, "example.org@twin", "value_invalid",
     "zone example.org names several objects with hostname twin; address the object by its numeric key example.org:<id>"),
])
def test_a_missing_object_and_an_ambiguous_key_have_different_codes(table, key, code, reason):
    error = refused(fortios.resolve_nested_key, snapshot(), table, key, "delete", {})
    assert (error.reasons, error.reason_codes) == ([reason], [code])
    assert without_own_code(error)


@pytest.mark.parametrize(("interface", "code"), [
    ("absent", "object_missing"), ("wan", "configuration_outside_profile")])
def test_an_interface_without_a_static_subnet(interface, code):
    error = refused(fortios.predict_interface_subnet, snapshot(), "office", {"interface": interface})
    assert error.reasons == ["interface %r has no static IPv4 subnet in the visible snapshot" % interface]
    assert error.reason_codes == [code]


def test_a_rename_next_to_another_change_is_a_wrong_request():
    profile = Record(platform="fortios", table=fortios.ADDRESS_TABLE)
    error = refused(fortios.rename_request, profile, "update", {"name": "new", "comment": "text"})
    assert error.reason_codes == ["value_invalid"]


def test_the_hosts_of_a_new_community_are_an_unsupported_attribute():
    error = refused(fortios_tab_snmp.community_prechecks, None, None, "create", "1", {}, {"hosts": "1=any"}, {}, "1",
                    False)
    assert error.reason_codes == ["attribute_unsupported"]


@pytest.mark.parametrize(("own", "code"), [
    (None, "device_state_changed"), ("fortios_service_readback_unreadable", "fortios_service_readback_unreadable")])
def test_an_unmanaged_attribute_in_the_readback_keeps_the_code_of_its_table(own, code):
    item = fortios_tables.TableHooks("example", excluded=("private-*",), changeset_step=True, readback_code=own)
    error = refused(fortios_tables.observed_scope, item, {"private-field": "value"})
    assert error.reasons == ["the check account sees attributes Admin does not manage: private-field"]
    assert error.reason_codes == [code]


def test_refused_changes_keep_the_code_of_a_vault_reference():
    attributes = {"secret-ref": Record(type="secret-ref", unset=False, default=None)}
    profile = Record(platform="fortios", table="example", attributes=attributes, reserved_values={})
    unknown = refused(normalize.canonical_changes, profile, {"unknown": "1"}, requests=Requests)
    assert (unknown.reasons, unknown.reason_codes) == (["attribute unknown is not in the profile"],
                                                       ["attribute_unsupported"])
    both = refused(normalize.canonical_changes, profile, {"secret-ref": 1, "unknown": "1"}, requests=Requests)
    assert both.reason_codes == ["secret_ref_unusable"]


@pytest.mark.parametrize(("default", "reason"), [
    (None, "attribute status cannot be removed"),
    ("enable", "attribute status cannot be removed; set its default enable explicitly")])
def test_an_attribute_that_cannot_be_removed_is_unsupported(default, reason):
    attributes = {"status": Record(type="enum", unset=False, default=default)}
    profile = Record(platform="fortios", table="example", attributes=attributes, reserved_values={})
    error = refused(normalize.canonical_changes, profile, {"status": None}, requests=Requests)
    assert (error.reasons, error.reason_codes) == ([reason], ["attribute_unsupported"])


def test_a_calibration_without_the_enrollment_probe_is_an_admin_configuration_error():
    device = Record(name="edge", schema={"vdoms": ["root"]})
    error = refused(readiness.schema_probe, device, Record(objects={}), "192.0.2.1/32", "abc", "abc")
    assert error.reasons == ["schema enrollment requires a calibrated address create probe"]
    assert error.reason_codes == ["admin_configuration_invalid"]


def test_a_member_number_out_of_range_and_a_fortiadc_key():
    error = refused(fortios_path_profiles.member_prechecks, None, None, "create", "-:0", None, {}, {}, None, False)
    assert error.reason_codes == ["value_invalid"]
    plan = Record(platform="fortiadc", key="bad", profile=Record(key_pattern=Record(pattern="[0-9]+")))
    assert refused(build_input_fortinet.check_key, plan).reason_codes == ["value_invalid"]
