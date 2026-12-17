"""Synthetic public plans and outcomes pinned against the original Admin reader."""
import re
from types import SimpleNamespace as Record

import pytest

import ft_redact_service
from netops_core.api import Rejected, StateUnreadable
from netops_core.plugins.ft.plan import secrets as checks


PROFILE = Record(table="user local", attributes={
    "passwd-ref": Record(type="secret-ref", writes="passwd"),
    "type": Record(type="enum", writes="type"),
})
TARGET = Record(attrs={"passwd": Record(values=["<redacted-secret>"])}, sub={}, entries={})
SNAPSHOT = Record(entries=lambda table: {"Example": TARGET})
PLAN = {"platform": "fortios", "table": "user local", "op": "create", "key": "example",
        "commands": ['set passwd "<vault-secret:EXAMPLE>"'], "inverse": [], "safeguard_id": None,
        "predicted": {"before": None, "after": {"type": "password"}}}
SECRET_FIELDS = {"secret_operation", "secret_refs", "secret_tags", "secret_identity", "undo_of"}
CHANGED = "The plan uses an earlier redaction format. Run a new preview and approve its plan_sha256."
ERRORS = Record(redaction_changed=lambda: Rejected([CHANGED], reason_codes=["redaction_version_changed"]))
REDACTED = "the plan target or the requested changes hold attributes that Admin treats as secrets (passwd)"


def refused(call, text, code="unspecified_refusal", error=Rejected):
    with pytest.raises(error) as caught:
        call()
    assert type(caught.value) is error
    assert caught.value.reasons == [text]
    assert caught.value.reason_codes == [code]
    assert caught.value.reason_details == []


def test_rule_7():
    assert checks._secret_references(PROFILE) == ("passwd-ref",)
    changes = {"passwd-ref": "EXAMPLE"}
    assert checks._fortios_change_secrets(PROFILE, changes, configuration=ft_redact_service) == []
    assert checks._fortios_change_secrets(PROFILE, changes, after={"other": ["<redacted-secret>"]},
                                          configuration=ft_redact_service) == ["other"]
    assert checks._fortios_target_secrets(PROFILE, TARGET, existing=True, configuration=ft_redact_service) == []
    assert checks._fortios_target_secrets(PROFILE, TARGET, existing=False,
                                           configuration=ft_redact_service) == ["passwd"]

    def check(op, key, values):
        return checks._fortios_rule_7(PROFILE, SNAPSHOT, Record(op=op, key=key, changes=values),
                                      configuration=ft_redact_service)

    assert check("create", "new", changes) is None
    assert check("update", "Example", {}) is None
    refused(lambda: check("create", "example", changes), REDACTED, "fortios_redacted_in_plan")
    refused(lambda: check("update", "Example", {"passwd": "<redacted-secret>"}), REDACTED,
            "fortios_redacted_in_plan")


def test_placeholder_scope():
    assert checks.secret_plan_check(PROFILE, PLAN) is None
    for extra in ({"op": "update"}, {"inverse": ["unset passwd"]},
                  {"predicted": {"before": {"passwd": None}, "after": None}}):
        refused(lambda: checks.secret_plan_check(PROFILE, PLAN | extra), REDACTED, "fortios_redacted_in_plan")
    misplaced = dict(PLAN, commands=['set type "<vault-secret:EXAMPLE>"'])
    refused(lambda: checks.secret_plan_check(PROFILE, misplaced),
            "a vault placeholder stands outside the line of a secret-ref attribute: type", "secret_ref_unusable")


def test_secret_operations():
    def read(plan):
        return checks._read_secret_fields(plan, present=SECRET_FIELDS & plan.keys(), hex64=re.compile("[0-9a-f]{64}"))

    create = dict(PLAN, secret_operation="secret-create", secret_refs={"passwd": "EXAMPLE"})
    vap = dict(create, table="wireless-controller vap", predicted={"after": {"security": "wpa3-sae"}},
               secret_refs={"sae-password": "EXAMPLE"})
    remove = dict(PLAN, op="delete", secret_operation="secret-remove", secret_identity="a" * 64, undo_of="b" * 32)
    for plan in (PLAN, create, dict(create, secret_tags={"passwd": "a" * 64}), vap, remove):
        assert read(plan) is None
    for plan in (dict(create, secret_refs={"passwd": "invalid"}), dict(create, secret_tags={"passwd": "a"}),
                 dict(vap, secret_refs={"passphrase": "EXAMPLE"}), dict(remove, undo_of="a" * 31),
                 dict(remove, secret_refs={}), dict(create, inverse=["end"])):
        refused(lambda: read(plan), "plan holds an invalid operation of an object with a secret")


def test_snapshot_form():
    def read(plan):
        return checks._read_snapshot_input(plan, errors=ERRORS)

    current = dict(PLAN, snapshot_input="redacted-v2", secret_digest=None)
    for plan in (current, dict(current, secret_digest="a" * 64), dict(PLAN, op="clear"), dict(PLAN, op="save")):
        assert read(plan) is None
    for plan in (PLAN, dict(PLAN, op="save", snapshot_input="redacted-v1")):
        refused(lambda: read(plan), CHANGED, "redaction_version_changed")
    for plan in (dict(current, secret_digest="A" * 64), dict(PLAN, snapshot_input="redacted-v2")):
        refused(lambda: read(plan), "the plan names a snapshot input form this Admin does not read",
                "state_unreadable", StateUnreadable)
    refused(lambda: checks.check_batch_snapshot(current, PLAN),
            "the steps of the batch name another snapshot input form than the batch", "state_unreadable", StateUnreadable)


def texts(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def test_policy_and_impact():
    def impact(plan):
        return checks.check_endpoint_impact(plan, texts=texts, maintenance_tables={"reboot", "firmware-upgrade"})

    address = dict(PLAN, table="firewall address", op="update",
                   predicted={"before": {"subnet": "192.0.2.0/25"}, "after": {"subnet": "192.0.2.0/24"}})
    assert checks._predicted_subnet_change(address) is True
    assert checks._predicted_subnet_change(PLAN) is False
    assert impact(address) is True
    assert impact(dict(address, predicted={"before": {}, "after": {}})) is False
    policy = dict(PLAN, table="firewall policy", policy_order={"before": ["1"], "after": ["1", "2"]})
    assert impact(policy) is True
    refused(lambda: impact(dict(policy, policy_order={"before": [], "after": ["1", "1"]})),
            "plan holds an invalid firewall policy order")
    refused(lambda: impact(dict(PLAN, table="sessions", op="clear")),
            "plan holds no endpoint impact confirmation for the FortiOS clear")


def test_admin_and_batch():
    admin = dict(PLAN, table="system admin", accounts_fp="1" * 64, trust_before="2" * 64, trust_after="3" * 64)
    assert checks.is_admin_plan(admin) is True
    assert checks.check_admin_scope(admin) is None
    refused(lambda: checks.check_admin_scope(dict(admin, trust_before="")),
            "plan holds no live administrator and trusthost fingerprints")
    refused(lambda: checks.check_admin_scope(dict(PLAN, vdom="!")),
            "the plan has an invalid FortiOS VDOM scope", "fortios_vdom_scope")
    refused(lambda: checks.check_vdom_commands(dict(PLAN, vdom="root")),
            "the FortiOS plan commands differ from the approved VDOM or table", "fortios_vdom_scope")
    assert checks.check_measurement_pin(dict(PLAN, lab_measurement_pin="SHA256:" + "A" * 43)) is None
    assert checks.check_batch_volatile(dict(PLAN, batch_volatile=[["user local", "example"]]), texts=texts) is None
    assert checks.check_batch_snapshot(PLAN, PLAN) is None


def test_wireless_and_switch():
    ap = dict(PLAN, table="wireless-controller wtp", op="update", wireless_impact={"before": {}, "after": {}})
    assert checks.check_wireless_impact(ap) is None
    refused(lambda: checks.check_wireless_impact(dict(ap, wireless_impact={})),
            "plan holds invalid FortiAP profile impact")
    station = dict(PLAN, table="wireless-client", op="clear", key="00:00:5e:00:53:01",
                   commands=["diagnose wireless-controller wlac kickmac 00:00:5e:00:53:01"])
    assert checks.check_station_command(station) is None
    refused(lambda: checks.check_station_command(dict(station, commands=[])),
            "plan holds an invalid FortiOS station command")
    assert checks.switch_cycle_fields(dict(PLAN, table="poe-cycle", cycle_state={"managed_ap": "A" * 12})) == {
        "link", "admin", "poe", "managed_ap"}
    refused(lambda: checks.check_rest_scope(dict(PLAN, rest_scope="invalid")), "plan holds an invalid rest scope")


def test_adc():
    adc = dict(PLAN, platform="fortiadc", table="tls-session-counters", fortiadc_ha_role="primary")
    assert checks.check_adc_scope(adc, texts=texts) is None
    assert checks.check_adc_credentials(adc) is True
    refused(lambda: checks.check_adc_credentials(dict(adc, fortiadc_snmp={})),
            "plan holds invalid FortiADC SNMPv3 credential references")
    reboot = dict(adc, table="reboot", op="execute", device="example", endpoint_impact="example",
                  predicted={"before": {}, "after": {}}, commands=["execute reboot"])
    commands = {"reboot": ["execute reboot"], "firmware-upgrade": []}
    assert checks.check_adc_actions(reboot, maintenance_commands=commands) is None
    refused(lambda: checks.check_adc_actions(dict(reboot, inverse=["end"]), maintenance_commands=commands),
            "plan holds an invalid FortiADC execute operation")


def test_nested_target_and_excluded_service_field():
    from ft_plan_inputs import HEADER, Requests
    from netops_core.plugins.ft.plan import fortios

    def check(table, key, text):
        snapshot = fortios.Snapshot(HEADER + text, requests=Requests)
        checks._fortios_rule_7(Record(table=table, attributes={}), snapshot,
                               Record(op="update", key=key, changes={}), configuration=ft_redact_service)

    dns = """config system dns-database
edit example.org
config dns-entry
edit 1
set hostname office
set comment <redacted-secret>
next
end
next
end
"""
    nested = "system dns-database/dns-entry"
    assert check(nested, "example.org@other", dns) is None
    refused(lambda: check(nested, "example.org@Office", dns), REDACTED.replace("passwd", "comment"),
            "fortios_redacted_in_plan")
    service = "config system dhcp server\nedit 1\nset ddns-key <redacted-secret>\nnext\nend\n"
    assert check("system dhcp server", "2", service) is None
    refused(lambda: check("system dhcp server", "1", service),
            "the configuration read by the plan holds attributes Admin does not manage: ddns-key",
            "fortios_service_scope")


def test_radio_impact():
    impact = dict(radio=1, vap="Office", enabled=True, access_points=["ap"], online=["ap"], client_count=0)
    radio = dict(PLAN, table="wireless-controller wtp-profile", op="update", wireless_impact=impact,
                 predicted={"before": {}, "after": {"radio-1-vaps": "Office"}})
    assert checks.check_wireless_impact(radio) is None
    refused(lambda: checks.check_wireless_impact(dict(radio, wireless_impact=dict(impact, enabled=False))),
            "plan holds inconsistent FortiAP impact")


def test_api_checksums():
    admin = dict(PLAN, table="system api-user", api_checksum="a" * 64, api_return_checksum="b" * 64)
    assert checks.check_admin_scope(admin) is None
    for bad in (dict(admin, api_return_checksum="x" * 64), dict(PLAN, table="system api-user", api_return_checksum="a" * 64)):
        refused(lambda: checks.check_admin_scope(bad), "plan holds invalid API administrator checksums")


def test_policy_move_and_recreation():
    def impact(plan):
        return checks.check_endpoint_impact(plan, texts=texts, maintenance_tables=set())

    move = dict(PLAN, table="firewall policy", op="move", policy_move_sha256="b" * 64,
                policy_order={"before": ["1", "2"], "after": ["2", "1"]})
    assert impact(move) is True
    refused(lambda: impact(dict(move, policy_move_sha256="b" * 63)), "plan holds an invalid move operation")
    recreate = dict(PLAN, table="firewall policy", policy_order={"before": [], "after": ["1"]},
                    policy_uuid_generated="12345678-abcd-1234-abcd-123456789012")
    assert impact(recreate) is True
    refused(lambda: impact(dict(recreate, policy_uuid_generated="invalid")),
            "plan holds an invalid original UUID for firewall policy recreation")


def test_adc_counter_commands():
    counter = dict(PLAN, platform="fortiadc", table="arp-flush", op="clear", firmware="7.6.7 build0676",
                   key="lan", endpoint_impact="lan", commands=["diagnose netlink neighbor delete lan 192.0.2.1"],
                   predicted={"before": {"entries": [["192.0.2.1", "00:00:5e:00:53:01"]], "protected_entries": []}})
    assert checks.check_adc_actions(counter, maintenance_commands={}) is None
    refused(lambda: checks.check_adc_actions(dict(counter, commands=[]), maintenance_commands={}),
            "plan holds an invalid FortiADC counter clear")
