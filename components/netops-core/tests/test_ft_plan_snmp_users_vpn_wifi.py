"""FortiOS table hooks before assembly of the full registry."""
from functools import partial
from types import SimpleNamespace

import pytest

from netops_core.api import Rejected
from netops_core.plugins.ft.identity.fortios import Attr, Node
from netops_core.plugins.ft.plan import fortios_secrets as secrets
from netops_core.plugins.ft.plan import fortios_tab_snmp as snmp
from netops_core.plugins.ft.plan import fortios_tab_users as users
from netops_core.plugins.ft.plan import fortios_tab_vpn as vpn
from netops_core.plugins.ft.plan import fortios_tab_wifi as wifi
from netops_core.profiles import ProfileRules, secret_value_valid


def test_community_plan_prediction_and_impact():
    hook = snmp.TABLES[snmp.COMMUNITY]
    tree = Node((), 0)
    plan = {"key": "7", "op": "create", "predicted": {"after": {"status": "enable"}}}
    hook.predict(tree, plan)
    entry = tree.sub[snmp.COMMUNITY].entries["7"]
    assert entry.value("status") == "enable"
    assert all(entry.value(flag) == "disable" for flag in snmp.V1_FLAGS)
    with pytest.raises(Rejected) as refused:
        hook.prechecks(None, None, "update", "7", {}, {"status": "disable"}, {}, None, False)
    assert refused.value.reason_codes == ["endpoint_impact_required"]
    assert hook.render(None, "delete", "7", {}, ()) == ["config system snmp community", "    delete 7", "end"]
    hook.predict(tree, {"key": "7", "op": "delete", "predicted": {"after": None}})
    assert not tree.sub


def test_admin_group_protection():
    admin = Node(("system admin", "operator"), 1, attrs={"group": Attr(("Staff",), 2)})
    snapshot = SimpleNamespace(entries=lambda table: {"operator": admin} if table == "system admin" else {})
    with pytest.raises(Rejected) as refused:
        users.TABLES[users.GROUP].prechecks(snapshot, None, "delete", "staff", {}, None, {}, None, False)
    assert refused.value.reason_codes == ["fortios_admin_scope"]


def test_phase_one_refuses_interface_change():
    with pytest.raises(Rejected) as refused:
        vpn.TABLES[vpn.PHASE1].render(None, "update", "branch", {"interface": "port2"}, ())
    assert refused.value.reason_codes == ["fortios_ipsec_target_invalid"]


def test_wifi_radio_and_incomplete_readback():
    field = wifi.RADIO_FIELDS[0]
    assert wifi.radio_change({field: "one"}, {field: "one two"}) == (1, "two", True)
    with pytest.raises(Rejected) as refused:
        wifi.radio_change({field: "one two"}, {field: "two one three"})
    assert refused.value.reason_codes == ["action_unsupported"]
    with pytest.raises(Rejected) as refused:
        wifi.read_ap("", {"table": wifi.WTP, "key": "ap"})
    assert refused.value.reason_codes == ["state_unreadable"]


def load_bundle(reader, alphabet=str.isalpha):
    attr = SimpleNamespace(type="secret-ref", length=(8, 24), alphabet="letters")
    rules = ProfileRules(alphabets={"letters": alphabet})
    profiles = SimpleNamespace(secret_value_valid=partial(secret_value_valid, rules=rules))
    return secrets.SecretBundle.load(SimpleNamespace(secret_value=reader), {"field": ("REF", attr)}, profiles=profiles)


@pytest.mark.parametrize("error", [Rejected(["unavailable"]), OSError("private detail")])
def test_read_refusal(error):
    def fail(entry):
        raise error

    with pytest.raises(Rejected) as refused:
        load_bundle(fail)
    assert refused.value.reason_codes == ["secret_ref_unusable"]
    assert "private detail" not in str(refused.value)


def test_validation_at_load_and_resolution_and_redaction():
    with pytest.raises(Rejected) as refused:
        load_bundle(lambda entry: "short")
    assert refused.value.reason_codes == ["secret_value_unsupported"]
    allowed = True
    value = "synthetic" + "fixture"
    bundle = load_bundle(lambda entry: value, lambda text: allowed and text.isalpha())
    line = '    set field "<vault-secret:REF>"'
    assert value not in repr(bundle)
    assert bundle.hide(value[:8] + "\n" + value[8:]) == "<redacted-secret>\n<redacted-secret>"
    assert bundle.resolve_all([line]) == ['    set field "' + value + '"']
    with pytest.raises(secrets.SecretUnusable):
        bundle.resolve_all([line, line])
    allowed = False
    with pytest.raises(secrets.SecretUnusable):
        bundle.resolve_all([line])


def test_community_delete_prechecks():
    check = snmp.TABLES[snmp.COMMUNITY].prechecks
    before = {"hosts": "1=query"}
    with pytest.raises(Rejected) as refused:
        check(None, None, "delete", "7", before, None, {}, None, False)
    assert refused.value.reason_codes == ["endpoint_impact_required"]
    assert check(None, None, "delete", "7", before, None, {}, "7", False) == []
    assert check(None, None, "delete", "7", before, None, {}, None, True) == []
    before["status"] = "disable"
    assert check(None, None, "delete", "7", before, None, {}, None, False) == []
