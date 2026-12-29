"""Account decisions without Admin configuration and the native family list."""

import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from netops_core import api
from netops_core.plugins.ar.adapter import aacct as eos
from netops_core.plugins.ju.adapter import aacct as junos


@pytest.fixture
def profiles_loaded_once():
    """No profile registry is needed for the adapter decisions."""


@pytest.fixture
def approval_off_unless_set():
    """No approval store is used."""


@pytest.fixture
def admin_gate_warn_unless_set():
    """No Admin gate is used."""


@pytest.mark.parametrize("family", ["ar", "ju"])
def test_account_layer_in_isolation(family):
    script = f"""
import sys
from netops_core import plugins
from netops_core.plugins.{family}.adapter import aacct
assert aacct.enrollment__PROBES
assert not {{"netops_admin", "netops_helper", "netops_auditor"}}.intersection(sys.modules)
assert not plugins._ROLES and "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert all(name.split(".")[2] == "{family}" for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_inactive_families_in_clean_process():
    """The formerly inactive families must now be native. Keep the original regression ID."""
    script = """
from netops_core import plugins
from netops_core.api import Family
assert tuple(pkg.FAMILY.value for pkg in plugins.PACKAGES) == ("ft", "xt", "lx", "ru", "ar", "ju", "cs")
from netops_core import registry
assert registry.native_families() == set(Family)
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_junos_lost_connection_budget_and_other_platform():
    access = SimpleNamespace(device=SimpleNamespace(platform="ios"),
                             _ssh_replacements_left=junos.access__DeviceAccess_operation())
    replace = junos.access__DeviceAccess_ssh_connection
    assert replace(access) is None and access._ssh_replacements_left == 3
    access.device.platform = "junos"
    for left in (2, 1, 0):
        assert replace(access) is True
        assert access._ssh_replacements_left == left
    assert replace(access) is False and access._ssh_replacements_left == 0


def test_query_limits_and_scoped_redaction():
    query = junos.access__DeviceAccess_query
    command = "show configuration system radius-server"
    assert query("limit", "junos", command, 60) == 180
    assert query("limit", "ios", command, 60) == 60
    assert not query("reopen", "junos") and query("reopen", "ios")
    text = "set system radius-server example secret sample"
    error = "diagnostic $9$sample"
    assert query("error", "junos", error) == "diagnostic <redacted>"
    assert query("answer", "junos", command, text, error) == (
        "set system radius-server example secret <redacted>", "diagnostic <redacted>")
    assert query("answer", "junos", "show configuration", text, error) == (text, "diagnostic <redacted>")
    assert query("answer", "ios", command, text, error) == (text, error)
    assert query("error", "ios", error) == error
    with pytest.raises(ValueError):
        query("other", "junos")


@pytest.mark.parametrize(("platform", "selected"), [("eos", True), ("ios", False), ("junos", False)])
def test_enrollment_and_reader(platform, selected):
    device = SimpleNamespace(platform=platform)
    assert eos.access__DeviceAccess_reading_session(platform) is not selected
    assert eos.admin_accounts__observe(device) is selected
    assert eos.admin_accounts__check_baseline(device) is selected
    assert eos.enrollment__matched(device) is selected
    assert eos.enrollment__complete(device) is selected
    marker = "eos_legacy_profiles"
    for document in (None, {}, {marker: "1.0.15"}):
        migrated = selected and bool(document)
        assert eos.enrollment__eos_1_0_15_baseline(device, document, marker) is migrated
        assert eos.enrollment__recovered_eos_baseline(device, document, marker) is not migrated
    probes = {**eos.enrollment__PROBES, **junos.enrollment__PROBES}
    assert list(probes) == ["eos", "junos"]
    if platform in probes:
        assert probes[platform]("probe", "port") == ("interface", "update", {"description": "probe"})


def test_impact_slot_and_inverse_policy():
    table, = eos.cisco_accounts__TABLES
    assert table == "account-ssh-key"
    assert eos.cisco_accounts__supports("eos", table)
    assert eos.cisco_accounts__secret_slot("eos", table) == "public-key"
    assert eos.cisco_accounts__check_plan(table)
    assert not eos.cisco_accounts__check_plan("management-role")
    request = SimpleNamespace(endpoint_impact=None)
    eos.cisco_accounts__plan_change("eos", None, request, "operator")
    with pytest.raises(api.Rejected) as exc:
        eos.cisco_accounts__plan_change("eos", {}, request, "operator")
    assert exc.value.reason_codes == ["endpoint_impact_required"]
    assert exc.value.reasons == ["acknowledge the login or account impact"]
    request.endpoint_impact = "operator"
    eos.cisco_accounts__plan_change("eos", {}, request, "operator")
    assert not eos.unexpected_impact("eos", request) and eos.unexpected_impact("ios", request)
    assert eos.normalize_local("eos") and not eos.normalize_local("ios")
    with pytest.raises(api.Rejected) as exc:
        eos.require_key_ref(table, None)
    assert exc.value.reason_codes == ["eos_identity_scope"]
    assert exc.value.reasons == ["set the primary SSH public key from a vault slot"]
    eos.require_key_ref(table, "slot")


def test_eos_role_scope_read_render_and_observation():
    table, key = "management-role", "reader"
    lines = ["role reader", "   10 permit command show clock"]
    text = "\n".join(["! Command: show running-config", "! device: test (switch, EOS-4.36.1F)", *lines, "end"])
    snapshot = eos.cisco_accounts__load("eos", text, "4.36.1F")
    assert eos.cisco_accounts__scope(snapshot, table, key) == lines
    assert eos.cisco_accounts__omit_scope("eos", [*lines, "end"], table, key) == ["end"]
    state = {"permit-command": "show clock"}
    assert eos.cisco_accounts__read("eos", table, key, lines) == state
    assert eos.cisco_accounts__read("eos", table, key, []) is None
    plan = {"table": table, "key": key, "firmware": "4.36.1F", "predicted": {"after": state}}
    access = SimpleNamespace(snapshot=Mock(return_value=text))
    assert eos.cisco_accounts__observe("eos", access, plan) == state
    access.snapshot.assert_called_once_with()
    assert eos.cisco_accounts__predicted_lines("eos", plan) == lines
    assert eos.cisco_accounts__render("eos", table, key, None, state) == [
        "configure terminal", "role reader", "10 permit command show clock", "exit", "end"]


def test_eos_protects_both_logins_and_rejects_reuse():
    device = SimpleNamespace(platform="eos")
    access = SimpleNamespace(credential=SimpleNamespace(login="writer"),
                             check_credential=SimpleNamespace(login="reader"))
    for name in ("Writer", "reader", "ADMIN"):
        with pytest.raises(api.Rejected) as exc:
            eos.cisco_accounts__validate(access, device, SimpleNamespace(lines=[]), "local-account", name, {}, None)
        assert exc.value.reason_codes == ["eos_identity_scope"]
        assert exc.value.reasons == ["the enrolled writer, check account and built-in admin account are protected"]
    access.check_credential = access.credential
    with pytest.raises(api.Rejected) as exc:
        eos.cisco_accounts__validate(access, device, None, "local-account", "other", {}, None)
    assert exc.value.reasons == ["the two enrolled SSH identities are required"]


def test_non_eos_decisions_defer_even_when_none_is_a_valid_result():
    plan = {"platform": "ios"}
    device = SimpleNamespace(platform="ios")
    assert not eos.cisco_accounts__supports("ios", "local-account")
    assert eos.cisco_accounts__secret_slot("ios", "account-ssh-key") is None
    assert eos.cisco_accounts__load("ios", None, None) is NotImplemented
    assert eos.cisco_accounts__scope(device, None, None) is NotImplemented
    assert eos.cisco_accounts__read("ios", None, None, []) is NotImplemented
    assert eos.cisco_accounts__render("ios", None, None, None, None) is NotImplemented
    assert eos.cisco_accounts__validate(None, device, None, None, None, None, None) is NotImplemented
    assert eos.cisco_accounts__predicted_lines("ios", plan) is NotImplemented
    assert eos.cisco_accounts__omit_scope("ios", [], None, None) is NotImplemented
    assert eos.cisco_accounts__observe("ios", None, plan) is NotImplemented
    assert eos.cisco_accounts__fresh_subject(None, None, plan, None, None) is NotImplemented


def test_fresh_subject_requires_a_successful_new_login(monkeypatch):
    identity = eos.eos_identity
    for name in ("placeholder", "secret_slot", "spec_for_write"):
        monkeypatch.setattr(identity, name, None, raising=False)
    slot = Mock(return_value="password")
    value = Mock(return_value="sample")
    write = Mock(return_value=SimpleNamespace(value=value))
    identity.bind_accounts(placeholder_for=lambda ref: "<slot>", slot=slot, write_spec=write)
    state = {"privilege": "1", "role": "network-operator"}
    plan = {"platform": "eos", "table": "local-account", "op": "create", "key": "operator",
            "firmware": "4.36.1F", "predicted": {"after": state}}
    access = SimpleNamespace(cisco_password_query=Mock(return_value=(1, "")))
    text = "! Command: show running-config\n! device: test (switch, EOS-4.36.1F)\nend"
    with pytest.raises(api.Rejected) as exc:
        eos.cisco_accounts__fresh_subject(access, None, plan, text, {"ref": "slot"})
    assert exc.value.reason_codes == ["eos_identity_login_unverified"]
    assert exc.value.reasons == ["the changed EOS account could not log in with the approved credential"]
    slot.assert_called_once_with("eos", "local-account", "create")
    write.assert_called_once_with(access, None, plan)
    value.assert_called_once_with("password", "slot")
    access.cisco_password_query.assert_called_once_with("operator", "sample", "show version")
    access.cisco_password_query.return_value = (0, "Software image version: 4.36.1F")
    assert eos.cisco_accounts__fresh_subject(access, None, plan, text, {"ref": "slot"}) is None
