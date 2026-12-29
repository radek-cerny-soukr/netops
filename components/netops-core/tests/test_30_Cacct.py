"""Cisco account layers load without activation and use only the calling Admin host."""

from contextlib import nullcontext
from importlib import import_module
from importlib.util import find_spec
import subprocess
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, call, patch

import pytest

from netops_core import plugins, registry
from netops_core.api import Family, Rejected
from netops_core.domain import Role
from netops_core.host import converting_errors
from netops_core.profile_request import Request

EXPORTS = {
    "plan.cisco_accounts": """FIELD TABLES USER check_plan finalize fresh_check fresh_subject inventory load
        matches_after names observe omit_scope plan_after plan_change plan_start predicted_lines
        read scope secret_slot spec_for_write supports target_tag transition verify_before""",
    "plan.cisco_capture_profiles": """CAPTURE_SECONDS CaptureTarget EPC SPAN SPAN_COMPLETE capture_from_plan capture_prechecks
        capture_target cleanup_capture run_capture""",
    "plan.cisco_management_auth": """CLEAR NAME TABLES VTY canonical_changes fresh_logins header nxos_login_roles parse refuse
        render sessions settings target validate""",
    "plan.cisco_port_auth": """AUTH_ATTRIBUTES REAUTH TABLE clear_command order sessions settings target validate
        verify_legacy""",
    "plan.cisco_snmp_profile": """GROUP NAME NX_SYNC_OFF TABLES USER USER_SLOTS UserSpec _read_users live_prechecks owns
        parse prefix reject_user_update render user_command user_remove_command validate""",
    "plan.cisco_snmp_vacm": """AGENT_DISABLED DEFAULT_LEVEL GENERATED_NOTIFY GENERATED_VIEW GROUP LEVEL MODES
        OPERATIONAL_NOTIFY VIEW check_name configured_groups groups manages oid_list operational
        parse plan_notify read refuse render unread validate with_notify""",
}
PREFIX = "netops_core.plugins.cs.plan."


def _missing(name, **members):
    path = PREFIX + name
    if find_spec(path) is None:
        module = ModuleType(path)
        vars(module).update(members)
        sys.modules[path] = module


def _imports(order, name):
    _missing("cisco_routing", PLATFORMS=("ios", "iosxe", "nxos"), Row=object)
    path = "netops_core.plugins.cs." + name
    if order == "import":
        direct = import_module(path)
    layer = registry.layer(Family.CISCO, name)
    assert registry._package(Family.CISCO).FAMILY is Family.CISCO
    assert "cs" in plugins.PACKAGE_NAMES
    if order == "registry":
        assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
        assert not [key for key in sys.modules if key.startswith("netops_core.plugins.")
                    and key.split(".")[2] != "cs"]
        direct = import_module(path)
    assert direct is layer is sys.modules[path]
    for member in EXPORTS[name].split():
        assert hasattr(layer, member), (name, member)
    member = EXPORTS[name].split()[0]
    marker = object()
    for source, target in ((direct, layer), (layer, direct)):
        with patch.object(source, member, marker):
            assert getattr(target, member) is marker


def _services():
    _missing("ios", load=lambda text, firmware: SimpleNamespace(lines=text.splitlines(), firmware=firmware),
             refused=lambda text: False, VOLATILE_HEADER=())
    _missing("nxos")
    _missing("cisco_port_settings", digest_lines=lambda lines, volatile: lines, INCOMPLETE=Mock(search=lambda text: None))
    accounts = registry.layer(Family.CISCO, "plan.cisco_accounts")
    snmp = registry.layer(Family.CISCO, "plan.cisco_snmp_profile")
    vacm = registry.layer(Family.CISCO, "plan.cisco_snmp_vacm")
    host = Mock()
    host.access.AccessError = OSError
    host.secrets.placeholder.side_effect = lambda name: "<vault-secret:" + name + ">"
    host.secrets.SecretUnusable = ValueError
    host.secrets.VALUE_UNSUPPORTED = "secret_value_unsupported"
    host.engine.PLAN_FORMAT = "format"
    host.slots.SECRET_CREATE = "create"
    host.slots.SECRET_REMOVE = "remove"
    profile = SimpleNamespace(attributes={key + "-ref": object() for key in snmp.USER_SLOTS},
                              rollback_evidence="evidence")
    host.profiles.find_profile.return_value = profile
    changes = {"group": "Readers", "auth-pwd-ref": "FIRST", "priv-pwd-ref": "SECOND"}
    host.engine.canonical_changes.return_value = changes
    request = Request(None, snmp.USER, "create", "Reader", changes, "reason", "request", "request-test")
    device = SimpleNamespace(firmware="15.9(3)", platform="ios", accounts=[], protected={}, name="switch")
    text = ("Building configuration...\nCurrent configuration : 123 bytes\nversion 15.9\nhostname switch\n"
            "snmp-server group Readers v3 priv read Limited\nend\n")
    access = Mock()
    access.query_status.return_value = access.check_query_status.return_value = (0, "")
    bundle = host.secrets.load.return_value
    bundle.tags.return_value = {"auth-pwd": "one", "priv-pwd": "two"}
    runtime, record, tag = Mock(), {"hostname": "switch", "steps": []}, object()
    with converting_errors(lambda error: error, role=Role.ADMIN, host=lambda: host):
        assert accounts.plan_change(runtime, access, device, request, text, undo=True) is (
            host.admin_accounts.plan_change.return_value)
        host.admin_accounts.plan_change.assert_called_once_with(runtime, access, device, request, text, undo=True)
        assert accounts.render("ios", accounts.USER, "Reader", None, {"privilege": "1"}, ref="FIRST") == [
            "configure terminal", "username Reader privilege 1 secret 0 <vault-secret:FIRST>", "end"]
        host.secrets.placeholder.assert_called_once_with("FIRST")
        host.secrets.placeholder.reset_mock()
        plan = snmp.user_plan("ios", text, device, access, request, tag)
        host.profiles.find_profile.assert_called_once_with("ios", snmp.USER, device.firmware)
        host.profiles.firmware_support.assert_called_once_with(profile, device.firmware)
        host.engine.canonical_changes.assert_called_once_with(profile, changes)
        host.engine.plan_digest.assert_called_once_with(plan)
        assert plan["format"] == host.engine.PLAN_FORMAT
        assert plan["secret_operation"] == host.slots.SECRET_CREATE
        assert plan["commands"] == ["configure terminal", "snmp-server user Reader Readers v3 auth sha "
                                    "<vault-secret:FIRST> priv aes 128 <vault-secret:SECOND>", "end"]
        assert host.secrets.placeholder.call_args_list == [call("FIRST"), call("SECOND")]
        host.secrets.load.assert_called_once_with(
            access=access, refs={name: (changes[name + "-ref"], profile.attributes[name + "-ref"])
                                 for name in snmp.USER_SLOTS})
        bundle.tags.assert_called_once_with(tag)
        assert access.secret_bundle is bundle
        access.query_status.assert_called_once_with("show snmp user")
        access.check_query_status.assert_called_once_with("show snmp user")
        marker = "synthetic-private-value"
        bundle.check_public_values.side_effect = ValueError(marker)
        with pytest.raises(Rejected) as caught:
            snmp.user_plan("ios", text, device, access, request, tag)
        assert caught.value.reason_codes == [host.secrets.VALUE_UNSUPPORTED]
        assert marker not in repr(caught.value) + str(caught.value) + repr(plan)
        row = ("User name: Reader\nstorage-type: nonvolatile active\nAuthentication Protocol: SHA\n"
               "Privacy Protocol: AES128\nGroup-name: Readers\n")
        access.query_status.return_value = access.check_query_status.return_value = (0, row)
        delete = Request(None, snmp.USER, "delete", "Reader", {}, "reason", "request", "request-delete")
        removal = snmp.user_plan("ios", text, device, access, delete, tag)
        assert removal["secret_operation"] == host.slots.SECRET_REMOVE
        assert removal["commands"] == ["configure terminal", "no snmp-server user Reader Readers v3", "end"]
        access.query_status.return_value = access.check_query_status.return_value = (0, "")
        access.query_status.side_effect = OSError("timeout")
        with pytest.raises(Rejected) as caught:
            vacm.read(access, "show snmp group", check=False)
        assert caught.value.reason_codes == ["snmp_vacm_read_timeout"]
        access.query_status.side_effect = None
        access.snapshot.return_value = text
        adapter = host.execute.adapter.return_value
        access.apply.return_value = 0
        snmp.execute_user(runtime, adapter, access, record, plan, device)
        host.admin_accounts.observe.assert_called_once_with(runtime, adapter, access, device, text)
        host.admin_accounts.match.assert_called_once_with(record, host.admin_accounts.observe.return_value)
        host.admin_accounts.UserSpec.assert_called_once_with(adapter.prompt_spec.return_value, plan, bundle)
        access.apply.assert_called_once_with(plan["commands"], host.admin_accounts.UserSpec.return_value)
        host.execute.step.assert_called_once_with(runtime, record, "change_start")
        host.execute.finish.assert_called_once_with(runtime, record, "unknown",
                                                    "SNMP user operation could not be verified",
                                                    reason_code="secret_readback_unverified")
        host.execute.persist.return_value = False
        snmp._save_user(runtime, adapter, access, record, plan)
        host.execute.persist.assert_called_once_with(runtime, adapter, access, record)
        host.execute.finish.assert_called_with(runtime, record, "confirmed", "not persisted")
        host.execute.stored_plan.return_value = plan
        host.access.operation.return_value = nullcontext(access)
        snmp.recover_user(runtime, device, record)
        host.execute.adapter.assert_called_once_with("ios", table=snmp.USER)
        host.execute.stored_plan.assert_called_once_with(runtime, record)
        host.execute.step.assert_called_with(runtime, record, "recovery_start")
        host.access.operation.assert_called_once_with(runtime.access_factory.return_value)
        host.execute.finish.assert_called_with(runtime, record, "rejected", "the SNMP user starting state remains",
                                               reason_code="interrupted_before_mutation")


def _shared():
    from netops_admin import plugin_host, switch_accounts as shared

    assert shared.supports("eos", "account-ssh-key")
    assert shared.supports("nxos", shared.ROLE)
    assert shared.secret_slot("eos", "account-ssh-key", "create") == "public-key"
    assert shared.secret_slot("ios", shared.USER, "update") == "password"
    assert shared.read("ios", shared.USER, "Reader", []) is None
    assert shared.omit_scope(["username Reader", "end"], shared.USER, "Reader", platform="ios") == ["end"]
    assert shared.predicted_lines({"table": shared.USER, "key": "Reader", "platform": "ios",
                                   "predicted": {"after": {"privilege": "1"}}}) == [
        "username Reader privilege 1 secret 9 <redacted>"]
    assert shared.names(SimpleNamespace(lines=["username Reader"])) == ["Reader"]
    exports = plugin_host.exports("fortios_secrets")
    marker = "synthetic-private-value"
    profiles = Mock()
    bundle = exports.SecretBundle({"password": ("FIRST", object())}, {"FIRST": marker}, profiles=profiles)
    line = "username Reader privilege 1 secret 0 " + exports.placeholder("FIRST")
    plan = {"commands": ["configure terminal", line, "end"], "secret_refs": {"password": "FIRST"}}
    spec = shared.UserSpec(object(), plan, bundle)
    assert marker not in repr(spec) + repr(bundle)
    assert spec.resolve("end", None) == "end"
    assert spec.resolve(line, None).endswith(marker)
    profiles.secret_value_valid.return_value = False
    with pytest.raises(exports.SecretUnusable) as caught:
        spec.resolve(line, None)
    assert marker not in repr(caught.value) + str(caught.value)


@pytest.mark.parametrize("name", EXPORTS)
@pytest.mark.parametrize("order", ("registry", "import"))
def test_imports(order, name):
    subprocess.run([sys.executable, "-B", __file__, order, name], check=True, timeout=120)


@pytest.mark.parametrize("case", ("services", "shared"))
def test_isolated(case):
    subprocess.run([sys.executable, "-B", __file__, case], check=True, timeout=120)


if __name__ == "__main__":
    if sys.argv[1] == "services":
        _services()
    elif sys.argv[1] == "shared":
        _shared()
    else:
        _imports(sys.argv[1], sys.argv[2])
