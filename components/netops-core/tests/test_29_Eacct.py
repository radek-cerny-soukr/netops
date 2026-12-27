"""Direct EOS account and service plans in isolation from Admin."""

import importlib.util
import re
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import api
from netops_core.domain import Role
from netops_core.host import converting_errors
from netops_core.plugins.ar.plan import (
    eos_access_profiles as access,
    eos_identity as identity,
    eos_management_profiles as management,
    eos_services as services,
    eos_snmp_user as snmp,
)


def test_import_does_not_load_roles_other_families_or_adapters():
    script = """
import sys
from netops_core import plugins
application = {name for name in sys.modules if name.split(".")[0] == "netops"}
from netops_core.plugins.ar.plan import (
    eos_access_profiles, eos_identity, eos_management_profiles, eos_services, eos_snmp_user,
)
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert {name for name in sys.modules if name.split(".")[0] == "netops"} == application
assert not plugins._ROLES and not {"PLUGINS", "PACKAGES"}.intersection(vars(plugins))
root = "netops_core.plugins.ar"
assert {name for name in sys.modules if name.startswith("netops_core.plugins.")} == {
    root, root + ".plan", eos_access_profiles.__name__, eos_identity.__name__,
    eos_management_profiles.__name__, eos_services.__name__, eos_snmp_user.__name__,
}
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def isolated(module):
    """Keep test bindings local to a fresh copy of the module."""
    copy = importlib.util.module_from_spec(module.__spec__)
    module.__spec__.loader.exec_module(copy)
    return copy


def test_table_ownership():
    assert access.TABLES == {"monitor-session", "storm-control", "port-qos", "poe-port", "dhcp-snooping"}
    assert management.TABLES == {"snmp-host", "snmp-traps"}
    assert services.TABLES == {"ntp-server", "syslog-host", "dns-server", "system-services"}
    assert identity.TABLES == ("local-account", "management-role", "management-aaa", "account-ssh-key")
    assert snmp.TABLE == "snmpv3-user"


def test_snooping_command_order_and_prediction():
    state = access.canonical_changes(access.SNOOPING, {"snooping": "enabled", "vlans": "7,3-4,5,4"})
    lines = ["ip dhcp snooping", "ip dhcp snooping vlan 3-5,7"]
    assert access.render(access.SNOOPING, "global", {}, state) == ["configure terminal", *lines, "end"]
    assert access.render(access.SNOOPING, "global", state, {}) == [
        "configure terminal", "no ip dhcp snooping vlan 3-5,7", "no ip dhcp snooping", "end"]
    plan = {"table": access.SNOOPING, "key": "global", "predicted": {"after": state}}
    assert access.snapshot_after(SimpleNamespace(lines=["!", "end"]), plan) == "\n".join(["!", *lines, "end"])


def test_trap_receiver_replacement_and_impact():
    before, after = {"security": "auth", "user": "old"}, {"security": "priv", "user": "new"}
    key = "blue/192.0.2.1"
    assert management.render(management.HOST, key, before, after) == [
        "configure terminal", "no snmp-server host 192.0.2.1 vrf blue version 3 auth old",
        "snmp-server host 192.0.2.1 vrf blue version 3 priv new", "end"]
    with pytest.raises(api.Rejected) as error:
        management.prechecks(None, management.TRAPS, "snmp-traps", "update", {}, {}, None, {})
    assert error.value.reason_codes == ["endpoint_impact_required"]


def test_service_timeout_preserves_public_reason():
    reader = Mock()
    reader.check_query_status.side_effect = api.AccessError("timed out")
    with pytest.raises(api.Rejected) as error:
        services.observe(reader, services.NTP, "192.0.2.2")
    reader.check_query_status.assert_called_once_with(services.SHOW_NTP)
    assert error.value.reason_codes == ["eos_service_read_timeout"]
    assert error.value.reasons == ["the EOS check account read timed out"]


def test_identity_commands_use_the_host_placeholder_and_redact_prediction():
    module = isolated(identity)
    placeholder = Mock(return_value="<slot>")
    module.bind_accounts(placeholder_for=placeholder, slot=Mock(), write_spec=Mock())
    state = {"privilege": "1", "role": "network-operator"}
    assert module.render(module.USER, "operator", None, state, ref="ENTRY") == [
        "configure terminal", "username operator privilege 1 role network-operator secret 0 <slot>", "end"]
    placeholder.assert_called_once_with("ENTRY")
    plan = {"table": module.USER, "key": "operator", "predicted": {"after": state}}
    assert module.predicted_lines(plan) == [
        "username operator privilege 1 role network-operator secret sha512 <redacted>"]
    assert not module.verify_remote_logins(None, plan, None)


def test_aaa_requires_local_fallback():
    with pytest.raises(api.Rejected) as error:
        identity.read(identity.AAA, "default", [identity.AUTH + " group radius"])
    assert error.value.reason_codes == ["eos_identity_scope"]
    assert error.value.reasons == ["the EOS account, role or login statement is unsupported or ambiguous"]


def test_snmp_journal_binds_group_order_and_slots():
    module = isolated(snmp)
    placeholder = Mock(side_effect=lambda name: "<" + name + ">")
    module.bind_snmp(placeholder=placeholder, reference=re.compile("[A-Z]+"), unusable=ValueError,
                     value_unsupported="unsupported", canonical=Mock(), load=Mock(), user_spec=Mock())
    before = {"group": "old", "switch_id": "a" * 64, "boot_timestamp": 1, "engine_id_sha256": None}
    refs = dict(zip(module.SLOTS, ("FIRST", "SECOND")))
    plan = {"platform": "eos", "table": module.TABLE, "key": "reader", "op": "update", "endpoint_impact": "reader",
            "predicted": {"before": before, "after": {"group": "new"}},
            module.VAULT: {"refs": refs, "tags": dict.fromkeys(refs, "b" * 64)},
            "commands": ["configure session", "no snmp-server user reader old v3",
                         "snmp-server user reader new v3 auth sha256 <FIRST> priv aes <SECOND>", "commit timer"],
            "inverse": []}
    assert module.validate_plan(plan) is None
    assert placeholder.call_args_list == [call("FIRST"), call("SECOND")]


def test_recover_before_mutation_delegates_only_the_terminal_event():
    execute = Mock()
    runtime, record = object(), {"steps": []}
    with converting_errors(lambda exc: exc, host=lambda: SimpleNamespace(execute=execute), role=Role.ADMIN):
        assert snmp.recover(runtime, None, record) is execute.finish.return_value
    assert execute.mock_calls == [call.finish(runtime, record, "rejected", "interrupted before any mutation",
                                              reason_code="interrupted_before_mutation")]
