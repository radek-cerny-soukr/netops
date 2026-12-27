"""Direct Junos read rules in isolation from the Helper runtime."""

from contextlib import contextmanager
import re
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core.plugins.ju.read import (
    config_junos_adapter as adapter,
    family_junos_config as config,
    family_junos_config_rules as rules,
    family_junos_engine as engine,
    family_junos_page as page,
    family_junos_policy as policy,
    family_junos_proxy as proxy,
    family_junos_slots as slots,
    family_junos_tables as tables,
    family_junos_transport as transport,
    family_junos_triage as triage,
)


def test_read_imports_are_local_and_do_not_build_a_registry():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ju.read import (
    config_junos_adapter, family_junos_config, family_junos_config_rules, family_junos_engine,
    family_junos_page, family_junos_policy, family_junos_proxy, family_junos_slots, family_junos_tables,
    family_junos_transport, family_junos_triage,
)
assert not {"PACKAGES", "PLUGINS"}.intersection(vars(plugins))
assert not plugins._ROLES
assert not any(name.startswith("netops.") for name in sys.modules)
assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
assert {name.split(".")[2] for name in sys.modules if name.startswith("netops_core.plugins.")} == {"ju"}
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_profile_fingerprints_and_history_projection():
    assert adapter.PROFILE == "juniper_junos-full-2:1ab887a54fc346b8d2737fe5e4c4da74c99ac2ce311d93925866fe8dd3d047de"
    assert adapter.LEGACY_PROFILES == (
        "juniper_junos-full-1:0affea43b78190963c62d73ced826dc9dde666fdae879151eb41746863ee4f9d",
    )
    assert rules.version_module("config_junos_adapter") is adapter
    rules.snapshot_profile(adapter.PROFILE)
    with pytest.raises(ValueError, match="^invalid configuration profile$"):
        rules.snapshot_profile(adapter.LEGACY_PROFILES[0])
    project = rules.read_projection(None, platform="juniper_junos", profile=adapter.PROFILE, redaction_version=2)
    line = 'set system services telemetry-agent api-token "%s"\r\n'
    masked = line % adapter.MASK
    assert project(line % "{value}") == (masked, 1, 1)
    assert project(masked) == (masked, 0, 0)


def test_stream_uses_host_refusal_and_closes_the_host_before_clearing_state():
    class Refused(ValueError):
        pass

    class Stream:
        def close(self):
            self.closed_with = self._masker.known

    class Consumer(adapter.JunosSetRedactor, Stream):
        ConfigurationRefusedError = Refused
        _BLANK = re.compile(r"[ \t]*")

    consumer = Consumer.__new__(Consumer)
    consumer._masker = SimpleNamespace(known=(object(),))
    with pytest.raises(Refused):
        consumer._logical("error: permission denied", "\n")
    consumer.close()
    assert len(consumer.closed_with) == 1
    assert consumer._masker.known == ()


@pytest.mark.parametrize("profile", ["juniper_junos", "juniper_junos_els"])
def test_live_diff_only_dispatches_a_live_pair(profile):
    compare = Mock()
    args = (object(), profile, "rollback:49", "running", 0, 48000, 0)
    assert config.live_diff(*args, _junos_live_diff=compare) is compare.return_value
    for platform, base in ((profile, "rollback:50"), (profile, "stored"), ("cisco_ios", "candidate")):
        assert config.live_diff(None, platform, base, "running", 0, 48000, 0, _junos_live_diff=compare) is None
    compare.assert_called_once_with(*args)


def test_visibility_refusal_prevents_candidate_session():
    auth = SimpleNamespace(alias="target")
    host = Mock()
    host._ios_identity.return_value = (("model", "version", None), None)
    host._config_firmware_fields.return_value = {}
    host.read_from_device.return_value = (0, "Count: 1 lines")
    host._cli_refused.return_value = False
    result = engine._junos_live_diff(auth, "juniper_junos", "candidate", "running", 0, 48000, 0, _engine=host)
    host.read_from_device.assert_called_once_with(auth, "juniper_junos", adapter.VISIBILITY_COMMAND)
    host.candidate_session.assert_not_called()
    assert result["missing"] == ["configuration_not_visible"]
    assert not result["comparison_complete"] and "untrusted_device_output" not in result


def test_candidate_session_order_and_prompt_context():
    channel = Mock()
    channel.expect.side_effect = [
        (0, b"user@host> "), (1, b"Entering configuration mode"),
        (1, b"show | compare | no-more\r\n[edit]\r\nuser@host# "), (0, b"user@host> "),
    ]

    @contextmanager
    def session(auth, platform):
        try:
            yield channel
        finally:
            channel.close()

    host = SimpleNamespace(candidate_session=session, _SSH_LOGIN_TIMEOUT_SECONDS=5, _SSH_READ_TIMEOUT_SECONDS=9)
    assert engine._junos_candidate_compare(None, "juniper_junos", _engine=host) == (0, "")
    assert channel.send.call_args_list == [call("configure"), call("show | compare | no-more"),
                                           call("exit configuration-mode")]
    assert [args[1] for args, _ in channel.expect.call_args_list] == [5, 9, 9, 9]
    assert channel.mock_calls[-1] == call.close()


def test_page_labels_and_incomplete_log():
    labels = {"log_history": {"complete": False}}
    p = SimpleNamespace(junos_platform=True, junos_security=False, junos_els_redundancy=False, holder={},
                        labels=labels, page={"complete": True}, junos_unavailable=False, empty_output=False,
                        trace_summary=None)
    page.continuation(p)
    page.prepare(p)
    page.text_state(p)
    assert p.labels == {} and p.junos_labels is labels
    assert p.holder == {"junos_firmware": True}
    assert labels["status"] == "unparsed" and not p.page["complete"]


def test_policy_proxy_and_interface_patterns_agree():
    assert proxy._JUNOS_VLAN_KEYWORDS is policy._JUNOS_VLAN_KEYWORDS is slots._JUNOS_VLAN_KEYWORDS
    assert proxy.refused_slot("det", "junos_vlan_name")
    with pytest.raises(ValueError, match="^reserved Junos VLAN selector$"):
        policy.refuse_reserved("Det", "junos_vlan_name")
    assert re.fullmatch(slots._JUNOS_LOGICAL, "ge-0/0/1.0")
    assert policy.rendered_slot("ge-0/0/1.0", "junos_filter_interface") == "ge-0/0/1 unit 0"
    assert policy.inspected_command("cisco_ios", "show version") == "show version"


def test_private_table_requires_a_qualified_binding():
    host = SimpleNamespace(is_private_table_query=lambda profile, query: True, PolicyScopeError=PermissionError)
    p = SimpleNamespace(profile="juniper_junos", table="mac_entry", query="private",
                        tables=SimpleNamespace(PRIVATE_BINDINGS={}))
    with pytest.raises(PermissionError, match="^the query is reserved for its qualified normalized table$"):
        tables.prepare(host, p)
    assert tables.STEPS["join_late"] == frozenset(proxy.MAC_VLAN_PROFILES) == {"juniper_junos_els"}


def test_trace_header_and_read_budget():
    options = {}
    assert transport.trace_timeout(True, options, 5, trace_seconds=engine._JUNOS_TRACEROUTE_TIMEOUT_SECONDS) == 150
    assert options == {"separate_client_log": True}
    text = transport.trace_text(True, "1  * * *\n", b"traceroute to 192.0.2.1 (192.0.2.1), 30 hops max, 40 byte packets\r\n")
    assert engine._junos_traceroute_rows_complete(text)
    assert not engine._junos_traceroute_rows_complete(text.rstrip())


def test_port_triage_validates_before_read_and_withholds_disabled_queries():
    host = Mock()
    auth = SimpleNamespace(alias="target", ssh_platform="juniper_junos_els", enabled_queries={"interface_details"})
    run = SimpleNamespace(run_junos=lambda interface, read: {"answer": read("other", None)})
    result = triage.triage_port(host, auth, run, "ge-0/0/1", "s0")
    assert host.mock_calls == [
        call._validate_slot("ge-0/0/1", "junos_physical_interface"),
        call._ssh_read_state(auth, "juniper_junos_els", "interface_details", {"interface": "ge-0/0/1"}),
    ]
    assert result["answer"] == {"ok": False, "status": "permission_denied", "query": "other"}
