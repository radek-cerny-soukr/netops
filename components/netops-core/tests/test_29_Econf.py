"""Direct EOS read rules in isolation from the Helper."""

import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import tools
from netops_core.plugins.ar.read import (
    config_arista_eos_adapter as adapter,
    family_eos_config_rules as config,
    family_eos_engine as engine,
    family_eos_page as page,
    family_eos_policy as policy,
    family_eos_proxy as proxy,
    family_eos_slots as slots,
    family_eos_tables as tables,
    family_eos_triage as triage,
    sanitize_eos,
)
from netops_core.read.authorize import ScopeRefused
from netops_core.read.query import Slot

EOS = "arista_eos"
PORT = "Ethernet1"


def test_layer_loads_without_roles_or_other_plugins():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ar.read import (
    config_arista_eos_adapter, family_eos_config_rules, family_eos_engine, family_eos_page, family_eos_policy,
    family_eos_proxy, family_eos_slots, family_eos_tables, family_eos_triage, sanitize_eos,
)
assert family_eos_config_rules.version_module("config_arista_eos_adapter") is config_arista_eos_adapter
assert family_eos_proxy.config_adapter("arista_eos") is config_arista_eos_adapter
assert not {"PACKAGES", "PLUGINS"}.intersection(vars(plugins)) and not plugins._ROLES
assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
assert all(name.split(".")[2] == "ar" for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_current_and_previous_profiles_and_adapter_selection():
    assert config.version_module("config_arista_eos_adapter") is proxy.config_adapter(EOS) is adapter
    assert config.version_module(adapter.__name__) is proxy.config_adapter("cisco_ios") is None
    assert adapter.PROFILE == "arista_eos-full-2:13db1bccb8153e2e504ce4a4796886d6a7c91559277c77d13d747e952a58091e"
    assert adapter.PREVIOUS_PROFILES == (
        "arista_eos-full-1:0e224a65c08929b53c4dd8253f0b59ff9e2cc8a0aa217d98ae365e11a8b36a12",
    )
    assert adapter.LIVE_DIFF == ("startup", "running")
    assert proxy.STARTUP_DIFF_READS[EOS] == 5
    assert adapter.read_command("all", True, False) == "show running-config"
    assert adapter.native_diff_status("") is False
    diff = "--- startup\n+++ running\n@@ -1 +1 @@\n-a\n+b\n"
    assert adapter.native_diff_status(diff) is True
    assert adapter.native_diff_status(diff[:-1]) is None


def test_catalogue_and_interface_checks():
    assert policy._EOS_PC is slots._EOS_PC
    policy.refuse_reserved(PORT, "eos_lacp_interface")
    with pytest.raises(ValueError, match="lacp_peer_interface needs a member Ethernet interface"):
        policy.refuse_reserved("Port-Channel1", "eos_lacp_interface")
    assert policy.reviewed_command(EOS, "ping {name} repeat 1")
    assert not policy.reviewed_command("cisco_ios", "ping {name} repeat 1")
    assert policy.fixed_command(EOS, "status", logging_status_command="status")
    query = SimpleNamespace(filter_slots={"interface"}, slots={"interface": Slot("interfaces", "eos_interface")})
    assert policy.log_interface_filter(EOS, "log", query, log_window_queries={"log"})
    query.filter_slots = set()
    assert not policy.log_interface_filter(EOS, "log", query, log_window_queries={"log"})


def test_proxy_and_table_use_the_same_mac_selector():
    auth = SimpleNamespace(enabled_queries=set())
    ask = SimpleNamespace(auth=auth, table="mac_entry", query="mac_table_interface", vlan_id=None, mac=None,
                          interface=PORT)
    select = Mock(return_value=[ask.query])
    with pytest.raises(ScopeRefused) as refused:
        proxy.authorize_mac_table(EOS, ask.table, ask.query, {"interface": PORT}, auth, mac_queries=select)
    assert refused.value.data == {"field": "enabled_queries", "queries": [ask.query]}
    with pytest.raises(PermissionError) as error:
        tables.preflight(ask, policy_scope_error=PermissionError, mac_queries=select)
    assert str(error.value) == "SSH query is not enabled for this target; the MAC read needs one of: mac_table_interface"
    auth.enabled_queries.add(ask.query)
    tables.preflight(ask, policy_scope_error=PermissionError, mac_queries=select)
    assert select.call_args_list == [call(None, None, PORT)] * 2


def test_triage_checks_domain_and_inventory_before_dispatch():
    auth = SimpleNamespace(ssh_platform=EOS)
    host = Mock()
    services = dict(ssh_read_state=host.validate, request=host.request, parse=host.parse, record_table=host.project,
                    switch_read=host.switch, ssh_read=host.ssh, run_eos=host.run)
    with pytest.raises(tools.PlanArgumentError) as error:
        proxy.check_triage_domain(EOS, "s1")
    assert error.value.field == "domain"
    with pytest.raises(ValueError, match=error.value.hint):
        engine._triage_port_eos(auth, PORT, "s1", **services)
    assert not host.mock_calls
    host.validate.side_effect = ValueError("outside inventory")
    with pytest.raises(ValueError, match="outside inventory"):
        engine._triage_port_eos(auth, PORT, "s0", **services)
    assert host.mock_calls == [call.validate(auth, EOS, "stp_interface_detail", {"interface": PORT})]


def test_triage_permissions_projection_and_raw_parameters():
    auth = SimpleNamespace(alias="target", ssh_platform=EOS, enabled_queries={
        "stp_interface_detail", "mlag_interfaces", "interfaces_errdisabled",
    })
    host = Mock()
    host.request.side_effect = [("mac_table_interface",), ("stp_interface_detail",)]
    host.parse.return_value = {"status": "permission_denied"}
    host.switch.return_value = {"records": []}
    host.project.return_value = {"status": "empty"}
    host.ssh.return_value = {"ok": True}

    def run(interface, read_table, read_raw):
        assert interface == PORT
        assert read_table("mac_entry") == {"status": "permission_denied"}
        assert read_table("stp_port_counters") == {"status": "empty"}
        assert read_raw("interface_poe", {"interface": PORT}) == {
            "ok": False, "status": "permission_denied", "query": "interface_poe",
        }
        for name in ("mlag_interfaces", "interfaces_errdisabled"):
            assert read_raw(name, None) == {"ok": True}
        return {"complete": False}

    def authorized(target, interface, domain):
        return engine._triage_port_eos(
            target, interface, domain, ssh_read_state=host.validate, request=host.request, parse=host.parse,
            record_table=host.project, switch_read=host.switch, ssh_read=host.ssh, run_eos=run,
        )

    assert triage.triage_port(auth, PORT, "s0", triage_port_eos=authorized) == {
        "target": "target", "platform": EOS, "complete": False,
    }
    assert host.mock_calls == [
        call.validate(auth, EOS, "stp_interface_detail", {"interface": PORT}),
        call.request(EOS, "mac_entry", interface=PORT),
        call.parse(EOS, "mac_entry", "mac_table_interface", "", status="permission_denied"),
        call.request(EOS, "stp_port_counters", interface=PORT),
        call.switch(auth, "stp_port_counters", interface=PORT, limit=500, max_bytes=48000),
        call.project(EOS, {"records": []}),
        call.ssh(auth, EOS, "mlag_interfaces", None, 0, 16000),
        call.ssh(auth, EOS, "interfaces_errdisabled", None, 0, 16000),
    ]


def test_health_precedes_routing_and_preserves_page_bounds():
    health, routing = Mock(return_value={"health": {}}), Mock(return_value={"routes": []})
    args = ("query", "text", {}, "ok", {"offset": 3, "returned_bytes": 4}, 2)
    callbacks = dict(eos_health_payload=health, eos_routing_payload=routing)
    assert engine._eos_health_routing_payload(*args, **callbacks) == health.return_value
    health.assert_called_once_with("query", "text", "ok", 3, 7, {}, 2)
    routing.assert_not_called()
    health.return_value = {}
    assert engine._eos_health_routing_payload(*args, **callbacks) == routing.return_value
    routing.assert_called_once_with("query", "text", {}, "ok")


def test_management_projection_and_summary():
    mask = Mock(return_value="Shared key: <REDACTED>")
    p = SimpleNamespace(normalized=EOS, query="radius", output="Shared key: sample")
    page.vendor_text(p, mask_log_values=mask)
    mask.assert_called_once_with("Shared key: sample", sanitize_eos._EOS_AAA_KEY)
    assert p.output == mask.return_value
    relay = Mock(return_value={"received": 1})
    assert engine._eos_management_payload("dhcp_relay_counters", "text", {}, eos_relay_counters=relay) == {
        "dhcp_relay_counters": relay.return_value,
    }
    assert engine._eos_management_payload("dns_lookup", "ping: node: Name or service not known", {"name": "node"},
                                          eos_relay_counters=relay) == {
        "dns_lookup": {"name": "node", "resolved": False, "address": None},
    }
    relay.assert_called_once_with("text")


@pytest.mark.parametrize("refused", [True, False])
def test_log_state_uses_masked_text_and_retains_unreadable_metadata(refused):
    p = SimpleNamespace(normalized=EOS, query="log_messages_last", cleaned="masked", parameters={"interface": PORT},
                        command="show logging", rc=0, capture_state="ok")
    metadata = SimpleNamespace(lines=("masked line",))
    host = Mock()
    host.status.return_value = "truncated"
    host.refused.return_value = refused
    host.filter.return_value = ("selected", metadata)
    page.masked_text(p, log_window_queries={p.query}, output_status=host.status, cli_refused=host.refused,
                     eos_filter_log_interface=host.filter)
    assert host.mock_calls == [
        call.status("masked", rc=0, profile=EOS, command=p.command),
        call.refused(EOS, "masked", command=p.command),
    ] + ([] if refused else [call.filter("masked", PORT)])
    assert p.cleaned == ("masked" if refused else "selected")
    assert p.eos_log_metadata == ("truncated", 0 if refused else metadata)
    page.text_state(p)
    assert p.capture_state == "truncated"
