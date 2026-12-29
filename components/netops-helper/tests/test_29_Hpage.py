"""Exercise the native read layers in clean processes, independently of the Helper."""

import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest


def check_arista():
    from netops_core.plugins.ar.read import hpage as rules

    profile = "arista_eos"
    assert rules._HOSTNAME_SUPPLEMENTS == {profile: "hostname"}
    assert rules._ios_family_adapter(profile).PLATFORM == profile
    assert rules._ios_family_adapter("cisco_ios") is None
    assert rules._ios_capture(profile, None) is None
    assert rules._ios_capture("cisco_ios", "startup") is None
    assert rules.config_diff(profile, "startup", "running", {profile: "EOS"})
    assert not rules.config_diff(profile, "running", "startup", {profile: "EOS"})
    assert rules._load_continuation(("ok", SimpleNamespace(lines=("first", "second")))) == ("first", "second")
    assert rules._load_continuation(("ok", 0)) == rules._load_continuation(None) == ()
    status = Mock(return_value="unsupported")
    p = SimpleNamespace(normalized=profile, refused=True, cleaned="rejected", rc=1, command="show version")
    assert rules._page_refusal(p, output_status=status) == {"status": "unsupported", "complete": False}
    status.assert_called_once_with(p.cleaned, rc=1, profile=profile, command=p.command)
    p.normalized = "cisco_ios"
    assert rules._page_refusal(p, output_status=status) == rules._page_response(p) == {}
    status.assert_called_once()
    ask = SimpleNamespace(table="mac_entry", query="mac_table_interface", vlan_id=None, mac=None,
                          interface="Ethernet1", auth=SimpleNamespace(enabled_queries=()))
    with pytest.raises(ValueError, match="the MAC read needs one of: mac_table_interface"):
        rules.preflight(ask, policy_scope_error=ValueError)
    assert rules._TRIAGE_STEPS.DIAGNOSTICS == {"triage_port": {profile}}
    check_port(rules, profile)


def check_port(rules, profile):
    events = Mock()
    auth = SimpleNamespace(alias="switch", ssh_platform=profile, enabled_queries=())
    events.request.return_value = ("interfaces",)
    events.parse.return_value = {"status": "permission_denied"}
    events.record_table.return_value = {"status": "ok"}
    events.switch_read.return_value = {"records": []}
    events.ssh_read.return_value = {"ok": True}

    def run_eos(interface, read_table, read_raw):
        assert interface == "Ethernet1"
        return {"table": read_table("interface"), "raw": [
            read_raw("mlag_interfaces", None), read_raw("interfaces_errdisabled", None),
            read_raw("interface_optics", {"interface": interface})]}

    def run():
        return rules.family_eos_engine._triage_port_eos(
            auth, "Ethernet1", "s0", ssh_read_state=events.state, request=events.request, parse=events.parse,
            record_table=events.record_table, switch_read=events.switch_read, ssh_read=events.ssh_read, run_eos=run_eos)

    denied = run()
    assert denied["table"] == {"status": "permission_denied"}
    assert denied["raw"] == [{"ok": False, "status": "permission_denied", "query": query}
                             for query in ("mlag_interfaces", "interfaces_errdisabled", "interface_optics")]
    assert events.mock_calls == [
        call.state(auth, profile, "stp_interface_detail", {"interface": "Ethernet1"}),
        call.request(profile, "interface", interface="Ethernet1"),
        call.parse(profile, "interface", "interfaces", "", status="permission_denied")]
    events.reset_mock()
    auth.enabled_queries = ("interfaces", "mlag_interfaces", "interfaces_errdisabled", "interface_optics")
    assert run() == {"target": "switch", "platform": profile, "table": {"status": "ok"}, "raw": [{"ok": True}] * 3}
    assert events.mock_calls == [
        call.state(auth, profile, "stp_interface_detail", {"interface": "Ethernet1"}),
        call.request(profile, "interface", interface="Ethernet1"),
        call.switch_read(auth, "interface", interface="Ethernet1", limit=500, max_bytes=48000),
        call.record_table(profile, {"records": []}),
        call.ssh_read(auth, profile, "mlag_interfaces", None, 0, 16000),
        call.ssh_read(auth, profile, "interfaces_errdisabled", None, 0, 16000),
        call.ssh_read(auth, profile, "interface_optics", {"interface": "Ethernet1"}, 0, 16000)]
    events.reset_mock()
    events.state.side_effect = ValueError("outside inventory")
    with pytest.raises(ValueError, match="outside inventory"):
        run()
    assert events.mock_calls == [call.state(auth, profile, "stp_interface_detail", {"interface": "Ethernet1"})]


def check_juniper():
    from netops_core.plugins.ju.read import hpage as rules

    profile, els = "juniper_junos", "juniper_junos_els"
    assert rules._CLI_REFUSALS[profile] is rules._CLI_REFUSALS[els]
    assert rules._TABLE_STEPS.STEPS["prepare"] == {profile}
    assert rules._TABLE_STEPS.STEPS["join_late"] == {els}
    assert rules._TRIAGE_STEPS.DIAGNOSTICS["triage_port"] == {els}
    for name in (profile, els):
        assert rules._ios_family_redactor(name) is rules._ios_family_adapter(name).JunosSetRedactor
        auth = SimpleNamespace(read_inventory={}, require_ssh_query=Mock())
        with pytest.raises(ValueError, match="Junos configuration reads require config_access read"):
            rules._ssh_read_state(name, rules.junos.FILTER_BINDING_QUERY, auth, refusal=ValueError)
        auth.require_ssh_query.assert_not_called()
        rules._ssh_read_state(name, "log_history", auth, refusal=ValueError)
        auth.require_ssh_query.assert_called_once_with(name, "uptime")
        holder = {"junos_firmware": True}
        events = Mock()
        rules._verified_read(name, rules.junos.LOG_HISTORY_COMMAND, holder, 0, "version",
                             refusal=ValueError, clock=events.clock, parse_identity=events.identity)
        assert events.mock_calls == [call.identity(name, "version"), call.clock()]
        assert holder["junos_log_clock"] is events.clock.return_value
        assert holder["junos_identity"] is events.identity.return_value
    command = "traceroute target"
    options = {}
    assert rules._exec_command("cisco_ios", command, options, 60) == 60 and not options
    assert rules._exec_read(profile, "show version", "body", b"heading") == "body"
    assert rules._exec_command(els, command, options, 60) == 150 and options == {"separate_client_log": True}
    assert rules._exec_read(els, command, "body", b"heading\r\n") == "heading\nbody"
    p = SimpleNamespace(normalized=els, command=command, cleaned="diagnostic", empty_output=False,
                        junos_labels={"session_count": 0}, empty_allowed=False, junos_els_redundancy=True,
                        labels={"status": "not_applicable"}, junos_security=True, junos_platform=False)
    assert rules._page_refusal(p) and p.trace_summary is None
    assert rules.empty_allowed(p) and rules.unavailable(p) and not rules.include_identity(p)
    p.junos_labels = {"status": "not_applicable"}
    assert rules.empty_allowed(p) and not rules.failed_empty(p)
    assert rules.config_diff(None, profile, "one", "two", 0, 100, 0, _junos_live_diff=None) is None


@pytest.mark.parametrize("family", ["ar", "ju", "registry"])
def test_clean_process(family):
    subprocess.run([sys.executable, "-B", __file__, family], check=True, timeout=120)


if __name__ == "__main__":
    from netops_core import plugins
    from netops_core.api import Family

    family = sys.argv[1]
    if family == "registry":
        assert tuple(package.FAMILY.value for package in plugins.PACKAGES) == ("ft", "xt", "lx", "ru", "ar", "ju", "cs")
        assert {package.FAMILY for package in plugins.PACKAGES} == set(Family)
    else:
        from netops_core import transport_lanes
        if family == "ar":
            from netops_core.plugins.ar.read import hpage
            check_arista()
        else:
            from netops_core.plugins.ju.read import hpage
            check_juniper()
        transport_lanes.check_transport_mapping(hpage.PLATFORMS, hpage._SSH_TRANSPORTS, {}, {})
        assert set(hpage._SSH_TRANSPORTS.values()) == {"exec"}
        assert not hpage.read_from_device("cisco_ios")
        for profile in hpage.PLATFORMS:
            assert hpage.read_from_device(profile)
            assert profile in hpage._OTHER_DIFF_PLATFORMS and profile in hpage._MARKER_DIFF_PLATFORMS
            assert hpage._config_read(profile, lambda platform, key, default: key == "CLI_CONFIG_READ")
            scan = Mock()
            assert all(parser.keywords["scan"] is scan for parser in hpage._page_structured(scan)[profile].values())
        assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
        assert all(name.split(".")[2] == family for name in sys.modules if name.startswith("netops_core.plugins."))
    assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
