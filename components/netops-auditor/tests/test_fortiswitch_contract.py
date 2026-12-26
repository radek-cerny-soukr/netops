"""The shared FortiSwitch audit contract, replayed from the captured lab sessions.

Every answer is the recorded byte stream of one step. Files under ``fixtures/fortiswitch/derived``
are marked derived fixtures (see PROVENANCE.md there) for classes the lab did not produce.
"""
import json
import re
from pathlib import Path

import pytest

from netops_core.plugins.ft.audit import fortiswitch_audit as audit
from netops_core.plugins.ft.audit import l1_fortiswitch as l1
from netops_auditor import platforms
from netops_auditor.platforms import HIDDEN, INCOMPLETE, VISIBLE

FIXTURES = Path(__file__).parent / "fixtures" / "fortiswitch"
F60 = FIXTURES / "fg60f-7.6.9"
F80 = FIXTURES / "fg80f-ha-8.0.3"
F80_324 = FIXTURES / "fg80f-ha-8.0.3-s324g"
DERIVED = FIXTURES / "derived"
SN108 = "S000SSSS00000002"
SN224 = "S000SSSS00000003"
SN224B = "S000SSSS00000004"
SN324 = "S000SSSS00000005"
SN324B = "S000SSSS00000006"
R60 = ("FortiGate-60F", "7.6.9", "3752")
R80 = ("FortiGate-80F", "8.0.3", "0253")
CATALOG = (
    "scope.custom-command", "mgmt.cleartext-access", "aaa.local-password-unmanaged", "snmp.legacy-community",
    "snmp.community-any-host", "snmp.v3-below-authpriv", "logging.no-destination", "logging.severity",
    "stp.access-port-stp-off", "stp.edge-without-bpdu-guard", "stp.loop-guard-missing", "stp.guard-triggered",
    "l2.storm-control-off", "l2.unused-port-enabled", "l2.idle-port-enabled", "l2.access-default-vlan",
    "lldp.auto-isl-on-access", "lldp.tx-on-access", "lldp.med-outside-voice-ports",
    "nac.access-port-unauthenticated", "nac.open-auth", "dhcp.snooping-disabled", "dhcp.trusted-access-port",
    "dhcp.ip-source-guard-off", "poe.unused-port-powered", "poe.pre-standard-detection",
    "services.firmware-below-minimum",
)
SESSIONS = (
    (F60 / "good" / "ro", SN108, "$"), (F60 / "good" / "sa", SN108, "#"), (F60 / "bad" / "sa", SN108, "#"),
    (F80 / "good" / "ro", SN224, "$"), (F80 / "good" / "ro", SN224B, "$"), (F80 / "good" / "sa", SN224, "#"),
    (F80 / "bad" / "sa", SN224, "#"), (F80 / "bad" / "sa", SN224B, "#"),
    (F80_324 / "good" / "ro", SN324, "$"), (F80_324 / "good" / "ro", SN324B, "$"),
)


def extend_custom_command(answer, commands, name=b"fswd1-cc"):
    """Append encoded CLI to a named custom-command in the captured controller answer."""
    header = rb'(?m)^    edit "' + re.escape(name) + rb'"\r?\n'
    block, = re.finditer(header + rb'(?:        [^\r\n]*\r?\n)*', answer)
    command, = re.finditer(rb'(?m)^        set command "(?:\\.|[^"\\\r\n])*"(?=\r?$)', block[0])
    position = block.start() + command.end() - 1
    return answer[:position] + commands + answer[position:]


def session(directory, serial):
    """Answers of one captured session to the allowlisted steps, matched by the echoed command.

    The `neighbors-detail` step came after the D1 captures; its answer is derived (PROVENANCE.md):
    under an account without diagnose the session's own `neighbors-summary` refusal, otherwise the
    live answer of the same switch (``<controller>/live-ro/``) between the echo and the session's
    prompt. HA secondary sessions keep the step unanswered. The 324G session recorded the step itself.
    """
    sections = {step.command: step.section for step in audit.ssh_steps(serial)}
    answers = {}
    for path in sorted(directory.glob("[0-9][0-9][0-9]-*.txt")):
        data = path.read_bytes()
        echo = data.partition(b"\r\r\n")[0].replace(b" \x08", b"").decode().rstrip()
        if echo in sections:
            answers[sections[echo]] = data
    summary = answers.get(audit.D_LLDP)
    if summary is not None and audit.D_LLDP_DETAIL not in answers and directory.parent.name != "ha-secondary":
        command = next(step.command for step in audit.ssh_steps(serial) if step.section == audit.D_LLDP_DETAIL)
        rest = summary.partition(b"\r\r\n")[2]
        if b"Unknown action 0" in rest:
            answers[audit.D_LLDP_DETAIL] = command.encode() + b"\r\r\n" + rest
        else:
            live = live_detail(directory.parent.parent, serial)
            prompt = summary[summary.rindex(b"\n") + 1:]
            answers[audit.D_LLDP_DETAIL] = (command.encode() + b"\r\r\n"
                                            + live[:live.rindex(b"\n") + 1].replace(b"\n", b"\r\n") + prompt)
    return answers


def live_detail(controller, serial, kind="detail"):
    """The live `lldp neighbors-<kind>` answer of 2026-12-06 (account with diagnose), as the collector got it."""
    return (controller / "live-ro" / f"lldp_neighbors_{kind}_serial{serial[-1]}.txt").read_bytes()


def classify(section, data, serial, release):
    return audit.classify(section, data, serial=serial, controller_release=release)


def derived(name):
    return (DERIVED / name).read_bytes()


def test_steps_are_the_fixed_allowlist():
    steps = audit.ssh_steps(SN108)
    commands = [step.command for step in steps]
    assert commands[:2] == ["get system status", "get system ha status"]
    shows = [command for command in commands if command.startswith("show full-configuration ")]
    assert shows == [f"show full-configuration switch-controller managed-switch {SN108}",
                     *(f"show full-configuration {name}" for name in audit.CONTROLLER_GLOBALS),
                     "show full-configuration system interface"]
    assert [command for command in commands if command.startswith("diagnose ")] == [
        f"diagnose switch-controller switch-info status {SN108}",
        f"diagnose switch-controller switch-info stp {SN108} 0",
        f"diagnose switch-controller switch-info port-stats {SN108}",
        f"diagnose switch-controller switch-info lldp neighbors-summary {SN108}",
        f"diagnose switch-controller switch-info lldp neighbors-detail {SN108}",
    ]
    assert len(commands) == 2 + len(shows) + 5
    for word in ("execute", "get-conn-status", "system ntp", "poe", "stp-settings", "802-1X-settings"):
        assert not any(word in command for command in commands)
    assert len({step.section for step in steps}) == len(steps)
    assert {step.section for step in steps} == set(audit.FAMILY)
    assert set(audit.FAMILIES) == {"identity", "switch-config", "controller-globals", "fortilink-vlans", "operational"}
    for bad in ("", "s000ssss00000002", "S000SSSS0000000222", "S000SSSS000", f"{SN108} 0", f"{SN108};", None):
        with pytest.raises(ValueError):
            audit.ssh_steps(bad)
    with pytest.raises(ValueError):
        audit.classify("switch-controller acl", b"", serial=SN108)


def test_proven_paths_and_switch_builds_match_the_captures():
    assert set(audit.PROVEN_PATHS) == {R60, R80} == set(audit.PROVEN_SWITCHES)
    captured = {}
    for directory, serial, release, switch in ((F60 / "good" / "sa", SN108, R60, "FortiSwitch-108E"),
                                               (F80 / "good" / "sa", SN224, R80, "FortiSwitch-224E-POE"),
                                               (F80_324 / "good" / "ro", SN324, R80, "FortiSwitch-324G"),
                                               (F80_324 / "good" / "ro", SN324B, R80, "FortiSwitch-324G")):
        snapshot = l1.project(session(directory, serial), serial)
        assert (snapshot.fact("controller.model"), snapshot.fact("controller.version"),
                snapshot.fact("controller.build")) == release
        firmware = snapshot.fact("switch.firmware")
        captured.setdefault(release, set()).add((firmware["model"], firmware["version"], firmware["build"]))
        assert firmware["model"] == switch
        assert set(audit.ssh_steps(serial)) and all(
            audit.proven(release, step.section) for step in audit.ssh_steps(serial))
        absent = {field for name, (field, _values) in l1.PORT_FIELDS.items()
                  if any(key.endswith("." + name) for key in snapshot.gaps)}
        poe_less = {l1.PORT_FIELDS[name][0] for name in l1.POE_FIELDS
                    if all(name not in port for port in snapshot.fact("ports").values())}
        assert absent | poe_less == audit.ABSENT_PORT_FIELDS[switch]
    assert captured == audit.PROVEN_SWITCHES
    assert {(model, f"{version} build{build}") for switches in captured.values()
            for model, version, build in switches} == set(audit.TESTED_SWITCH_FIRMWARE)


@pytest.mark.parametrize("directory,serial,marker", SESSIONS, ids=lambda value: str(value)[-20:])
def test_every_step_of_a_captured_session_is_complete(directory, serial, marker):
    answers = session(directory, serial)
    assert set(answers) == set(audit.FAMILY)
    steps = l1.steps(answers, serial)
    assert {section: answer.visibility.state for section, answer in steps.items()} == dict.fromkeys(answers, VISIBLE)
    assert {answer.prompt for answer in steps.values()} == {marker}
    snapshot = l1.project(answers, serial)
    assert not set(snapshot.gaps) & set(l1.FACTS)
    assert set(snapshot.gaps.values()) <= {"field-absent"}
    assert l1.parse(snapshot.text()) == snapshot


@pytest.mark.parametrize("state", ("ro", "ro-sa", "sa"))
def test_complete_empty_table(state):
    for directory, serial in ((F60, SN108), (F80, SN224)):
        steps = l1.steps(session(directory / "good" / state, serial), serial)
        for section in (audit.CUSTOM_COMMAND, audit.SNMP_COMMUNITY, audit.SNMP_USER):
            assert steps[section].complete and steps[section].empty
        assert steps[audit.MANAGED_SWITCH].complete and not steps[audit.MANAGED_SWITCH].empty
    bad = l1.steps(session(F60 / "bad" / "sa", SN108), SN108)
    assert bad[audit.CUSTOM_COMMAND].complete and not bad[audit.CUSTOM_COMMAND].empty


def test_missing_custom_command_block_is_empty_only_in_a_complete_record():
    good = l1.project(session(F60 / "good" / "ro", SN108), SN108)
    assert good.fact("switch.custom_commands") == []
    assert l1.project(session(F60 / "bad" / "sa", SN108), SN108).fact("switch.custom_commands") == ["fswd1-cc"]
    assert l1.project(session(F80 / "bad" / "sa", SN224B), SN224B).fact("switch.custom_commands") == ["fswd1-cc"]
    # Derived: the same record cut short, and the record of the other switch.
    answers = session(F60 / "good" / "ro", SN108)
    answers[audit.MANAGED_SWITCH] = derived("fg60f-7.6.9/managed_switch_serial2_cut.txt")
    cut = l1.project(answers, SN108)
    assert cut.gap("switch.custom_commands") == "truncated" and cut.fact("switch.custom_commands") is None
    assert cut.gap("ports") == "truncated"
    answers = session(F80 / "good" / "ro", SN224)
    answers[audit.MANAGED_SWITCH] = derived("fg80f-ha-8.0.3/managed_switch_serial3_foreign.txt")
    foreign = l1.project(answers, SN224)
    assert foreign.gap("switch.custom_commands") == foreign.gap("switch.serial") == "truncated"


@pytest.mark.parametrize("directory,serial,release", ((F60, SN108, R60), (F80, SN224, R80)))
def test_refusal_under_read_only_super_admin(directory, serial, release):
    answers = session(directory / "good" / "ro-sa", serial)
    for section in audit.OPERATIONAL:
        assert classify(section, answers[section], serial, release).visibility.reason == "permission-denied"
        assert classify(section, answers[section], serial, release).visibility.state == HIDDEN
        # The same words on a build without a proven path name no cause.
        for other in (None, ("FortiGate-60F", "7.6.8", "3744")):
            answer = classify(section, answers[section], serial, other)
            assert (answer.visibility.state, answer.visibility.reason) == (INCOMPLETE, "command-rejected")
    snapshot = l1.project(answers, serial)
    for fact in l1.OPERATIONAL_FACTS:
        assert snapshot.gap(fact) == "permission-denied"
    assert snapshot.fact("ports") and snapshot.fact("mgmt.allowaccess") == {
        "mgmt": ["https", "ping", "ssh"], "internal": ["https", "ping", "ssh"]}
    assert l1.port_role(snapshot, "port5") == "permission-denied"
    assert l1.port_role(snapshot, "port5", uplink_ports={"port1"}) == "access"


def test_return_code_160_is_not_a_permission_refusal():
    # Derived: the -160 answer of a node without a sub-table under an allowlisted step.
    answer = classify(audit.SWITCH_LOG, derived("fg60f-7.6.9/switch_log_return_160.txt"), SN108, R60)
    assert (answer.visibility.state, answer.visibility.reason) == (INCOMPLETE, "command-rejected")


def test_truncation_and_missing_frame():
    # Derived: stream cut inside the record, and an answer without `config ... end`.
    cut = classify(audit.MANAGED_SWITCH, derived("fg60f-7.6.9/managed_switch_serial2_cut.txt"), SN108, R60)
    unframed = classify(audit.CUSTOM_COMMAND, derived("fg60f-7.6.9/custom_command_unframed.txt"), SN108, R60)
    assert cut.visibility.reason == unframed.visibility.reason == "truncated"
    real = (F60 / "good" / "ro" / "010-show_full_configuration_switch_controller_custom_command.txt").read_bytes()
    assert classify(audit.CUSTOM_COMMAND, real[:-len(b"FortiGate-60F $ ")], SN108, R60).visibility.reason == "truncated"


def test_foreign_serial_is_truncated():
    # Derived: answers about the other switch to the steps of serial3.
    for section, name in ((audit.MANAGED_SWITCH, "managed_switch_serial3_foreign.txt"),
                          (audit.D_STATUS, "status_serial3_foreign.txt")):
        answer = classify(section, derived("fg80f-ha-8.0.3/" + name), SN224, R80)
        assert answer.visibility.reason == "truncated"
    # The real answers name neighbours, trunks and the controller; those are not identities of the answer.
    answers = session(F80 / "good" / "ro", SN224)
    assert all(classify(section, answers[section], SN224, R80).complete for section in audit.OPERATIONAL)


def test_relayed_more_marker_versus_terminal_pager():
    status = F80 / "good" / "ro" / "050-diagnose_switch_controller_switch_info_status_serial3.txt"
    data = status.read_bytes()
    assert b"--More-- \r" in data
    relayed = classify(audit.D_STATUS, data, SN224, R80)
    assert relayed.complete and "--More--" not in relayed.body and "Serial-Number: " + SN224 in relayed.body
    # Derived: the same stream stopped right after the marker. The marker at the end of the bytes
    # read so far is undecided (the erase may still come); without the prompt the answer is cut.
    cut = derived("fg80f-ha-8.0.3/status_serial3_cut_at_relay.txt")
    assert data.startswith(cut)
    assert classify(audit.D_STATUS, cut, SN224, R80).visibility.reason == "truncated"
    # Every split of the relay between reads gives the same complete answer once the prompt came.
    marker = data.index(b"--More-- ")
    for end in range(marker, marker + len(b"--More-- \r         \r") + 1):
        assert classify(audit.D_STATUS, data[:end], SN224, R80).visibility.reason == "truncated"
    # Only the collector proves a pager (marker still last at its idle limit); it is never answered.
    assert audit.failed(audit.D_STATUS, "pager").visibility == platforms.SectionVisibility(INCOMPLETE, "pager")
    answers = session(F80 / "good" / "ro", SN224)
    answers[audit.D_STATUS] = audit.failed(audit.D_STATUS, "pager")
    assert l1.project(answers, SN224).gap("switch.firmware") == "pager"
    late = (F80 / "bad" / "sa" / "061-diagnose_switch_controller_switch_info_status_serial4.txt").read_bytes()
    assert late.index(b"--More--") > late.index(b"Version: ")
    snapshot = l1.project(session(F80 / "bad" / "sa", SN224B), SN224B)
    assert snapshot.fact("switch.firmware") == {"model": "FortiSwitch-224E-POE", "version": "8.0.2", "build": "0107"}


def test_line_ends_and_echo_artefact():
    source = (F60 / "bad" / "sa" / "030-show_full_configuration_switch_controller_snmp_community.txt").read_bytes()
    lf = derived("fg60f-7.6.9/snmp_community_lf.txt")
    assert b"\r" not in lf and b"\r\n" in source
    answers = session(F60 / "bad" / "sa", SN108)
    expected = l1.project(answers, SN108).fact("snmp.communities")
    answers[audit.SNMP_COMMUNITY] = lf
    assert l1.project(answers, SN108).fact("snmp.communities") == expected
    echoed = (F60 / "good" / "ro" / "047-show_full_configuration_switch_controller_managed_switch_serial2.txt")
    assert b" \x08" in echoed.read_bytes().partition(b"\r\r\n")[0]
    assert classify(audit.MANAGED_SWITCH, echoed.read_bytes(), SN108, R60).complete


@pytest.mark.parametrize("state", ("sa", "ro-sa"))
def test_ha_secondary(state):
    answers = session(F80 / "ha-secondary" / state, SN224)
    assert {audit.STATUS, audit.HA_STATUS, audit.MANAGED_SWITCH, audit.D_STATUS} <= set(answers)
    snapshot = l1.project(answers, SN224)
    assert snapshot.fact("controller.ha_role") == "secondary"
    assert {answer.role for answer in l1.steps(answers, SN224).values()} == {"Secondary"}
    for fact in l1.OPERATIONAL_FACTS:
        assert snapshot.gap(fact) == "ha-secondary"
    primary = l1.project(session(F80 / "good" / "sa", SN224), SN224)
    assert snapshot.fact("ports") == primary.fact("ports")
    assert snapshot.gap("snmp.communities") == "not-collected"
    assert l1.port_role(snapshot, "port2") == "ha-secondary"


def test_field_absent_and_no_poe_hardware():
    small = l1.project(session(F60 / "good" / "sa", SN108), SN108)
    ports = small.fact("ports")
    assert set(ports) == {f"port{number}" for number in range(1, 11)}
    for name, port in ports.items():
        assert port["poe_capable"] is False and "poe_enabled" not in port and "poe_pre_standard" not in port
        assert small.gap(f"ports.{name}.ip_source_guard") == "field-absent"
        assert not small.gap(f"ports.{name}.poe_enabled")
    poe = l1.project(session(F80 / "bad" / "sa", SN224), SN224).fact("ports")["port10"]
    assert poe["poe_capable"] is True and poe["poe_enabled"] is True and poe["poe_pre_standard"] is True
    assert poe["ip_source_guard"] is False and poe["dhcp_trusted"] is True
    assert l1.outcome("no-poe-hardware") == "not-applicable" and l1.outcome("field-absent") == "not-evaluated"


def test_effective_values_and_good_bad_facts():
    good = l1.project(session(F60 / "good" / "sa", SN108), SN108)
    bad = l1.project(session(F60 / "bad" / "sa", SN108), SN108)
    assert good.fact("snmp.communities") == [] and good.fact("snmp.users") == []
    assert bad.fact("snmp.communities") == [{"name_present": True, "status": True, "query_v1": True,
                                             "query_v2c": True, "any_host": True,
                                             "hosts": [{"id": "1", "ip": "0.0.0.0 0.0.0.0"}]}]
    assert bad.fact("snmp.users") == [{"name": "fswd1canaryuser", "queries": True, "security_level": "auth-no-priv",
                                       "auth_pwd_present": True, "priv_pwd_present": False}]
    assert bad.fact("mgmt.allowaccess")["mgmt"] == ["https", "ping", "ssh", "http"]
    assert good.fact("ports")["port6"]["status_up"] is False and bad.fact("ports")["port6"]["status_up"] is True
    assert bad.fact("ports")["port7"]["dhcp_trusted"] is True
    assert good.fact("logging.switch_log") == {"status": True, "severity": "notification"}
    assert good.fact("logging.remote_log") == {"syslogd": {"status": False}, "syslogd2": {"status": False}}
    assert good.fact("l2.storm_control_broadcast") is False
    assert good.fact("l2.storm_control_policies") == {"default": "global", "auto-config": "disabled"}
    assert good.fact("lldp.profiles")["default-auto-isl"] == {"auto_isl": True, "med_voice": False}
    assert good.fact("lldp.profiles")["fortivoice.fortilink"]["med_voice"] is True
    assert good.fact("nac.policies") == {"802-1X-policy-default": {"open_auth": False}}
    assert good.fact("fortilink.vlans")["_default"] == {"vlanid": 1, "dhcp_snooping": False,
                                                        "ip": "198.51.100.1 255.255.255.0"}
    assert good.fact("aaa.login_passwd_override") is False
    kit = l1.project(session(F80 / "bad" / "sa", SN224), SN224)
    assert kit.fact("aaa.login_passwd_override") is True and kit.fact("aaa.login_passwd_present") is True
    assert kit.fact("snmp.users")[0]["auth_pwd_present"] is True
    # Derived: an enabled override and missing override fields leave the effective value open.
    answers = session(F60 / "good" / "sa", SN108)
    answers[audit.MANAGED_SWITCH] = derived("fg60f-7.6.9/managed_switch_serial2_overrides.txt")
    assert classify(audit.MANAGED_SWITCH, answers[audit.MANAGED_SWITCH], SN108, R60).complete
    override = l1.project(answers, SN108)
    for fact in ("snmp.communities", "snmp.users", "logging.switch_log", "l2.storm_control_broadcast"):
        assert override.gap(fact) == "effective-value-unresolved"
    assert override.fact("logging.remote_log") == good.fact("logging.remote_log")


@pytest.mark.parametrize("directory,serial", ((F60 / "bad" / "sa", SN108), (F80 / "bad" / "sa", SN224),
                                              (F60 / "bad" / "ro-sa", SN108), (F80 / "bad" / "ro-sa", SN224B)))
def test_projection_keeps_network_values_and_no_secret(directory, serial):
    answers = session(directory, serial)
    raw = b"".join(answers.values())
    assert b"<community-redacted>" in raw and b"%0a" in raw
    assert b"ENC <enc-redacted>" in raw or b"set auth-pwd *" in raw
    snapshot = l1.project(answers, serial)
    text = snapshot.text()
    for secret in ("community-redacted", "enc-redacted", "ENC", '"*"'):
        assert secret not in text
    # Network values stay as printed: the custom-command body (no secret in it), the SNMP host,
    # the FortiLink VLAN addresses and the port MAC addresses.
    port = "port7" if serial == SN108 else "port10"
    assert snapshot.fact("controller.custom_command_bodies") == {
        "fswd1-cc": f"config switch interface%0a edit {port}%0a end%0a"}
    assert snapshot.fact("snmp.communities")[0]["hosts"] == [{"id": "1", "ip": "0.0.0.0 0.0.0.0"}]
    assert snapshot.fact("fortilink.vlans")["quarantine"]["ip"] == "203.0.113.1 255.255.255.240"
    assert all(port["mac"].startswith("00:00:5e:00:53:") for port in snapshot.fact("ports").values())


def test_custom_command_secret_values_are_masked():
    masked = l1.masked_command('config system admin%0a edit "admin"%0a set password ENC AAAAsecret%0a next%0a end%0a'
                               'config system snmp community%0a edit 1%0a set name "commsecret"%0a'
                               ' config hosts%0a edit 1%0a set ip 192.0.2.10 255.255.255.255%0a next%0a end%0a'
                               ' next%0a end%0aconfig switch interface%0a edit port7%0a set native-vlan 10%0a'
                               ' set description "uplink to 192.0.2.1"%0a next%0a end%0a')
    assert "AAAAsecret" not in masked and "commsecret" not in masked
    assert 'set password <masked>' in masked and 'set name <masked>' in masked
    for value in ("set ip 192.0.2.10 255.255.255.255", "set native-vlan 10", 'set description "uplink to 192.0.2.1"',
                  'edit "admin"', "edit port7"):
        assert value in masked
    assert l1.masked_command("set psksecret ENC abc%0aset auth-pwd *%0a") == (
        "set psksecret <masked>%0aset auth-pwd <masked>%0a")


def test_field_abbreviations_are_resolved_in_their_table():
    # fsw-integ-r2 finding 1: `pri` is `priority` in the STP tables, not a prefix of `priv-pwd`.
    stp = "config switch stp instance%0a edit 1%0a set pri 32768%0a config stp-port%0a edit port1%0a set pri 128%0a"
    assert l1.masked_command(stp) == stp
    assert l1.masked_command("config system snmp user%0a edit u%0a set pri x%0a set priv-pw y%0a set priv-pr sha%0a") == (
        "config system snmp user%0a edit u%0a set pri <masked>%0a set priv-pw <masked>%0a set priv-pr sha%0a")
    # Outside a known table: exact secret names and abbreviations without a non-secret alternative.
    assert l1.masked_command("set pri 5%0aset pas x%0aset auth-pwd y%0aset n 3%0a") == (
        "set pri 5%0aset pas <masked>%0aset auth-pwd <masked>%0aset n 3%0a")


def test_snapshot_format_is_strict():
    snapshot = l1.project(session(F80 / "good" / "ro", SN224), SN224, known_switches=(SN224B,))
    document = json.loads(snapshot.text())
    assert document["format"] == "fortiswitch-audit-v1" and l1.parse(snapshot.text()) == snapshot
    for broken in (
        {**document, "facts": {**document["facts"], "unknown": 1}},
        {**document, "facts": {**document["facts"], "switch.serial": "not-a-serial"}},
        {**document, "gaps": {**document["gaps"], "ports.port1.status_up": "maybe"}},
        {**document, "gaps": {**document["gaps"], "switch.serial": "truncated"}},
        {**document, "gaps": {**document["gaps"], "ports.port1.unknown": "field-absent"}},
        {**document, "format": "fortiswitch-audit-v0"},
    ):
        with pytest.raises(l1.ParseError):
            l1.parse(json.dumps(broken))


def test_operational_facts_and_port_roles():
    lab = l1.project(session(F60 / "good" / "ro", SN108), SN108)
    assert lab.fact("ops.stp_flags")["port2"] == ["EN", "ED"]
    assert lab.fact("ops.stp_ports")["port2"] == {"role": "DESIGNATED", "state": "FORWARDING"}
    assert lab.fact("ops.port_link")["port3"] == {"admin_up": True, "link_up": False, "mac": "00:00:5E:00:53:03"}
    assert lab.fact("ops.lldp")["port1"] == {"up": True, "neighbor": "controller", "bridge": True,
                                             "system_name": "FortiGate-60F", "ttl": "120", "capability": "BR",
                                             "med_type": "Network", "port_id": "a"}
    assert lab.fact("ops.lldp")["port3"] == {"up": False, "neighbor": "none", "bridge": False}
    assert l1.port_role(lab, "port1") == "uplink"
    assert l1.port_role(lab, "port3") == "port-role-unproven"
    assert l1.port_role(lab, "port3", uplink_ports=("port1",)) == "access"
    assert l1.port_role(lab, "port1", uplink_ports=()) == "port-role-unproven"
    kit = l1.project(session(F80 / "good" / "ro", SN224), SN224, known_switches=(SN224B,))
    lldp = kit.fact("ops.lldp")
    assert lldp["port2"]["neighbor"] == lldp["port23"]["neighbor"] == "controller"
    assert lldp["port13"]["neighbor"] == "managed-switch" and lldp["port3"]["neighbor"] == "other"
    assert [l1.port_role(kit, port) for port in ("port2", "port13", "port3", "port15")] == [
        "uplink", "uplink", "port-role-unproven", "port-role-unproven"]
    unknown = l1.project(session(F80 / "good" / "ro", SN224), SN224)
    assert unknown.fact("ops.lldp")["port13"]["neighbor"] == "other"
    # Derived: guard flags that the lab did not trigger.
    answers = session(F60 / "good" / "ro", SN108)
    answers[audit.D_STP] = derived("fg60f-7.6.9/stp_serial2_0_guard_flags.txt")
    flags = l1.project(answers, SN108).fact("ops.stp_flags")
    assert (flags["port6"], flags["port7"], flags["port8"]) == (["ED", "BG"], ["ED", "LP"], ["ED", "RG"])


def test_offline_and_missing_steps():
    answers = {section: data for section, data in session(F60 / "good" / "sa", SN108).items()
               if section not in audit.OPERATIONAL}
    offline = l1.project(answers, SN108, offline=True)
    for fact in l1.OPERATIONAL_FACTS:
        assert offline.gap(fact) == "offline-no-operational-state"
    assert offline.fact("ports")
    assert l1.project(answers, SN108).gap("switch.firmware") == "not-collected"


def test_rule_dependency_table_covers_exactly_the_catalog():
    assert set(l1.RULES) == {"fortiswitch." + name for name in CATALOG}
    assert len(l1.RULES) == 27
    for dropped in ("scope.not-authorized-up", "stp.disabled", "time.no-authoritative-source"):
        assert "fortiswitch." + dropped not in l1.RULES
    reasons = set(l1.GAP_REASONS) | set(l1.NOT_APPLICABLE)
    for rule, dependency in l1.RULES.items():
        assert dependency.facts
        for fact in dependency.facts:
            base, _star, field = fact.partition(".*.")
            assert base in l1.FACTS and (not field or field in l1.MAP_FACTS[base])
        assert set(dependency.reasons) <= reasons
        assert set(dependency.sections) <= set(audit.FAMILY) and audit.STATUS in dependency.sections
        assert dependency.ports in ("", "access", "unused", "outside-voice", "referenced", "all")
        if dependency.ports == "access":
            assert "port-role-unproven" in dependency.reasons and "fortiswitch_uplink_ports" in dependency.policy
            assert audit.D_LLDP in dependency.sections
    assert l1.RULES["fortiswitch.services.firmware-below-minimum"].sections == (audit.D_STATUS, audit.STATUS)
    assert "no-poe-hardware" in l1.RULES["fortiswitch.poe.pre-standard-detection"].reasons
    assert "effective-value-unresolved" in l1.RULES["fortiswitch.l2.storm-control-off"].reasons


# Regressions of the revised collection contract. Files under derived/ are marked
# derived fixtures (PROVENANCE.md); every other answer is a captured lab byte stream.

@pytest.mark.parametrize("section,name", (
    (audit.D_STP, "fg60f-7.6.9/stp_serial2_0_no_legend.txt"),
    (audit.D_PORT_STATS, "fg60f-7.6.9/port_stats_serial2_cut_block.txt"),
    (audit.D_LLDP, "fg80f-ha-8.0.3/lldp_serial3_row_after_blank.txt"),
    (audit.D_LLDP, "fg80f-ha-8.0.3/lldp_serial3_unparsed_row.txt"),
))
def test_operational_answers_are_complete_only_in_their_full_format(section, name):
    serial, release = (SN108, R60) if name.startswith("fg60f") else (SN224, R80)
    data = derived(name)
    # Vdom line, serial and prompt are all there; the table itself is not complete.
    assert b"Vdom: root" in data and serial.encode() in data
    answer = classify(section, data, serial, release)
    assert (answer.visibility.state, answer.visibility.reason) == (INCOMPLETE, "unrecognized-output")
    directory = (F60 if serial == SN108 else F80) / "good" / "ro"
    answers = session(directory, serial)
    answers[section] = data
    snapshot = l1.project(answers, serial)
    fact = {audit.D_STP: "ops.stp_flags", audit.D_PORT_STATS: "ops.port_link", audit.D_LLDP: "ops.lldp"}[section]
    assert snapshot.gap(fact) == "unrecognized-output" and snapshot.fact(fact) is None
    # l2.idle-port-enabled reads both tables; one table not proven complete leaves it without input.
    dependency = l1.RULES["fortiswitch.l2.idle-port-enabled"]
    assert {"ops.port_link", "ops.lldp"} == set(dependency.facts)
    assert any(snapshot.gap(name) for name in dependency.facts) is (section != audit.D_STP)


# The live `neighbors-summary` of 2026-12-09 with two neighbours on port16 (a host and a virtual machine behind it,
# PROVENANCE.md), framed like the captured step: the echo and the closing prompt of `good/ro`, CR LF line ends.
TWO_NEIGHBORS = F80 / "live-ro" / "lldp_neighbors_summary_serial3_two_neighbors.txt"


def two_neighbor_summary():
    captured = session(F80 / "good" / "ro", SN224)[audit.D_LLDP]
    echo, prompt = captured.partition(b"\r\r\n")[0], captured[captured.rindex(b"\n") + 1:]
    return echo + b"\r\r\n" + TWO_NEIGHBORS.read_bytes().replace(b"\n", b"\r\n") + prompt


def test_port_with_two_lldp_neighbours_is_a_complete_summary_with_both_rows():
    answer = classify(audit.D_LLDP, two_neighbor_summary(), SN224, R80)
    assert answer.complete, answer.visibility
    rows = answer.tree["rows"]
    assert len(rows) == 28 and all(len(neighbors) == 1 for port, neighbors in rows.items() if port != "port16")
    assert [(row["device"], row["capability"], row["port_id"]) for row in rows["port16"]] == [
        ("host01", "BRWS", "00:00:5e:00:53:03"), ("host02", "-", "eth0")]
    assert all(row["up"] for row in rows["port16"])


@pytest.mark.parametrize("edit", [
    # the second row of a port prints another port status
    (b"  port16      Up       host02 ", b"  port16      Down     host02 "),
    # a port without a neighbour prints one row only
    (b"  port1       Down     -                           -     -           -         -\r\n",
     b"  port1       Down     -                           -     -           -         -\r\n"
     b"  port1       Down     -                           -     -           -         -\r\n"),
], ids=("status-differs", "empty-row-twice"))
def test_repeated_port_rows_outside_the_documented_table_stay_unrecognized(edit):
    data = two_neighbor_summary()
    assert edit[0] in data
    answer = classify(audit.D_LLDP, data.replace(*edit), SN224, R80)
    assert answer.visibility.reason == "unrecognized-output"


def test_port_with_two_lldp_neighbours_is_projected_as_one_port_of_other_devices():
    answers = session(F80 / "good" / "ro", SN224)
    answers[audit.D_LLDP] = two_neighbor_summary()
    kit = l1.project(answers, SN224, known_switches=(SN224B,))
    assert not kit.gap("ops.lldp")
    lldp = kit.fact("ops.lldp")
    # the first row decides when no neighbour is the controller or a managed switch; the count says there are two
    assert lldp["port16"] == {"up": True, "neighbor": "other", "bridge": False, "system_name": "host01", "ttl": "120",
                              "capability": "BRWS", "port_id": "00:00:5e:00:53:03", "neighbor_count": 2}
    assert lldp["port24"]["neighbor"] == "controller" and "neighbor_count" not in lldp["port24"]
    assert l1.port_role(kit, "port16") == "port-role-unproven"
    assert l1.port_role(kit, "port16", ["port2", "port13", "port14", "port24"]) == "access"
    assert l1.parse(kit.text()) == kit


def test_a_managed_switch_among_several_neighbours_keeps_the_uplink_evidence():
    rows = {"port16": [{"up": True, "device": "host01", "ttl": "120", "capability": "BRWS", "med": "-",
                        "port_id": "eth0"},
                       {"up": True, "device": SN224B, "ttl": "120", "capability": "BR", "med": "-",
                        "port_id": "port16"}]}
    record = l1._lldp(rows, set(), (SN224B,))["port16"]
    assert record == {"up": True, "neighbor": "managed-switch", "bridge": True, "system_name": SN224B, "ttl": "120",
                      "capability": "BR", "port_id": "port16", "neighbor_count": 2}


def test_operational_tables_of_the_captures_parse_row_by_row():
    for directory, serial, ports in ((F60 / "good" / "ro", SN108, 10), (F80 / "good" / "ro", SN224, 28),
                                     (F80 / "good" / "ro", SN224B, 28)):
        steps = l1.steps(session(directory, serial), serial)
        assert len(steps[audit.D_LLDP].tree["rows"]) == ports
        assert len(steps[audit.D_PORT_STATS].tree["ports"]) >= ports
        assert steps[audit.D_STP].tree["ports"]
    # The HA secondary prints the LLDP header without a table: not a complete answer.
    secondary = l1.steps(session(F80 / "ha-secondary" / "sa", SN224), SN224)
    assert secondary[audit.D_LLDP].visibility.reason == "unrecognized-output"
    assert secondary[audit.D_PORT_STATS].complete and secondary[audit.D_PORT_STATS].tree == {"offline": True}


COLLISIONS = b"0 fragments, 0 undersizes, n/a collisions, 0 jabbers\r\n"
COLLISIONS_NOTE = b"         (collisions are not counted by this switch ASIC)\r\n"


@pytest.mark.parametrize("serial,linked,idle", ((SN324, "port2", "port1"), (SN324B, "port1", "port2")))
def test_port_stats_without_a_collision_counter_are_complete(serial, linked, idle):
    data = session(F80_324 / "good" / "ro", serial)[audit.D_PORT_STATS]
    assert data.count(COLLISIONS + COLLISIONS_NOTE) == 29
    answer = classify(audit.D_PORT_STATS, data, serial, R80)
    assert answer.complete, answer.visibility
    assert set(answer.tree["ports"]) == {*(f"port{number}" for number in range(1, 29)), "internal"}
    assert answer.tree["ports"][linked]["link_up"] is True and answer.tree["ports"][idle]["link_up"] is False
    # The note is optional.
    without = classify(audit.D_PORT_STATS, data.replace(COLLISIONS_NOTE, b""), serial, R80)
    assert without.complete and without.tree == answer.tree


@pytest.mark.parametrize("old,new", (
    (COLLISIONS, COLLISIONS.replace(b"n/a", b"0")),
    (COLLISIONS_NOTE, COLLISIONS_NOTE * 2),
    (COLLISIONS_NOTE, b"\r\n" + COLLISIONS_NOTE),
    (COLLISIONS_NOTE, b"         (collisions are not counted)\r\n"),
    (COLLISIONS, COLLISIONS.replace(b"0 jabbers", b"n/a jabbers")),
    (COLLISIONS, COLLISIONS.replace(b"n/a", b"unknown")),
), ids=("note-below-a-count", "note-twice", "note-after-blank", "other-note", "other-counter", "other-word"))
def test_other_port_stats_shapes_stay_unrecognized(old, new):
    data = session(F80_324 / "good" / "ro", SN324)[audit.D_PORT_STATS]
    assert old in data
    answer = classify(audit.D_PORT_STATS, data.replace(old, new, 1), SN324, R80)
    assert answer.visibility.reason == "unrecognized-output"


def test_managed_switch_empty_table_missing_serial_field_and_foreign_record():
    good = session(F60 / "good" / "ro", SN108)
    # Derived: a complete frame without any record - the controller does not manage the serial.
    empty = classify(audit.MANAGED_SWITCH, derived("fg60f-7.6.9/managed_switch_empty_table.txt"), SN108, R60)
    assert empty.complete and empty.empty
    answers = {**good, audit.MANAGED_SWITCH: derived("fg60f-7.6.9/managed_switch_empty_table.txt")}
    snapshot = l1.project(answers, SN108)
    for fact in ("switch.serial", "switch.custom_commands", "ports", "mgmt.allowaccess", "snmp.communities"):
        assert snapshot.gap(fact) == "switch-not-managed"
    assert "switch.custom_commands" not in snapshot.facts
    # Derived: the record of the right serial without `set sn` - a missing field, not an empty table.
    no_sn = derived("fg60f-7.6.9/managed_switch_serial2_no_sn.txt")
    assert classify(audit.MANAGED_SWITCH, no_sn, SN108, R60).complete
    snapshot = l1.project({**good, audit.MANAGED_SWITCH: no_sn}, SN108)
    assert snapshot.gap("switch.serial") == snapshot.gap("switch.custom_commands") == "field-absent"
    assert "switch.custom_commands" not in snapshot.facts and snapshot.fact("ports")
    # Derived: the record of another serial.
    kit = session(F80 / "good" / "ro", SN224)
    foreign = derived("fg80f-ha-8.0.3/managed_switch_serial3_foreign.txt")
    assert classify(audit.MANAGED_SWITCH, foreign, SN224, R80).visibility.reason == "truncated"
    snapshot = l1.project({**kit, audit.MANAGED_SWITCH: foreign}, SN224)
    assert snapshot.gap("switch.custom_commands") == "truncated" and "switch.custom_commands" not in snapshot.facts


def test_conflicting_ha_role_signals_block_the_operational_facts():
    # Derived: `get system status` says secondary while the prompts say Primary.
    answers = session(F80 / "good" / "sa", SN224)
    answers[audit.STATUS] = derived("fg80f-ha-8.0.3/status_mode_secondary_under_primary_prompt.txt")
    snapshot = l1.project(answers, SN224, known_switches=(SN224B,))
    assert snapshot.gap("controller.ha_role") == "ha-role-conflict"
    for fact in l1.OPERATIONAL_FACTS:
        assert snapshot.gap(fact) == "ha-role-conflict"
    assert l1.port_role(snapshot, "port2") == "ha-role-conflict"
    primary = l1.project(session(F80 / "good" / "sa", SN224), SN224)
    assert snapshot.fact("ports") == primary.fact("ports") and snapshot.fact("snmp.users") == primary.fact("snmp.users")
    # The other way round: the primary's status under the prompts of the secondary.
    answers = session(F80 / "ha-secondary" / "sa", SN224)
    answers[audit.STATUS] = session(F80 / "good" / "sa", SN224)[audit.STATUS]
    snapshot = l1.project(answers, SN224)
    assert snapshot.gap("controller.ha_role") == "ha-role-conflict" == snapshot.gap("switch.firmware")
    # Agreeing signals: a real secondary and a real primary.
    assert l1.project(session(F80 / "ha-secondary" / "sa", SN224), SN224).fact("controller.ha_role") == "secondary"
    assert primary.fact("controller.ha_role") == "primary" and primary.fact("switch.firmware")


def test_override_is_resolved_before_the_global_step():
    answers = session(F60 / "good" / "sa", SN108)
    refusal = derived("fg60f-7.6.9/switch_log_return_160.txt")
    for section in (audit.SNMP_COMMUNITY, audit.SNMP_USER, audit.SWITCH_LOG, audit.STORM_CONTROL):
        answers[section] = refusal
    # Derived: enabled or missing overrides; the refused global tables do not decide the reason.
    answers[audit.MANAGED_SWITCH] = derived("fg60f-7.6.9/managed_switch_serial2_overrides.txt")
    snapshot = l1.project(answers, SN108)
    for fact in ("snmp.communities", "snmp.users", "logging.switch_log", "l2.storm_control_broadcast"):
        assert snapshot.gap(fact) == "effective-value-unresolved"
    # With the overrides printed and disabled, the refused global step is the reason.
    answers[audit.MANAGED_SWITCH] = session(F60 / "good" / "sa", SN108)[audit.MANAGED_SWITCH]
    snapshot = l1.project(answers, SN108)
    for fact in ("snmp.communities", "snmp.users", "logging.switch_log", "l2.storm_control_broadcast"):
        assert snapshot.gap(fact) == "command-rejected"


def test_logging_severity_only_for_enabled_targets_and_missing_server_is_a_gap():
    answers = session(F60 / "good" / "sa", SN108)
    answers[audit.SWITCH_LOG] = derived("fg60f-7.6.9/switch_log_disabled_no_severity.txt")
    answers[audit.REMOTE_LOG] = derived("fg60f-7.6.9/remote_log_enabled_no_server.txt")
    snapshot = l1.project(answers, SN108)
    assert snapshot.fact("logging.switch_log") == {"status": False}
    assert not snapshot.gap("logging.switch_log.severity")
    assert snapshot.fact("logging.remote_log") == {"syslogd": {"status": True}, "syslogd2": {"status": False}}
    for field in ("server", "server_present", "severity"):
        assert snapshot.gap(f"logging.remote_log.syslogd.{field}") == "field-absent"
    assert l1.parse(snapshot.text()) == snapshot
    # An enabled switch-log without severity lacks that field only.
    log = derived("fg60f-7.6.9/switch_log_disabled_no_severity.txt").replace(b"set status disable", b"set status enable")
    snapshot = l1.project({**answers, audit.SWITCH_LOG: log}, SN108)
    assert snapshot.fact("logging.switch_log") == {"status": True}
    assert snapshot.gap("logging.switch_log.severity") == "field-absent"


def test_lldp_role_only_from_the_exact_br_token_and_neighbours_are_kept():
    kit = l1.project(session(F80 / "good" / "ro", SN224), SN224, known_switches=(SN224B,))
    lldp = kit.fact("ops.lldp")
    # A FortiAP advertises BRWS: a bridge capability, but no uplink evidence.
    assert lldp["port3"]["capability"] == "BRWS" and lldp["port3"]["bridge"] is False
    assert lldp["port3"]["system_name"] == "FortiAP-23JK" and lldp["port3"]["port_id"] == "00:00:5e:00:53:3c"
    assert lldp["port15"]["system_name"] == "host03" and lldp["port15"]["bridge"] is False
    assert lldp["port13"] == {"up": True, "neighbor": "managed-switch", "bridge": True, "system_name": SN224B,
                              "ttl": "120", "capability": "BR", "port_id": "port13"}
    assert l1.port_role(kit, "port3") == "port-role-unproven"
    # Every row of the captured table is in the snapshot with the printed values.
    data = (F80 / "good" / "ro" / "053-diagnose_switch_controller_switch_info_lldp_neighbors_summary_serial3.txt")
    for line in data.read_bytes().decode().split("\r\n"):
        cells = line.split()
        if len(cells) == 7 and cells[0].startswith("port"):
            row = lldp[cells[0]]
            assert row["up"] is (cells[1] == "Up")
            assert row.get("system_name", "-") == cells[2] and row.get("port_id", "-") == cells[6]
            assert row.get("capability", "-") == cells[4] and row.get("med_type", "-") == cells[5]


def test_step_projection_is_the_part_of_the_snapshot_of_one_step():
    snapshot = l1.project(session(F60 / "bad" / "sa", SN108), SN108)
    parts = {step.section: l1.step_projection(snapshot, step.section) for step in audit.ssh_steps(SN108)}
    assert set(parts[audit.SNMP_COMMUNITY].facts) == {"snmp.communities"}
    assert set(parts[audit.D_LLDP].facts) == {"ops.lldp"}
    assert "ports" in parts[audit.MANAGED_SWITCH].facts and "snmp.communities" in parts[audit.MANAGED_SWITCH].facts
    assert set().union(*(part.facts for part in parts.values())) == set(snapshot.facts)
    assert set().union(*(part.gaps for part in parts.values())) == set(snapshot.gaps)


# Finding 7 of the fsw-integ review: the name, port and management address of each LLDP neighbour.
# `live-ro/` holds the anonymised live answers of 2026-12-06 (PROVENANCE.md); edits are made in the test.

LIVE = ((F60, SN108, R60), (F80, SN224, R80), (F80, SN224B, R80))


@pytest.mark.parametrize("controller,serial,release", LIVE, ids=("108E", "224E-1", "224E-2"))
def test_neighbors_detail_keeps_name_port_and_management_addresses(controller, serial, release):
    detail = live_detail(controller, serial)
    answer = classify(audit.D_LLDP_DETAIL, detail, serial, release)
    assert answer.complete, answer.visibility
    neighbors = answer.tree["neighbors"]
    # The summary read in the same session names the same neighbours on the same ports.
    summary = classify(audit.D_LLDP, live_detail(controller, serial, "summary"), serial, release)
    rows = {port: rows for port, rows in summary.tree["rows"].items() if rows[0]["device"] != "-"}
    assert rows and set(neighbors) == set(rows)
    for port, (row,) in rows.items():
        record, = neighbors[port]
        assert record["system_name"] == row["device"] and record["port_id"].partition(" (")[0] == row["port_id"]
    # Every printed management address in its order; a neighbour that advertises none has an empty list.
    printed = re.findall(r"(?m)^Management IP Address: (\S+)$", detail.decode())
    assert [address for records in neighbors.values() for record in records
            for address in record["management_addresses"]] == printed
    # The projection keeps them as printed (no network value is sanitized) and validates its format.
    snapshot = l1.project(session(controller / "good" / "ro", serial), serial)
    assert snapshot.fact("ops.lldp_neighbors") == neighbors and l1.parse(snapshot.text()) == snapshot
    assert all(address in snapshot.text() for address in printed)
    assert set(l1.step_projection(snapshot, audit.D_LLDP_DETAIL).facts) == {"ops.lldp_neighbors"}


def test_neighbors_detail_values_of_the_live_answers():
    controller = classify(audit.D_LLDP_DETAIL, live_detail(F60, SN108), SN108, R60).tree["neighbors"]
    # The FortiGate 60F advertises no management address towards its switch.
    assert controller == {"port1": [{"chassis_id": "00:00:5e:00:53:01 (mac)", "port_id": "a (ifname)",
                                     "system_name": "FortiGate-60F", "management_addresses": []}]}
    kit = classify(audit.D_LLDP_DETAIL, live_detail(F80, SN224), SN224, R80).tree["neighbors"]
    assert kit["port3"] == [{"chassis_id": "00:00:5e:00:53:02 (mac)", "port_id": "00:00:5e:00:53:02 (mac)",
                             "system_name": "FortiAP-23JK", "management_addresses": ["192.0.2.3", "2001:db8:1::2"]}]
    assert kit["port13"] == [{"chassis_id": "00:00:5e:00:53:03 (mac)", "port_id": "port13 (ifname)",
                              "system_name": SN224B, "management_addresses": ["198.51.100.3"]}]
    assert kit["port2"][0]["management_addresses"] == [] and kit["port2"][0]["system_name"] == "SSS00SSS00000001"


def _cut_line(data, prefix, occurrence=0):
    lines = data.split(b"\n")
    index = [number for number, line in enumerate(lines) if line.startswith(prefix)][occurrence]
    return b"\n".join(lines[:index] + lines[index + 1:])


@pytest.mark.parametrize("edit,reason", (
    # A neighbour block without its Port ID (a mandatory TLV) is no complete record.
    (lambda data: _cut_line(data, b"Port ID: ", 2), "unrecognized-output"),
    # Without the underscore line the first neighbour line stands in the legend.
    (lambda data: _cut_line(data, b"_" * 20, 0), "unrecognized-output"),
    # A block whose first line is not the neighbour line.
    (lambda data: _cut_line(data, b"Neighbor learned on port port13 ", 0), "unrecognized-output"),
    # The answer about the other switch.
    (lambda data: data.replace(b"Managed Switch : " + SN224.encode(), b"Managed Switch : " + SN224B.encode()),
     "truncated"),
    # Cut before the prompt.
    (lambda data: data[:data.rindex(b"\n")], "truncated"),
), ids=("no-port-id", "no-rule", "no-neighbor-line", "foreign-serial", "no-prompt"))
def test_neighbors_detail_is_complete_only_in_its_full_format(edit, reason):
    data = live_detail(F80, SN224)
    edited = edit(data)
    assert edited != data
    answer = classify(audit.D_LLDP_DETAIL, edited, SN224, R80)
    assert (answer.complete, answer.visibility.reason) == (False, reason)
    answers = {**session(F80 / "good" / "ro", SN224), audit.D_LLDP_DETAIL: edited}
    snapshot = l1.project(answers, SN224)
    assert snapshot.gap("ops.lldp_neighbors") == reason and snapshot.fact("ops.lldp_neighbors") is None
    # The summary still proves the port roles; no rule reads the detail.
    assert snapshot.fact("ops.lldp") and not any(
        "ops.lldp_neighbors" in dependency.facts for dependency in l1.RULES.values())


def test_neighbors_detail_format_is_strict_in_the_snapshot():
    snapshot = l1.project(session(F80 / "good" / "ro", SN224), SN224)
    document = json.loads(snapshot.text())
    record = document["facts"]["ops.lldp_neighbors"]["port3"][0]
    for broken in ({**record, "management_addresses": "192.0.2.3"}, {**record, "port_id": None},
                   {key: value for key, value in record.items() if key != "chassis_id"}):
        facts = {**document["facts"], "ops.lldp_neighbors": {"port3": [broken]}}
        with pytest.raises(l1.ParseError):
            l1.parse(json.dumps({**document, "facts": facts}))
