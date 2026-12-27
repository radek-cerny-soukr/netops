from pathlib import Path
import sys
import tempfile
import time

import pytest

from netops_core import hostkey
from netops_core.plugins.xt.adapter.shell_fabric_engine import FabricEngineAdminShell
from netops_core.plugins.xt.identity import fabric_engine as fe
from netops_core.plugins.xt.identity import fabric_engine_ssh as transport
from netops_core.plugins.xt.identity.fabric_engine_config import Context, parse_config
from netops_core.firmware_warnings import firmware_result
from netops_core.session import SessionError
from test_fabric_engine import capture
from test_fortinet_session import PUBLIC_KEY, PIN, _device
from test_session import password_credential

USER, PRIV = b"example:1>", b"example:1#"
PAGER = b"--More-- (q = quit) "
ERASE = b"\x08 \x08" * len(PAGER)

FAKE = r"""
import os
from pathlib import Path
import sys
import time
import tty

assert "-tt" in sys.argv and sys.argv[-1].endswith("@192.0.2.10")
assert "StrictHostKeyChecking=yes" in sys.argv and "GlobalKnownHostsFile=/dev/null" in sys.argv
assert "ControlMaster=no" in sys.argv and "UpdateHostKeys=no" in sys.argv
known_hosts = Path(next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("UserKnownHostsFile=")))
assert known_hosts.read_text() == KEY_LINE and known_hosts.stat().st_mode & 0o777 == 0o600
tty.setraw(0)
os.write(1, b"banner is discarded\r\n" + START)
for command, actions in STEPS:
    assert sys.stdin.buffer.readline() == command + b"\n"
    os.write(1, command + b"\r\r\n")
    for action in actions:
        if action == "space":
            assert os.read(0, 1) == b" "
        elif action == "probe":
            assert sys.stdin.buffer.readline() == b"\n"
        elif action == "stall":
            time.sleep(10)
        elif action == "pause":
            time.sleep(0.2)
        else:
            os.write(1, action)
if LOGOUT:
    assert sys.stdin.buffer.readline() == b"logout\n"
    Path(sys.argv[sys.argv.index("-E") + 1]).write_text(LOGOUT)
    sys.exit(255)
"""


def _step(command, body, marker):
    return command.encode(), [body.replace(b"\n", b"\r\n"), marker, "probe", b"\r\n" + marker]


@pytest.fixture
def fake(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    def install(steps, *, start=USER, logout="Received disconnect from 192.0.2.10 port 2222:7: Logged out.\n",
                **limits):
        values = dict(START=start, STEPS=steps, LOGOUT=logout, KEY_LINE=f"[192.0.2.10]:2222 {PUBLIC_KEY}\n")
        client = tmp_path / "ssh"
        client.write_text(f"#!{sys.executable}\n" + "".join(f"{key} = {value!r}\n" for key, value in values.items())
                          + FAKE)
        client.chmod(0o700)
        return transport.open_session(_device(name="switch-a", platform="fabric_engine", host_key_fingerprint=PIN),
                                      password_credential(), login="ro-sample", **limits)

    return install


@pytest.mark.parametrize("read_software", [False, True])
def test_firmware_observation_requires_the_software_read(fake, read_software):
    steps = [_step(fe.SYS_INFO, capture("sys-info"), USER)]
    if read_software:
        steps.append(_step(fe.SOFTWARE, b"unreadable software inventory\n", USER))
    with firmware_result() as finish, fake(steps) as shell:
        assert shell.run(fe.SYS_INFO).rc == 0
        assert finish({}) == {}
        if read_software:
            assert shell.run(fe.SOFTWARE).rc == 0
            [warning] = finish({})["warnings"]
            assert (warning["target"], warning["code"]) == ("switch-a", "firmware_version_unknown")


def test_live_derived_replay_through_core_pty_to_config_parser(fake, monkeypatch):
    monkeypatch.setattr(transport, "_QUIET", 0.05)  # settle time after each reply; the replay itself is unchanged
    query = "show running-config module port"
    projected = capture("running-port-excerpt")
    first, rest = projected.split(b"\n", 1)
    steps = [
        _step(fe.SYS_INFO, capture("sys-info"), USER),
        _step(fe.SOFTWARE, capture("software"), USER),
        _step(query, capture("refused"), USER),
        _step("enable", b"", PRIV),
        _step(fe.CLI_INFO, capture("cli-info"), PRIV),
        _step(fe.BOOT_FLAGS, capture("boot-flags"), PRIV),
        _step("show cli username ro-sample", capture("accounts"), PRIV),
        (query.encode(), [first + b"\r\n" + PAGER[:7], PAGER[7:], "space", ERASE[:2],
                          ERASE[2:] + rest.replace(b"\n", b"\r\n"), PRIV, "probe", b"\r\n" + PRIV]),
    ]
    with fake(steps) as shell:
        assert shell.prompt.mode == "user_exec"
        assert shell.inspect_identity().build == "FEGNS3.9.3.1.0.GA"
        refused = shell.run(query)
        assert refused.rc == 1 and not refused.complete and refused.refusal == "device_cli_error"
        assert shell.enable().mode == "privileged_exec"
        assert shell.inspect_capabilities() == fe.Capabilities("ro", "classic", True, False)
        result = shell.run(query)
        assert result.rc == 0 and result.complete and result.pages == 1
        assert result.stdout == projected
        snapshot = parse_config(result.stdout, origin="running", scope="excerpt", transport_complete=result.complete)
        port = snapshot.section((Context("gigabitethernet", "1/1"),))
        assert port.entries[1].verb == "no shutdown"


def test_full_live_running_replay_through_core_pty(fake):
    query = "show running-config"
    payload = capture("snapshot-03-running")
    first, rest = payload.split(b"\n", 1)
    steps = [
        _step("enable", b"", PRIV),
        (query.encode(), [first + b"\r\n" + PAGER, "space",
                          ERASE + rest.replace(b"\n", b"\r\n"), PRIV, "probe", b"\r\n" + PRIV]),
    ]
    with fake(steps) as shell:
        shell.enable()
        result = shell.run(query)

    assert result.rc == 0 and result.complete and result.pages == 1
    running = parse_config(result.stdout, origin="running", transport_complete=result.complete)
    startup = parse_config(capture("snapshot-03-startup"), origin="startup")
    assert running.issues == startup.issues == running.unparsed == startup.unparsed == ()
    assert running.comparison_key() == startup.comparison_key() is not None


@pytest.mark.parametrize("marker, context", [
    (b"example:1(config)#", "config"),
    (b"example:1(config-if)# ", "config-if"),
    (b"example:1(router-vrf)#", "router-vrf"),
    (b"example:1(elan:300)#", "elan:300"),
])
def test_configuration_prompts_support_only_reads(fake, marker, context):
    with fake([_step("show software", capture("software"), marker)], start=marker) as shell:
        assert shell.prompt.mode == "config" and shell.prompt.context == context
        for invalid in ("enable", "configure terminal", "show software\nlogout", "show software?",
                        "show software; reload", "show software | reset", "show software >file"):
            with pytest.raises(SessionError, match="show"):
                shell.run(invalid)
        assert shell.run("show software").rc == 0


def test_capped_pager_aborts_session_without_sending_input(fake):
    shell = fake([(b"show software", [PAGER, "stall"])], max_pages=0, logout=None)
    with pytest.raises(SessionError) as caught:
        shell.run("show software")
    assert caught.value.code == "page_limit"
    shell.close()


def test_capture_budget_is_shared_across_pages(fake):
    shell = fake([(b"show software", [b"x" * 25 + b"\r\n" + PAGER, "space",
                                     ERASE + b"y" * 25 + b"\r\n" + PRIV])], start=PRIV,
                 capture_max_bytes=110, logout=None)
    with pytest.raises(SessionError) as caught:
        shell.run("show software")
    assert caught.value.code == "output_limit"


def test_live_filtered_fdb_count_is_compatible_with_complete_transport(fake):
    query = "show vlan mac-address-entry port 1/1"
    payload = capture("vlan-mac-selected")
    with fake([_step(query, payload, PRIV)], start=PRIV) as shell:
        result = shell.run(query)
        assert result.rc == 0 and result.complete and result.refusal is None and result.pages == 0
        assert result.stdout == payload


@pytest.mark.parametrize("query, fixture", [
    ("show vlan basic 1", "vlan-basic-selected"),
    ("show vlan basic", "vlan-basic-all"),
    ("show ip route", "ip-route-all"),
    ("show ip route 0.0.0.0", "ip-route-all"),
])
def test_live_vlan_and_route_summaries_do_not_control_completion(fake, query, fixture):
    payload = capture(fixture)
    with fake([_step(query, payload, PRIV)], start=PRIV) as shell:
        result = shell.run(query)
        assert result.rc == 0 and result.complete and result.stdout == payload


def test_live_fdb_replay_requires_paging_and_leaves_no_marker(fake):
    query = "show vlan mac-address-entry"
    payload = capture("vlan-mac-all")
    first, rest = payload.split(b"\n", 1)
    steps = [(query.encode(), [first + b"\r\n" + PAGER, "space",
                              ERASE + rest.replace(b"\n", b"\r\n"), PRIV, "probe", b"\r\n" + PRIV])]
    with fake(steps, start=PRIV) as shell:
        result = shell.run(query)
        assert result.rc == 0 and result.complete and result.pages == 1 and result.stdout == payload


def test_hardware_pager_as_last_output_then_erased_prompt_on_same_line(fake):
    # 9.3.3.0 on a 5320: the reply ends with the pager; after the space the switch erases the
    # marker and prints the prompt on that line without a newline.
    query = "show ip arp"
    payload = (Path(__file__).parent / "fixtures" / "fabric-engine-9.3.3.0" / "arp-final-pager.txt").read_bytes()
    steps = [(query.encode(), [payload.replace(b"\n", b"\r\n") + PAGER, "space", ERASE + PRIV,
                               "probe", b"\r\n" + PRIV])]
    with fake(steps, start=PRIV) as shell:
        result = shell.run(query)
        assert result.rc == 0 and result.complete and result.pages == 1 and result.refusal is None
        assert result.stdout == payload.rstrip(b"\n") + b"\n"
        assert shell.prompt.mode == "privileged_exec"


def test_residual_pager_marker_prevents_complete_result(fake):
    query = "show vlan mac-address-entry"
    payload = PAGER + b"\n" + capture("vlan-mac-all")
    with fake([_step(query, payload, PRIV)], start=PRIV) as shell:
        result = shell.run(query)
        assert result.rc == 2 and not result.complete and result.refusal is None


def test_error_count_heading_is_data_but_live_cli_diagnostic_is_refused(fake):
    query = "show interfaces gigabitethernet error"
    payload = b"Error Count     Port\n0               1/1\n"
    invalid = "show vlan basic 4094"
    with fake([_step(query, payload, PRIV),
               _step(invalid, capture("vlan-basic-absent"), PRIV)], start=PRIV) as shell:
        result = shell.run(query)
        assert result.rc == 0 and result.complete and result.stdout == payload
        refused = shell.run(invalid)
        assert refused.rc == 1 and not refused.complete and refused.refusal == "device_cli_error"


def test_repeated_echo_with_carriage_return_cannot_hide_refusal(fake):
    query = "show software"
    payload = query.encode() + b"\r" + capture("refused")
    with fake([_step(query, payload, PRIV)], start=PRIV) as shell:
        result = shell.run(query)
        assert result.rc == 1 and not result.complete and result.refusal == "device_cli_error"


def test_prompt_shaped_output_does_not_consume_the_following_reply(fake):
    query = "show software"
    payload = capture("software")
    emitted = payload.replace(b"\n", b"\r\n")
    steps = [(query.encode(), [USER, "probe", b"\r\n" + emitted + USER + b"\r\n" + USER]),
             _step(query, payload, USER)]
    with fake(steps) as shell:
        assert shell.run(query).stdout == USER + b"\n" + payload
        assert shell.run(query).stdout == payload


def test_enable_does_not_answer_a_new_authentication_challenge(fake):
    shell = fake([(b"enable", [b"Password: ", "stall"])], logout=None)
    with pytest.raises(SessionError) as caught:
        shell.enable()
    assert caught.value.code == "enable_auth_required"


def test_timeout_and_unexpected_logout_remain_errors(fake):
    shell = fake([(b"show software", ["stall"])], idle_timeout_seconds=0.25, logout=None)
    with pytest.raises(SessionError) as caught:
        shell.run("show software")
    assert caught.value.code == "idle_timeout"

    shell = fake([], logout="Connection reset by peer\n")
    with pytest.raises(SessionError) as caught:
        shell.logout()
    assert caught.value.code == "logout_failed"


@pytest.mark.parametrize("reason", ["7", "11"])
def test_logout_accepts_the_measured_disconnect_reasons(fake, reason):
    # A physical 5320 on 9.3.3.0 answered logout with reason 7 or, in about one of six sessions, 11.
    shell = fake([], logout=f"Received disconnect from 192.0.2.10 port 2222:{reason}: Logged out.\r\n")
    shell.logout()
    shell = fake([], logout="Received disconnect from 192.0.2.10 port 2222:2: Protocol error.\r\n")
    with pytest.raises(SessionError) as caught:
        shell.logout()
    assert caught.value.code == "logout_failed"


def test_close_is_idempotent_when_logout_disconnects_unexpectedly(fake):
    shell = fake([], logout="Connection reset by peer\n")
    shell.close()
    shell.close()
    with pytest.raises(SessionError, match="already closed"):
        shell.run("show software")


def test_pin_is_validated_before_spawning():
    with pytest.raises(hostkey.HostKeyError):
        transport.open_session(_device(platform="fabric_engine", host_key_fingerprint=None),
                               password_credential(), spawn=lambda *_: pytest.fail("SSH started"))


@pytest.fixture
def quiet_waits(monkeypatch):
    """The waits for a quiet terminal, counted with the real _QUIET, after the login."""
    seen = []
    expect = transport._Terminal.expect

    def counted(self, patterns, timeout_seconds, **options):
        if options.get("quiet_seconds") is not None:
            seen.append(options["quiet_seconds"])
        return expect(self, patterns, timeout_seconds, **options)

    monkeypatch.setattr(transport._Terminal, "expect", counted)
    return seen


def test_reads_do_not_wait_for_a_quiet_terminal(fake, quiet_waits):
    commands = [(fe.SOFTWARE, "software"), (fe.SYS_INFO, "sys-info"), (fe.CLI_INFO, "cli-info")]
    with fake([_step(command, capture(name), PRIV) for command, name in commands], start=PRIV) as shell:
        assert quiet_waits == [transport._QUIET]  # the greeting printed after the login
        for command, name in commands:
            assert shell.run(command).stdout == capture(name)
        assert quiet_waits == [transport._QUIET]


def test_each_page_still_waits_for_a_quiet_terminal(fake, quiet_waits):
    payload = capture("vlan-mac-all")
    first, rest = payload.split(b"\n", 1)
    # The last byte of the pager line arrives late: without the quiet period it would precede the erase sequence.
    steps = [(b"show vlan mac-address-entry", [first + b"\r\n" + PAGER[:-1], PAGER[-1:], "space",
                                              ERASE + rest.replace(b"\n", b"\r\n"), PRIV, "probe", b"\r\n" + PRIV])]
    with fake(steps, start=PRIV) as shell:
        result = shell.run("show vlan mac-address-entry")
        assert result.stdout == payload and result.pages == 1 and result.complete
        assert quiet_waits == [transport._QUIET] * 2


def test_prompt_shaped_line_inside_a_reply_keeps_the_whole_reply(fake, quiet_waits):
    head, tail = capture("software").split(b"\n", 1)
    wire = tail.replace(b"\n", b"\r\n")
    # The reply stops for longer than _QUIET right after a line equal to the prompt.
    steps = [(b"show software", [head + b"\r\n" + PRIV, "probe", "pause", b"\r\n" + wire + PRIV, "pause",
                                 b"\r\n" + PRIV]),
             _step(fe.SYS_INFO, capture("sys-info"), PRIV)]
    with fake(steps, start=PRIV) as shell:
        assert shell.run("show software").stdout == head + b"\n" + PRIV + b"\n" + tail
        assert shell.run(fe.SYS_INFO).stdout == capture("sys-info")
        assert quiet_waits == [transport._QUIET]


@pytest.mark.parametrize("split", [False, True], ids=["together", "apart"])
def test_log_message_between_the_two_prompts_keeps_the_whole_reply(fake, quiet_waits, split):
    payload, log = capture("software"), b"CP1  [12/26/26 01:00:00] LOG message"
    after = [b"\r\n" + log + b"\r\n" + PRIV, *(["pause"] if split else []), b"\r\n" + PRIV]
    steps = [(b"show software", [payload.replace(b"\n", b"\r\n") + PRIV, "probe", *after]),
             _step(fe.SYS_INFO, capture("sys-info"), PRIV)]
    with fake(steps, start=PRIV) as shell:
        assert shell.run("show software").stdout == payload + PRIV + b"\n" + log + b"\n"
        assert shell.run(fe.SYS_INFO).stdout == capture("sys-info")
        assert quiet_waits == [transport._QUIET]


def test_trailing_space_of_the_prompt_may_arrive_later(fake, quiet_waits):
    marker = b"example:1(config-if)#"
    steps = [(b"show software", [capture("software").replace(b"\n", b"\r\n") + marker, "probe", "pause",
                                 b" \r\n" + marker, "pause", b" "]),
             _step(fe.SYS_INFO, capture("sys-info"), marker)]
    with fake(steps, start=marker) as shell:
        assert shell.run("show software").stdout == capture("software")
        assert shell.run(fe.SYS_INFO).stdout == capture("sys-info")
        assert quiet_waits == [transport._QUIET]


CONFIG = b"example:1(config)#"
RESET_QUESTION = b"Are you sure you want to perform a scheduled reset? (y/n) ? "


def test_a_write_waits_for_a_quiet_terminal_once(fake, quiet_waits):
    steps = [(b"reset -in 5", [RESET_QUESTION]), (b"y", [PRIV]),
             (b"configure terminal", [CONFIG]), (b"vlan create 3999 type port-mstprstp 0", [CONFIG]), (b"end", [PRIV])]
    with fake(steps, start=PRIV) as session:
        shell = FabricEngineAdminShell(session)
        assert shell.arm_reset(5).rc == 0
        assert quiet_waits == [transport._QUIET] * 2  # the login and the reset, none for its question
        assert shell.configure(("vlan create 3999 type port-mstprstp 0",)).rc == 0
        assert quiet_waits == [transport._QUIET] * 5


def test_a_late_prompt_of_a_read_does_not_answer_for_a_write(fake):
    refusal = b"                      ^\r\n% Invalid input detected at '^' marker.\r\n"
    steps = [(b"show software", [capture("software").replace(b"\n", b"\r\n") + PRIV, "probe", b"\r\n" + PRIV,
                                 "pause", b"\r\n" + PRIV, "pause", "pause", "pause"]),
             (b"save config", [refusal + PRIV])]
    with fake(steps, start=PRIV) as session:
        shell = FabricEngineAdminShell(session)
        shell.run("show software")
        time.sleep(0.3)
        assert shell.execute("save config").refusal == "device_cli_error"


@pytest.mark.parametrize(("start", "enable"), [(USER, ["enable"]), (PRIV, [])])
def test_every_command_line_is_charged_when_it_is_sent(fake, start, enable):
    charged = []
    steps = [*([_step("enable", b"", PRIV)] if enable else []), _step("show software", capture("software"), PRIV)]
    with fake(steps, start=start, charge_command=lambda: charged.append("sent")) as shell:
        shell.enable()
        shell.run("show software")
        assert len(charged) == len(enable) + 1
    # The logout is a command line of its own; a closed session sends none.
    assert len(charged) == len(enable) + 2
    shell.logout()
    assert len(charged) == len(enable) + 2


def test_a_lost_session_is_closed_without_a_charged_logout(fake):
    charged = []
    with pytest.raises(SessionError):
        with fake([(b"show software", [])], start=PRIV, logout=None,
                  charge_command=lambda: charged.append("sent")) as shell:
            shell.run("show software")
    assert charged == ["sent"]


def test_a_spent_limit_stops_the_logout_before_it_is_sent(fake):
    def spent():
        raise RuntimeError("spent")

    shell = fake([(b"nothing", [])], start=PRIV, logout=None, charge_command=spent)
    with pytest.raises(RuntimeError, match="spent"):
        shell.logout()
    assert shell._terminal._closed
