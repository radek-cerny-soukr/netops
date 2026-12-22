"""Wire-level regression over a substituted OpenSSH client: argv, environment and bytes."""

from __future__ import annotations

from dataclasses import replace
import importlib.util
import json
import os
from pathlib import Path
import sys

import pytest

from conftest import (
    EXEC_CLIENT,
    EXEC_OUTPUT,
    FORTIADC_STATUS,
    FORTIOS_STATUS,
    HOST_KEY_BLOB,
    HOST_KEY_PIN,
    IDENTITY_STATUS,
    KNOWN_HOSTS_LINE,
    LOGIN,
    LOOPBACK,
    PASSWORD,
    PORT,
    RUCKUS_BANNER,
    RUCKUS_OUTPUT,
    _calls,
    _fortinet_wire,
    _plain_query,
    _ruckus_wire,
    _target,
    _write_client,
)

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'


_REQUIRE_RUNTIME = os.environ.get("NETOPS_REQUIRE_RUNTIME_TESTS") == "1"
_REQUIRED_MODULES = ("icmplib",)
_MISSING_RUNTIME = tuple(
    name for name in _REQUIRED_MODULES if importlib.util.find_spec(name) is None
)
if _MISSING_RUNTIME:
    message = "project runtime dependencies are missing: " + ", ".join(_MISSING_RUNTIME)
    if _REQUIRE_RUNTIME:
        raise RuntimeError(message)
    pytest.skip(message, allow_module_level=True)

import netops_helper.engine as engine


BASE_OPTIONS = (
    "StrictHostKeyChecking=yes",
    "IdentitiesOnly=yes",
    "ClearAllForwardings=yes",
    "ProxyCommand=none",
    "PermitLocalCommand=no",
    "ControlMaster=no",
    "ControlPath=none",
)
LEGACY_OPTIONS = ("HostKeyAlgorithms=+ssh-rsa", "PubkeyAcceptedAlgorithms=+ssh-rsa")
FORBIDDEN_ON_THE_WIRE = (
    "config", "configure", "edit", "set ", "unset ", "next", "end", "save",
    "commit", "write", "delete", "execute", "reload", "reboot", "clear",
    "debug", "terminal ", "exit", "quit", "remote_ap_cli",
)


def _options(argv: list[str]) -> list[str]:
    return [argv[index + 1] for index, item in enumerate(argv) if item == "-o"]


def _assert_hardened(argv: list[str], secret: str, environment: dict) -> None:
    if argv[:2] == ["-e", "none"]:
        assert argv[:6] == ["-e", "none", "-o", "UpdateHostKeys=no", "-o", "LogLevel=ERROR"]
        assert argv[6] == "-E"
        (known_hosts,) = (option.split("=", 1)[1] for option in _options(argv) if option.startswith("UserKnownHostsFile="))
        assert Path(argv[7]) == Path(known_hosts).with_name("client.log")
        argv = argv[8:]
    assert argv[:2] == ["-F", "/dev/null"], argv
    options = _options(argv)
    for option in BASE_OPTIONS:
        assert option in options, option
    assert any(option.startswith("UserKnownHostsFile=") for option in options)
    assert f"{LOGIN}@{LOOPBACK}" in argv
    assert "-p" in argv and argv[argv.index("-p") + 1] == str(PORT)
    assert all(secret not in item for item in argv), argv
    assert all(secret not in str(value) for value in environment.values())
    bootstrap = {"__CF_USER_TEXT_ENCODING"} if sys.platform == "darwin" else set()
    assert set(environment) - bootstrap <= {
        "PATH", "HOME", "LC_ALL",
        "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "DISPLAY", "NETOPS_ASKPASS_FILE",
    }, sorted(environment)


EXEC_PLATFORMS = tuple(
    platform
    for platform, transport in sorted(engine._SSH_TRANSPORTS.items())
    if transport == "exec" and platform not in {"fortinet", "fortiadc"}
)


@pytest.mark.parametrize("platform", EXEC_PLATFORMS)
def test_every_exec_platform_sends_its_preamble_and_the_catalog_command(
    wire, platform,
) -> None:
    query_name, command = _plain_query(platform)
    target = _target(platform, query_name)
    identity = IDENTITY_STATUS.get(platform, "")
    _write_client(
        wire["binaries"], "ssh",
        EXEC_CLIENT.format(
            log=str(wire["log"]), output=identity + EXEC_OUTPUT + "\n", code=0,
        ),
    )
    result = engine.ssh_read(target, platform, query_name, {}, 0, 16_000)

    assert result["ok"] is True, result
    assert result["transport"] == "exec"
    assert result["rc"] == 0
    assert EXEC_OUTPUT in result["untrusted_device_output"]

    calls = _calls(wire)
    preamble = list(engine._PLATFORM_PREAMBLE.get(platform, ()))
    expected = [*preamble, command]
    if platform in IDENTITY_STATUS and command != engine._IDENTITY_COMMAND:
        expected = [*preamble, engine._IDENTITY_COMMAND, *expected]
    assert calls[0]["argv"][0] == "-T", calls[0]["argv"]
    assert calls[0]["argv"][-1] == LOOPBACK
    if platform in engine.normalization.IDENTITY_PROFILES:
        expected = [engine.READ_QUERIES[platform]["version"].command, *expected]
    assert [call["argv"][-1] for call in calls[1:]] == expected
    for call in calls[1:]:
        _assert_hardened(call["argv"], PASSWORD, call["env"])
        assert call["known_hosts"] == KNOWN_HOSTS_LINE + "\n"
        assert call["stdin_isatty"] is False
        assert LEGACY_OPTIONS[0] not in _options(call["argv"])
    sent = " ".join(call["argv"][-1] for call in calls[1:]).lower()
    for forbidden in FORBIDDEN_ON_THE_WIRE:
        assert forbidden not in sent or forbidden in " ".join(expected).lower(), forbidden



def test_parent_environment_canaries_do_not_reach_the_client(wire, monkeypatch) -> None:
    for name in ("CPATH", "LIBRARY_PATH", "SDKROOT", "MANPATH", "__CF_USER_TEXT_ENCODING"):
        monkeypatch.setenv(name, PASSWORD)
    result = engine.ssh_read(_target("linux", "hostname"), "linux", "hostname", {}, 0, 16_000)
    assert result["ok"] is True, result
    _assert_hardened(_calls(wire)[-1]["argv"], PASSWORD, _calls(wire)[-1]["env"])


def test_the_password_reaches_the_client_only_through_the_askpass_file(wire) -> None:
    import hashlib

    target = _target("linux", "hostname")
    assert engine.ssh_read(target, "linux", "hostname", {}, 0, 16_000)["ok"] is True
    call = _calls(wire)[-1]
    assert call["askpass_sha256"] == hashlib.sha256(PASSWORD.encode("utf-8")).hexdigest()
    assert call["askpass_mode"] == "0o600"
    assert call["env"]["SSH_ASKPASS_REQUIRE"] == "force"
    assert "BatchMode=no" in _options(call["argv"])
    assert "NumberOfPasswordPrompts=1" in _options(call["argv"])
    assert "PubkeyAuthentication=no" in _options(call["argv"])
    assert "-i" not in call["argv"]


def test_a_key_reaches_the_client_only_as_a_private_file(wire) -> None:
    import hashlib

    key = f"{_PEM_BEGIN} OPENSSH PRIVATE KEY-----\n" + "replace-me\n" * 4 + "-----END OPENSSH PRIVATE KEY-----\n"
    target = _target("linux", "hostname", credential_kind="ssh-key", secret=key)
    assert engine.ssh_read(target, "linux", "hostname", {}, 0, 16_000)["ok"] is True
    call = _calls(wire)[-1]
    assert call["identity_sha256"] == hashlib.sha256(key.encode("utf-8")).hexdigest()
    assert call["identity_mode"] == "0o600"
    assert "BatchMode=yes" in _options(call["argv"])
    assert not os.path.exists(call["argv"][call["argv"].index("-i") + 1])
    _assert_hardened(call["argv"], key, call["env"])
    assert "SSH_ASKPASS" not in call["env"]


def test_the_legacy_options_appear_only_with_the_enrolled_profile(wire) -> None:
    plain = _target("linux", "hostname")
    engine.ssh_read(plain, "linux", "hostname", {}, 0, 16_000)
    assert all(
        option not in _options(_calls(wire)[-1]["argv"]) for option in LEGACY_OPTIONS
    )

    legacy = _target("linux", "hostname", legacy_ssh="rsa-sha1")
    engine.ssh_read(legacy, "linux", "hostname", {}, 0, 16_000)
    options = _options(_calls(wire)[-1]["argv"])
    for option in LEGACY_OPTIONS:
        assert option in options
    for option in BASE_OPTIONS:
        assert option in options
    assert options.index("StrictHostKeyChecking=yes") < options.index(LEGACY_OPTIONS[0])


def test_the_exec_client_is_given_no_configuration_file_of_the_host(wire) -> None:
    engine.ssh_read(_target("linux", "hostname"), "linux", "hostname", {}, 0, 16_000)
    for call in _calls(wire)[1:]:
        assert call["argv"][:2] == ["-F", "/dev/null"]


PROMPT_NAME = "device-a"
PROMPTED_OUTPUT = (
    f"{PROMPT_NAME} $ {FORTIOS_STATUS}"
    "Serial-Number: replace-me\n"
    f"{PROMPT_NAME} $ \n"
)
PROMPTED_BODY = FORTIOS_STATUS + "Serial-Number: replace-me\n"


def test_a_read_only_prompt_is_cleaned_out_of_the_answer(wire) -> None:
    _fortinet_wire(wire, {}, prompt=f"{PROMPT_NAME} $ ", fallback=PROMPTED_BODY)
    query_name, _ = _plain_query("fortinet")
    result = engine.ssh_read(
        _target("fortinet", query_name), "fortinet", query_name, {}, 0, 16_000,
    )
    assert result["ok"] is True, result
    body = result["untrusted_device_output"]
    assert body.startswith("Version: FortiGate-VM64-KVM")
    assert body == PROMPTED_BODY
    assert not body.rstrip("\n").endswith("$")
    assert PROMPT_NAME not in body


ADC_HOST = "adc-f1-synth"
ADC_BODY = FORTIADC_STATUS + "Serial-Number: SYNTH-0001\n" + f"Hostname: {ADC_HOST}\n"
ADC_PROMPTED_OUTPUT = f"{ADC_HOST} # {ADC_BODY}\n\n{ADC_HOST} # "
ADC_PROMPTED_CRLF_OUTPUT = (
    f"{ADC_HOST} # Version: FortiADC-KVM v7.6.7,build0676\r\n"
    "Serial-Number: SYNTH-0001\r\n\r\n"
    f"{ADC_HOST} # "
)


def _device_calls(wire) -> list[dict]:
    return [call for call in _calls(wire) if "stdin_isatty" in call]


def test_a_prompted_fortiadc_answer_passes_the_identity_check_and_is_returned_without_the_prompt(
    wire,
) -> None:
    _fortinet_wire(wire, {}, prompt=f"{ADC_HOST} # ", fallback=ADC_BODY + "\n")
    result = engine.ssh_read(
        _target("fortiadc", "system_status"), "fortiadc", "system_status", {}, 0, 16_000,
    )
    assert result["ok"] is True, result
    body = result["untrusted_device_output"]
    assert body.startswith(FORTIADC_STATUS)
    assert body.rstrip("\n") == ADC_BODY.rstrip("\n")
    assert f"{ADC_HOST} #" not in body
    assert wire["transcript"].read_text().splitlines() == [engine._IDENTITY_COMMAND]


def test_a_prompted_fortiadc_answer_with_crlf_line_ends_passes_the_identity_check(wire) -> None:
    _fortinet_wire(wire, {}, prompt=f"{ADC_HOST} # ", fallback=ADC_PROMPTED_CRLF_OUTPUT.split("# ", 1)[1].rsplit(ADC_HOST, 1)[0])
    result = engine.ssh_read(
        _target("fortiadc", "system_status"), "fortiadc", "system_status", {}, 0, 16_000,
    )
    assert result["ok"] is True, result
    assert result["untrusted_device_output"] == (
        "Version: FortiADC-KVM v7.6.7,build0676\nSerial-Number: SYNTH-0001\n\n"
    )


@pytest.mark.parametrize("platform,foreign", (
    ("fortiadc", FORTIOS_STATUS),
    ("fortinet", FORTIADC_STATUS),
))
def test_a_prompted_answer_of_the_other_product_is_refused_without_its_output(
    wire, platform, foreign,
) -> None:
    leak = "Hostname: wire-leak-marker\n"
    _fortinet_wire(wire, {}, prompt=f"{ADC_HOST} # ", fallback=foreign + leak + "\n")
    result = engine.ssh_read(
        _target(platform, "system_status"), platform, "system_status", {}, 0, 16_000,
    )
    assert result["ok"] is False, result
    assert result["error_code"] == "product_identity"
    assert "wire-leak-marker" not in json.dumps(result)
    assert "untrusted_device_output" not in result
    assert len(_device_calls(wire)) == 1
    assert not engine._SSH_PAGE_CACHE


def test_a_platform_without_a_prompt_table_keeps_every_byte(wire) -> None:
    _write_client(
        wire["binaries"], "ssh",
        EXEC_CLIENT.format(log=str(wire["log"]), output=PROMPTED_OUTPUT, code=0),
    )
    result = engine.ssh_read(
        _target("linux", "hostname"), "linux", "hostname", {}, 0, 16_000,
    )
    assert result["untrusted_device_output"] == PROMPTED_OUTPUT


def test_a_nonzero_exit_status_still_returns_the_answer(wire, monkeypatch) -> None:
    _write_client(
        wire["binaries"], "ssh",
        EXEC_CLIENT.format(log=str(wire["log"]), output=EXEC_OUTPUT + "\n", code=250),
    )
    target = _target("exos", "memory")
    result = engine.ssh_read(target, "exos", "memory", {}, 0, 16_000)
    assert result["ok"] is True, result
    assert result["rc"] == 250
    assert EXEC_OUTPUT in result["untrusted_device_output"]


def test_a_client_failure_is_refused_and_names_no_secret(wire) -> None:
    _write_client(
        wire["binaries"], "ssh",
        EXEC_CLIENT.format(log=str(wire["log"]), output="", code=255),
    )
    target = _target("linux", "hostname")
    result = engine.ssh_read(target, "linux", "hostname", {}, 0, 16_000)
    assert result["ok"] is False
    assert PASSWORD not in json.dumps(result)


def test_the_access_point_is_driven_on_a_terminal_and_the_login_never_leaks(wire) -> None:
    _ruckus_wire(wire)
    target = _target("ruckus_unleashed", "system_info", legacy_ssh="rsa-sha1")
    result = engine.ssh_read(
        target, "ruckus_unleashed", "system_info", {}, 0, 16_000,
    )

    assert result["ok"] is True, result
    assert result["transport"] == "pty"
    assert result["rc"] is None
    assert result["untrusted_device_output"] == RUCKUS_OUTPUT
    for leaked in (PASSWORD, LOGIN, "Please login", "Password", RUCKUS_BANNER, "ruckus"):
        assert leaked not in result["untrusted_device_output"], leaked

    calls = _calls(wire)
    assert len(calls) == 2
    client = calls[1]
    assert client["argv"][:3] == ["-F", "/dev/null", "-tt"]
    assert client["stdin_isatty"] is True
    assert client["known_hosts"] == KNOWN_HOSTS_LINE + "\n"
    _assert_hardened(client["argv"], PASSWORD, client["env"])
    for option in LEGACY_OPTIONS:
        assert option in _options(client["argv"])

    sent = wire["transcript"].read_text(encoding="utf-8").splitlines()
    assert sent == [LOGIN, PASSWORD, "enable", "show sysinfo"]
    for forbidden in ("config", "exit", "quit", "reboot", "set ", "remote_ap_cli"):
        assert all(forbidden not in line.lower() for line in sent), forbidden


def test_the_login_phase_of_the_access_point_stays_out_of_error_and_audit(
    wire, monkeypatch,
) -> None:
    _ruckus_wire(wire)
    events: list[dict] = []
    monkeypatch.setattr(
        engine, "record",
        lambda event, **fields: events.append({"event": event, **fields}),
    )
    target = _target("ruckus_unleashed", "wlans", legacy_ssh="rsa-sha1")
    result = engine.ssh_read(target, "ruckus_unleashed", "wlans", {}, 0, 16_000)
    assert result["ok"] is True, result
    written = json.dumps(events)
    for leaked in (PASSWORD, LOGIN, "Please login", RUCKUS_BANNER, RUCKUS_OUTPUT):
        assert leaked not in written, leaked
    assert [event["status"] for event in events] == ["started", "ok"]
    assert "transport" not in events[0]
    assert events[1]["transport"] == "pty"
    assert "rc" not in events[1]
    assert all("untrusted_device_output" not in event for event in events)


def test_a_login_that_never_answers_names_no_transcript(wire, monkeypatch) -> None:
    _write_client(
        wire["binaries"], "ssh",
        "#!/usr/bin/env python3\nimport sys, time\nsys.stdout.write('garbage banner')\n"
        "sys.stdout.flush()\ntime.sleep(5)\n",
    )
    monkeypatch.setattr(engine, "_SSH_LOGIN_TIMEOUT_SECONDS", 1.0)
    target = _target("ruckus_unleashed", "system_info", legacy_ssh="rsa-sha1")
    result = engine.ssh_read(
        target, "ruckus_unleashed", "system_info", {}, 0, 16_000,
    )
    assert result["ok"] is False
    assert "garbage banner" not in result["error"]
    assert PASSWORD not in result["error"]


FORTIOS_PTY_CLIENT = '''#!/usr/bin/env python3
import json, os, sys, time, tty

record = {{"argv": sys.argv[1:], "env": dict(os.environ), "stdin_isatty": sys.stdin.isatty()}}
for item in sys.argv:
    if item.startswith("UserKnownHostsFile="):
        record["known_hosts"] = __import__('pathlib').Path(item.split("=", 1)[1]).read_text()
with open({log!r}, "a") as handle:
    handle.write(json.dumps(record) + "\\n")
if not sys.stdin.isatty():
    sys.stdout.write({status!r})
    sys.exit(0)
tty.setraw(0)
transcript = open({transcript!r}, "a")
sys.stdout.write("\\n" + {prompt!r})
sys.stdout.flush()
while True:
    line = sys.stdin.readline()
    if not line:
        break
    if line == "\\n":
        sys.stdout.write(line + {prompt!r})
        sys.stdout.flush()
        continue
    transcript.write(line)
    transcript.flush()
    if line.rstrip() == "get system status":
        sys.stdout.write({status!r} + {prompt!r})
        sys.stdout.flush()
        continue
    sys.stdout.write(__import__('pathlib').Path({body!r}).read_text())
    if {answers!r}:
        sys.stdout.write("\\n" + {prompt!r})
    sys.stdout.flush()
    if not {answers!r}:
        time.sleep(30)
'''
FORTIOS_HA_HOST = "FGT80F-SYNTH"
DNS_CACHE_BODY = (
    "worker idx: 0\n"
    "vfid=0, name=www.synthetic.test, ttl=1800:1700:1500\n"
    "\t 192.0.2.10 (ttl=1700) 198.51.100.10 (ttl=1700)\n"
    "CACHE num=1"
)


def _fortios_terminal(wire, prompt: str, body: str, answers: bool = True) -> None:
    body_file = wire["binaries"].parent / "terminal-body.txt"
    body_file.write_text(body, encoding="utf-8")
    _write_client(
        wire["binaries"], "ssh",
        FORTIOS_PTY_CLIENT.format(
            log=str(wire["log"]), transcript=str(wire["transcript"]),
            status=FORTIOS_STATUS, prompt=prompt, body=str(body_file), answers=answers,
        ),
    )


@pytest.mark.parametrize("query_name,command", (
    ("dns_cache", "diagnose test application dnsproxy 7"),
    ("fqdn_cache", "diagnose test application dnsproxy 6"),
))
@pytest.mark.parametrize("role", ("(Primary)", "(Secondary)", ""))
def test_the_fortios_dns_caches_are_read_on_a_terminal_behind_the_ha_prompt(
    wire, query_name, command, role,
) -> None:
    _fortios_terminal(wire, f"{FORTIOS_HA_HOST}{role} # ", DNS_CACHE_BODY)
    result = engine.ssh_read(
        _target("fortinet", query_name), "fortinet", query_name, {}, 0, 16_000,
    )

    assert result["ok"] is True, result
    assert result["transport"] == "pty"
    assert result["rc"] is None
    assert result["untrusted_device_output"] == DNS_CACHE_BODY
    calls = _device_calls(wire)
    assert [call["stdin_isatty"] for call in calls] == [True]
    assert calls[0]["argv"][8:11] == ["-F", "/dev/null", "-tt"]
    for call in calls:
        _assert_hardened(call["argv"], PASSWORD, call["env"])
        assert call["known_hosts"] == KNOWN_HOSTS_LINE + "\n"
    assert wire["transcript"].read_text(encoding="utf-8").splitlines() == [engine._IDENTITY_COMMAND, command]


def test_a_fortios_terminal_read_still_requires_the_verified_output_standard(wire) -> None:
    _fortios_terminal(wire, f"{FORTIOS_HA_HOST}(Primary) # ", DNS_CACHE_BODY)
    target = replace(_target("fortinet", "dns_cache"), fortios_output_standard_verified=False)
    result = engine.ssh_read(target, "fortinet", "dns_cache", {}, 0, 16_000)
    assert result["ok"] is False
    assert "output standard" in result["error"]
    assert _device_calls(wire) == []


def test_a_fortios_terminal_read_is_limited_to_the_enabled_queries(wire) -> None:
    _fortios_terminal(wire, f"{FORTIOS_HA_HOST}(Primary) # ", DNS_CACHE_BODY)
    with pytest.raises(ValueError, match="SSH query is not enabled"):
        engine.ssh_read(_target("fortinet", "dns_cache"), "fortinet", "fqdn_cache", {}, 0, 16_000)
    assert _device_calls(wire) == []


def test_a_full_fortios_dns_cache_is_read_whole_and_paged(wire) -> None:
    entries = "".join(
        f"vfid=0, name=host-{index:05d}.synthetic.test, ttl=1800:1700:1500\n"
        f"\t 192.0.2.{index % 250 + 1} (ttl=1700) 198.51.100.{index % 250 + 1} (ttl=1700)"
        f" 203.0.113.{index % 250 + 1} (ttl=1700)\n"
        for index in range(5000)
    )
    body = "worker idx: 0\n" + entries + "CACHE num=5000"
    assert len(body.encode()) < engine._SSH_CAPTURE_MAX_BYTES
    _fortios_terminal(wire, f"{FORTIOS_HA_HOST}(Primary) # ", body)
    target = _target("fortinet", "dns_cache")
    pages = [engine.ssh_read(target, "fortinet", "dns_cache", {}, 0, 48_000)]
    while pages[-1]["next_offset"] is not None:
        pages.append(engine.ssh_read(
            target, "fortinet", "dns_cache", {}, pages[-1]["next_offset"], 48_000,
            pages[0]["content_sha256"],
        ))
    assert all(page["ok"] for page in pages), pages[-1]
    assert pages[0]["total_bytes"] == len(body.encode())
    assert "".join(page["untrusted_device_output"] for page in pages) == body
    assert len(_device_calls(wire)) == 1


def test_a_fortios_dns_cache_over_the_capture_cap_is_refused_by_name(wire, monkeypatch) -> None:
    monkeypatch.setattr(engine, "_SSH_CAPTURE_MAX_BYTES", 200_000)
    _fortios_terminal(wire, f"{FORTIOS_HA_HOST}(Primary) # ", "worker idx: 0\n" + "x" * 300_000)
    result = engine.ssh_read(
        _target("fortinet", "dns_cache"), "fortinet", "dns_cache", {}, 0, 16_000,
    )
    assert result["ok"] is False
    assert (result["error_code"], result["error"]) == ("output_limit", engine._TRANSPORT_ADVICE["output_limit"])
    assert "untrusted_device_output" not in result
    assert not engine._SSH_PAGE_CACHE


def test_a_fortios_terminal_that_never_returns_the_prompt_is_refused_by_name(
    wire, monkeypatch,
) -> None:
    monkeypatch.setattr(engine, "_SSH_READ_TIMEOUT_SECONDS", 1.0)
    _fortios_terminal(
        wire, f"{FORTIOS_HA_HOST}(Primary) # ", "worker idx: 0\n--More-- ", answers=False,
    )
    result = engine.ssh_read(
        _target("fortinet", "dns_cache"), "fortinet", "dns_cache", {}, 0, 16_000,
    )
    assert result["ok"] is False
    assert (result["error_code"], result["error"]) == ("timeout", engine._TRANSPORT_ADVICE["timeout"])
    assert "untrusted_device_output" not in result


@pytest.mark.parametrize("prompts, reason", [
    (["OTP: "], "auth_method_unsupported"),
    (["Verification code: "], "auth_method_unsupported"),
    (["Passcode: "], "auth_method_unsupported"),
    (["Are you sure you want to continue connecting (yes/no)? "], "auth_method_unsupported"),
    (["Password: ", "Password: "], "auth"),
    (["Password: ", "Verification code: "], "auth_method_unsupported"),
])
def test_authentication_prompts_fail_closed_through_engine(wire, prompts, reason):
    # Substitute only the SSH client; use the real transport, askpass and engine.
    # Like the real client, pass the askpass diagnostics on to standard error.
    client = """#!/usr/bin/env python3
import os, subprocess, sys
for prompt in %r:
    answer = subprocess.run([os.environ["SSH_ASKPASS"], prompt],
                            env=dict(os.environ), capture_output=True)
    if answer.returncode:
        sys.stderr.write(answer.stderr.decode())
        sys.stderr.write("Permission denied (keyboard-interactive).\\n")
        sys.exit(255)
sys.stdout.write("unexpected authentication success\\n")
""" % prompts
    _write_client(wire["binaries"], "ssh", client)
    target = _target("arista_eos", "version")
    result = engine.ssh_read(target, "arista_eos", "version", {}, 0, 16_000)
    assert result["ok"] is False
    assert (result["error_code"], result["error"]) == (reason, engine._TRANSPORT_ADVICE[reason])
    assert PASSWORD not in json.dumps(result)
    assert not result.get("untrusted_device_output")


def test_password_authentication_is_preferred_before_keyboard_interactive(wire):
    _write_client(wire["binaries"], "ssh", EXEC_CLIENT.format(
        log=str(wire["log"]), output=EXEC_OUTPUT + "\n", code=0,
    ))
    result = engine.ssh_read(_target("arista_eos", "version"), "arista_eos", "version", {}, 0, 16_000)
    assert result["ok"] is True
    options = _options(_calls(wire)[-1]["argv"])
    assert "PreferredAuthentications=password,keyboard-interactive" in options
    assert "KbdInteractiveAuthentication=yes" in options
    assert "PasswordAuthentication=yes" in options
    assert "StrictHostKeyChecking=yes" in options
