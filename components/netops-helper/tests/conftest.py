import base64
import json
import os
from pathlib import Path
import stat
import sys

import pytest

COMPONENT = Path(__file__).resolve().parents[1]

for source in (COMPONENT / "src", COMPONENT.parent / "netops-core" / "src"):
    sys.path.insert(0, str(source))

from netops_core.hostkey import fingerprint_of  # noqa: E402
from netops_helper.auth import EgressPolicy, TargetAuth  # noqa: E402
from netops_helper.query_catalog import READ_QUERIES  # noqa: E402


@pytest.fixture(autouse=True)
def _pseudonym_root(monkeypatch, tmp_path_factory):
    """Give every test its own Helper state for the pseudonym root (1.0.19, ``login_pseudonyms.root_path``).

    The root is created on first use, as in an instance upgraded from a release without it; keys and the account
    lists of saved configurations are per process, so they are emptied as for a new process.
    """
    from collections import OrderedDict

    from netops import files
    from netops_core import pseudonym
    from netops_helper import login_pseudonyms

    state = tmp_path_factory.mktemp("pseudonym-state")
    (state / "helper").mkdir(mode=0o700)
    monkeypatch.setattr(files, "STATE", state)
    monkeypatch.setattr(pseudonym, "_KEYS", {})
    monkeypatch.setattr(login_pseudonyms, "_ACCOUNTS", OrderedDict())


@pytest.fixture(autouse=True)
def _standard_disclosure(monkeypatch):
    """Tests call the Helper without the gateway input; they check the standard view (disclosure=standard) unless
    they select the strict mode themselves (test_ssh_read_visibility.py)."""
    from netops_core import security_modes
    from netops_helper import disclosure

    monkeypatch.setattr(disclosure, "DEFAULT", disclosure.Input(
        {"schema": security_modes.SCHEMA, "disclosure": disclosure.STANDARD}))


@pytest.fixture(autouse=True)
def _reset_connection_pacing(monkeypatch, tmp_path):
    """Isolate each test's SSH connection lanes and host-key cache.

    `engine._CONNECTION_LANES` and `engine._HOST_KEY_LINE_CACHE` are module-level
    state shared by every call in the process; most tests reuse the same test
    address, port and host key pin, so leftover lane timing or a cached host
    key line from an earlier test would change what the next test observes.
    `_sleep` is also replaced with a no-op by default, so a platform's
    connection spacing never costs real wall-clock time in a test that is not
    specifically exercising it. tests/test_connection_pacing.py overrides
    `_now`/`_sleep` with its own fake clock to observe the pacing itself.
    """
    import netops_helper.engine as engine
    from netops_helper import family_ruckus_engine

    # The identity that an Unleashed target reported to an earlier test (absent before 1.0.28).
    identities = getattr(family_ruckus_engine, "_IDENTITIES", {})
    monkeypatch.setattr(engine, "_lane_directory", lambda: tmp_path / "ssh-lanes")
    engine._CONNECTION_LANES.clear()
    engine._HOST_KEY_LINE_CACHE.clear()
    identities.clear()
    monkeypatch.setattr(engine, "_sleep", lambda seconds: None)
    yield
    engine._CONNECTION_LANES.clear()
    engine._HOST_KEY_LINE_CACHE.clear()
    identities.clear()


LOOPBACK = "127.0.0.1"
PORT = 2222
LOGIN = "reader"
PASSWORD = "wire-test-password"
HOST_KEY_BLOB = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))).decode()
HOST_KEY_PIN = fingerprint_of(HOST_KEY_BLOB)
KNOWN_HOSTS_LINE = f"[{LOOPBACK}]:{PORT} ssh-ed25519 {HOST_KEY_BLOB}"
EXEC_OUTPUT = "wire-test output marker"
# Every FortiOS status names its VDOM mode; a status without it is refused as an unverified VDOM scope (review
# finding 1), so the synthetic no-VDOM status carries the line as a real one does.
FORTIOS_STATUS = "Version: FortiGate-VM64-KVM v7.6.7,build3704,release\nVirtual domain configuration: disable\n"
FORTIADC_STATUS = "Version: FortiADC-KVM v7.6.7,build0676,260522 (GA.M)\n"
IDENTITY_STATUS = {"fortinet": FORTIOS_STATUS, "fortiadc": FORTIADC_STATUS}
RUCKUS_BANNER = "Welcome to the Ruckus Unleashed Network Command Line Interface"
RUCKUS_OUTPUT = "Ruckus wire-test sysinfo marker"

# The fixture file and directory name of a profile that keeps its former name (fixtures are not renamed, xt-id).
FIXTURE_NAMES = {'exos': 'extreme_exos'}
IDENTITY_FIXTURES = {profile: name + '.txt' for profile, name in FIXTURE_NAMES.items()}
_WIRE_IDENTITY_FILE = None

EXEC_CLIENT = '''#!/usr/bin/env python3
import json, os, sys

record = {{
    "argv": sys.argv[1:],
    "env": dict(os.environ),
    "stdin_isatty": sys.stdin.isatty(),
}}
askpass = os.environ.get("SSH_ASKPASS")
if askpass:
    import hashlib, subprocess
    answer = subprocess.run([askpass, "Password: "], capture_output=True, env=dict(os.environ)).stdout
    record["askpass_sha256"] = hashlib.sha256(answer.strip()).hexdigest()
    record["askpass_mode"] = oct(os.stat(os.environ["NETOPS_ASKPASS_FILE"]).st_mode & 0o777)
identity = None
if "-i" in sys.argv:
    identity = sys.argv[sys.argv.index("-i") + 1]
    import hashlib
    record["identity_sha256"] = hashlib.sha256(__import__('pathlib').Path(identity).read_bytes()).hexdigest()
    record["identity_mode"] = oct(os.stat(identity).st_mode & 0o777)
for item in sys.argv:
    if item.startswith("UserKnownHostsFile="):
        record["known_hosts"] = __import__('pathlib').Path(item.split("=", 1)[1]).read_text()
with open({log!r}, "a") as handle:
    handle.write(json.dumps(record) + "\\n")
identity_file = __import__('pathlib').Path({log!r}).with_suffix('.identity.json')
if identity_file.exists():
    plan = json.loads(identity_file.read_text())
    if sys.argv[-1] == plan['command']:
        sys.stdout.write(plan['output'])
        sys.exit(0)
sys.stdout.write({output!r})
sys.exit({code})
'''

KEYSCAN_CLIENT = '''#!/usr/bin/env python3
import json, os, sys

with open({log!r}, "a") as handle:
    handle.write(json.dumps({{"argv": sys.argv[1:], "env": dict(os.environ)}}) + "\\n")
name = sys.argv[-1]
port = sys.argv[sys.argv.index("-p") + 1] if "-p" in sys.argv else "22"
label = name if port == "22" else "[%s]:%s" % (name, port)
sys.stdout.write("%s ssh-ed25519 %s\\n" % (label, {blob!r}))
sys.exit(0)
'''

PTY_CLIENT = '''#!/usr/bin/env python3
import json, os, sys

record = {{"argv": sys.argv[1:], "env": dict(os.environ), "stdin_isatty": sys.stdin.isatty()}}
for item in sys.argv:
    if item.startswith("UserKnownHostsFile="):
        record["known_hosts"] = __import__('pathlib').Path(item.split("=", 1)[1]).read_text()
with open({log!r}, "a") as handle:
    handle.write(json.dumps(record) + "\\n")

transcript = open({transcript!r}, "a")


def read_line():
    line = sys.stdin.readline()
    transcript.write(line)
    transcript.flush()
    return line.rstrip("\\n")


sys.stdout.write("Please login: ")
sys.stdout.flush()
read_line()
sys.stdout.write("\\r\\nPassword: ")
sys.stdout.flush()
read_line()
sys.stdout.write("\\r\\n{banner}\\r\\nruckus> ")
sys.stdout.flush()
while True:
    command = read_line()
    if command == "enable":
        sys.stdout.write("\\r\\nruckus# ")
    else:
        sys.stdout.write("\\r\\n{output}\\r\\nruckus# ")
    sys.stdout.flush()
'''


def _write_client(directory: Path, name: str, body: str) -> None:
    path = directory / name
    body = body.replace("#!/usr/bin/env python3\n", f"#!{sys.executable}\n", 1)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture()
def wire(tmp_path, monkeypatch):
    import netops_helper.engine as engine

    global _WIRE_IDENTITY_FILE
    _WIRE_IDENTITY_FILE = tmp_path / "calls.identity.json"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    log = tmp_path / "calls.jsonl"
    transcript = tmp_path / "transcript.txt"
    _write_client(
        binaries, "ssh",
        EXEC_CLIENT.format(log=str(log), output=EXEC_OUTPUT + "\n", code=0),
    )
    _write_client(
        binaries, "ssh-keyscan",
        KEYSCAN_CLIENT.format(log=str(log), blob=HOST_KEY_BLOB),
    )
    monkeypatch.setenv("PATH", f"{binaries}:{os.environ['PATH']}")
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    engine._SSH_PAGE_CACHE.clear()
    yield {
        "binaries": binaries, "log": log, "transcript": transcript,
        "python": sys.executable,
    }
    engine._SSH_PAGE_CACHE.clear()
    _WIRE_IDENTITY_FILE = None


def _fortinet_wire(wire, answers, *, prompt="fixture-fortinet # ", fallback=EXEC_OUTPUT + "\n"):
    """Log process metadata, then answer commands over a single simulated device PTY."""
    setup = EXEC_CLIENT.format(log=str(wire["log"]), output="", code=0)
    setup = setup.split("identity_file =", 1)[0]
    client = r"""
import tty
tty.setraw(0)
sys.stdout.write(PROMPT)
sys.stdout.flush()
for line in sys.stdin:
    if line == "\n":
        sys.stdout.write(line + PROMPT)
        sys.stdout.flush()
        continue
    with open(TRANSCRIPT, "a") as commands:
        commands.write(line)
    command = line.rstrip("\n")
    answer = ANSWERS.get(command, FALLBACK)
    if isinstance(answer, list):
        answer = answer.pop(0)
    if isinstance(answer, dict) and "deadline" in answer:
        sys.stdout.write(line + answer["deadline"])
        sys.stdout.flush()
        if sys.stdin.read(1) != "\x03":
            sys.exit(1)
        sys.stdout.write("^C\n" + PROMPT)
        sys.stdout.flush()
        continue
    if isinstance(answer, dict):
        sys.stdout.write(line + answer["partial"])
        sys.stdout.flush()
        sys.exit(1)
    if answer is None:
        sys.exit(1)
    sys.stdout.write(line + answer + PROMPT)
    sys.stdout.flush()
"""
    data = dict(PROMPT=prompt, TRANSCRIPT=str(wire["transcript"]), ANSWERS=answers, FALLBACK=fallback)
    _write_client(wire["binaries"], "ssh", setup + "".join(f"{key} = {value!r}\n" for key, value in data.items()) + client)


def _calls(wire) -> list[dict]:
    if not wire["log"].exists():
        return []
    return [
        json.loads(line)
        for line in wire["log"].read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _target(
    platform: str,
    query_name: str,
    *,
    legacy_ssh: str | None = None,
    credential_kind: str = "password",
    secret: str = PASSWORD,
    host: str = LOOPBACK,
    sftp_roots: tuple[str, ...] = (),
) -> TargetAuth:
    from netops_helper.normalization import IDENTITY_PROFILES
    if _WIRE_IDENTITY_FILE is not None and platform in IDENTITY_PROFILES:
        body = (COMPONENT / 'tests/fixtures/identity' / IDENTITY_FIXTURES.get(platform, platform + '.txt')).read_text()
        _WIRE_IDENTITY_FILE.write_text(json.dumps({'command': READ_QUERIES[platform]['version'].command, 'output': body}))
    return TargetAuth(
        alias="wire-test",
        host=host,
        port=PORT,
        login=LOGIN,
        secret=secret,
        host_key_fingerprint=HOST_KEY_PIN,
        host_key="ssh-ed25519 " + HOST_KEY_BLOB if platform in {"fortinet", "fortiadc"} else None,
        credential_kind=credential_kind,
        sftp_roots=sftp_roots,
        read_inventory={},
        account_role="read-only",
        fortios_output_standard_verified=True,
        ssh_platform=platform,
        enabled_queries=(query_name,),
        egress=EgressPolicy(addresses=(host,)),
        legacy_ssh=legacy_ssh,
    )


def _plain_query(platform: str) -> tuple[str, str]:
    if platform in {"cisco_ios", "cisco_xe", "cisco_nxos"}:
        # Generic wire fixtures need a raw read without a management output projection.
        return "clock", READ_QUERIES[platform]["clock"].command
    if platform == "fortinet":
        return "system_status", READ_QUERIES[platform]["system_status"].command
    for name, query in sorted(READ_QUERIES[platform].items()):
        if not query.slots:
            return name, query.command
    raise AssertionError(f"no slot-free query for {platform}")


def _ruckus_wire(wire) -> None:
    _write_client(
        wire["binaries"], "ssh",
        PTY_CLIENT.format(
            log=str(wire["log"]),
            transcript=str(wire["transcript"]),
            banner=RUCKUS_BANNER,
            output=RUCKUS_OUTPUT,
        ),
    )



def _relay_tool_result(tool: str, result: dict, *, known=()) -> tuple[dict, dict]:
    """Send an engine result through the real `Proxy.response`, wrapped as the MCP server returns it.

    Returns the relayed `structuredContent` and the JSON text item; `known` are the session secrets
    the Proxy has already learned.
    """
    import time

    from netops_helper import proxy

    gateway = proxy.Proxy()
    gateway.session_secrets.update(dict.fromkeys(known))
    identifier = 907
    gateway.pending[identifier] = "tools/call"
    gateway.pending_tools[identifier] = tool
    gateway.pending_deadlines[identifier] = time.monotonic() + 300
    raw = json.dumps({"jsonrpc": "2.0", "id": identifier, "result": {
        "content": [{"type": "text", "text": json.dumps(result)}], "structuredContent": result,
    }}).encode()
    relayed = json.loads(gateway.response(raw))["result"]
    return relayed["structuredContent"], json.loads(relayed["content"][0]["text"])


import importlib.util as _sandbox_import  # noqa: E402
import sys as _sandbox_sys  # noqa: E402
from pathlib import Path as _SandboxPath  # noqa: E402

_sandbox_spec = _sandbox_import.spec_from_file_location(
    "netops_sandbox_guard", _SandboxPath(__file__).with_name("_sandbox_guard.py")
)
_sandbox = _sandbox_import.module_from_spec(_sandbox_spec)
_sandbox_sys.modules[_sandbox_spec.name] = _sandbox
_sandbox_spec.loader.exec_module(_sandbox)
pytest_configure = _sandbox.pytest_configure
pytest_runtest_setup = _sandbox.pytest_runtest_setup
pytest_runtest_call = _sandbox.pytest_runtest_call
pytest_runtest_teardown = _sandbox.pytest_runtest_teardown


def pytest_make_parametrize_id(config, val, argname):
    # Test IDs are printed in every log: a synthetic key there looks like a leaked one.
    text = val.decode("latin-1") if isinstance(val, bytes) else val
    return f"{argname}-pem" if isinstance(text, str) and "PRIVATE KEY" in text else None


@pytest.fixture
def read_target():
    """Target for the recorded engine responses, independent of the wire fixtures."""
    def target(platform="fortinet", query="system_status"):
        return TargetAuth(alias="example", host="192.0.2.1", port=22, login="reader",
                          secret="canary" + "42", host_key_fingerprint="", ssh_platform=platform,
                          fortios_output_standard_verified=True, enabled_queries=(query,))
    return target
