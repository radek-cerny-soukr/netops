"""A fake OpenSSH client that plays a FortiADC terminal for the actual Core Fortinet session.

The Auditor code under test runs unchanged: Core spawns this program as `ssh`, verifies the pin,
logs in through its askpass and frames each command. Inputs come from real captures documented in
fixtures/fortiadc-collect/PROVENANCE.md; derived variants are built by the helpers below.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures" / "fortiadc-collect"
EXPORT = Path(__file__).resolve().parents[3] / "tests" / "v1" / "fixtures" / "fortiadc_7_6_7_full_export.conf"
HELPER_STATUS = Path(__file__).resolve().parents[2] / (
    "netops-helper/tests/fixtures/real/fortiadc/fortiadc-kvm_7.6.7_adc_statistics_20261117/status.out")
ADMIN_STATUS = Path(__file__).resolve().parents[2] / "netops-admin/tests/fixtures/fortiadc_767_0676/get_system_status.txt"

HOST = "198.51.100.40"
LOGIN = "netops-audit"
KEY_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIEdTwaiTIgcu/hVdAGf/B5Tu8i3/vYtTyb3SkSvXkYIi"
KEY_PIN = "SHA256:ainTqLVboX+ve469siLf72rOminn3mGxWCUt89zwYxc"
PUBLIC_KEY = "ssh-ed25519 " + KEY_BLOB
PASSWORD = "CANARY-PASSWORD-fortiadc-0001"
PROMPT = b"FortiADC-KVM # "
ALL_READ = "".join("    set %s read\n" % area for area in (
    "system", "networking", "load-balance", "log", "link-load-balance", "global-load-balance", "security",
    "share-resource", "user"))

L2_PROFILE = "".join("    set %s %s\n" % (area, "none" if area in {"networking", "share-resource", "user"} else "read")
                     for area in ("system", "networking", "load-balance", "log", "link-load-balance",
                                  "global-load-balance", "security", "share-resource", "user"))

FAKE = r'''
import os, subprocess, sys, time, tty
from pathlib import Path

def record(value):
    with open(LOG, "a") as log:
        log.write(value + "\n")

record("ssh")
args = sys.argv
client_log = next((args[i + 1] for i, a in enumerate(args) if a == "-E"), None)
def closing(line):
    if client_log:
        with open(client_log, "a") as log:
            log.write(line + "\n")
assert "StrictHostKeyChecking=yes" in args
path = Path(next(a.split("=", 1)[1] for a in args if a.startswith("UserKnownHostsFile=")))
if path.read_text() != DEVICE_KEY_LINE + "\n":
    closing("Host key verification failed.")
    sys.exit(255)
if MODE == "login-disconnect":
    sys.exit(255)
askpass = os.environ.get("SSH_ASKPASS")
answer = subprocess.run([askpass, "Password: "], capture_output=True) if askpass else None
secret = answer.stdout.decode().rstrip("\n") if answer is not None else ""
record("askpass" if answer is not None and answer.returncode == 0 else "askpass-refused " + (answer.stderr.decode()[:120] if answer is not None else ""))
if secret != EXPECTED_PASSWORD:
    closing(LOGIN_NAME + "@" + HOST + ": Permission denied (publickey,password,keyboard-interactive).")
    sys.exit(255)
tty.setraw(0)
out = sys.stdout.buffer
if MODE == "login-flood":
    out.write(b"x" * 4096); out.flush(); time.sleep(5); sys.exit(0)
out.write(BANNER + PROMPT); out.flush()
for line in sys.stdin.buffer:
    command = line.rstrip(b"\n")
    if not command:
        out.write(b"\r\n" + PROMPT); out.flush(); continue
    text = command.decode()
    record("command: " + text)
    behaviour = BEHAVIOUR.get(text, "")
    body = ANSWERS.get(text)
    out.write(command + b"\r\n")
    if behaviour == "disconnect":
        out.flush(); sys.exit(255)
    if behaviour == "stall":
        out.write(body[:200].replace(b"\n", b"\r\n")); out.flush(); time.sleep(30); sys.exit(0)
    if behaviour == "refuse":
        out.write(b"Command fail. Return code is -284 (CLI parsing error.)\r\nParsing error at 'x'. err=1\r\n\r\n" + PROMPT)
        out.flush(); continue
    lines = body.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    page = PAGE_LINES
    for index in range(0, len(lines), page or max(1, len(lines))):
        chunk = lines[index:index + (page or len(lines))]
        out.write(b"".join(item + b"\r\n" for item in chunk))
        if page and index + page < len(lines):
            out.write(b"--More-- "); out.flush()
            assert sys.stdin.buffer.read(1) == b" "
            out.write(b"\r          \r")
    out.write(PROMPT); out.flush()
'''


def status_body(path=HELPER_STATUS):
    """The real `get system status` capture with its exec framing removed (PROVENANCE.md)."""
    lines = path.read_bytes().split(b"\n")
    first = lines[0]
    if first.startswith(PROMPT):
        first = first[len(PROMPT):]
    body = [first, *lines[1:]]
    while body and (not body[-1].strip() or body[-1].strip() == PROMPT.strip()):
        body.pop()
    return b"\n".join(body) + b"\n"


def export_text():
    return EXPORT.read_text(encoding="utf-8")


def with_account(text, login=LOGIN, profile_body=ALL_READ, system_admin=False, extra_admin=""):
    """Add an administrator (and its access profile) to the real export: the derived netops-audit account."""
    if system_admin:
        account = "edit %s\n    set is-system-admin yes\n    set trusted-hosts 192.0.2.10/32 ::1/128\nnext\n" % login
    else:
        account = ("edit %s\n    set is-system-admin no\n    set vdom root\n    set trusted-hosts 192.0.2.10/32 ::1/128\n"
                   "    set access-profile %s\nnext\n" % (login, login))
    marker = "config system admin\n"
    head, _, tail = text.partition(marker)
    text = head + marker + account + extra_admin + tail
    if not system_admin:
        marker = "config system accprofile\n"
        head, _, tail = text.partition(marker)
        text = head + marker + "edit %s\n%snext\n" % (login, profile_body) + tail
    return text


def install(tmp_path, monkeypatch, answers, *, behaviour=None, mode="", page_lines=0, device_key=PUBLIC_KEY,
            password=PASSWORD):
    log = tmp_path / "client.log"
    encoded = {key: value if isinstance(value, bytes) else value.encode() for key, value in answers.items()}
    script = (
        "#!%s\nLOG = %r\nDEVICE_KEY_LINE = %r\nANSWERS = %r\nBEHAVIOUR = %r\nMODE = %r\nPAGE_LINES = %d\n"
        "EXPECTED_PASSWORD = %r\nLOGIN_NAME = %r\nHOST = %r\nPROMPT = %r\nBANNER = b'Welcome\\r\\n'\n"
        % (sys.executable, str(log), "%s %s" % (HOST, device_key), encoded, behaviour or {}, mode, page_lines,
           password, LOGIN, HOST, PROMPT)
    ) + FAKE
    for name in ("ssh", "ssh-keyscan"):
        client = tmp_path / name
        client.write_text(script)
        client.chmod(0o700)
    # The askpass program of a deployment may start through `env python3`; keep that resolvable.
    interpreter = tmp_path / "python3"
    if not interpreter.exists():
        interpreter.symlink_to(sys.executable)
    monkeypatch.setenv("PATH", str(tmp_path))
    return log


def commands(log):
    return [line[len("command: "):] for line in log.read_text().splitlines() if line.startswith("command: ")] \
        if log.exists() else []


class Credential:
    kind = "password"
    login = LOGIN

    def __init__(self, value=PASSWORD, login=LOGIN):
        self._value = value
        self.login = login

    def use(self):
        return self._value


def target(host_key=PUBLIC_KEY, pin=KEY_PIN):
    return SimpleNamespace(platform="fortiadc", address=HOST, port=22, host_key_fingerprint=pin,
                           host_key=host_key, legacy_ssh=None)


def write_inputs(tmp_path, *, login=LOGIN, password=PASSWORD, host_key=PUBLIC_KEY, pin=KEY_PIN,
                 required=("system admin",), tls_fingerprint=None):
    inventory = {"version": 2, "devices": [{
        "name": "adc-a", "platform": "fortiadc", "address": HOST, "port": 22, "role": "perimeter",
        "credential": "adc-audit", "host_key_fingerprint": pin, "legacy_ssh": None, "host_key": host_key,
        "auditor": {"channel": "ssh", "source": None, "required_sections": list(required),
                    "tls_fingerprint": tls_fingerprint},
        "helper": None,
    }]}
    if host_key is None:
        del inventory["devices"][0]["host_key"]
    inv = tmp_path / "inventory.json"
    inv.write_text(json.dumps(inventory))
    vault = tmp_path / "vault.json"
    vault.write_text(json.dumps({"version": 2, "credentials": {
        "adc-audit": {"kind": "password", "login": login, "value": password}}}))
    vault.chmod(0o600)
    return inv, vault


def top_block(text, name):
    """(start, end) of the top-level block `config <name>` in an export (nested blocks are not indented)."""
    lines = text.split("\n")
    depth, offset, start = 0, 0, None
    for line in lines:
        word = line.strip().split(" ", 1)[0]
        if depth == 0 and line == "config " + name:
            start = offset
        if word in ("config", "edit"):
            depth += 1
        elif word in ("next", "end"):
            depth -= 1
            if depth == 0 and start is not None:
                return start, offset + len(line) + 1
        offset += len(line) + 1
    raise ValueError(name)


def without_block(text, name):
    start, end = top_block(text, name)
    return text[:start] + text[end:]
