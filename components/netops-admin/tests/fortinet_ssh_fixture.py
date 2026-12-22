"""OpenSSH test client backed by the existing Fortinet device fixtures.

Configuration bodies and simulated writes come from FakeFortiOS and FakeADC
(verification, FortiADC 7.6.7 build0676). PTY framing and failures are derived
test inputs. The client never connects to a socket.

The FortiOS prompt follows the measured dialog (FortiGate-60F 7.6.8, FortiGate-80F 8.0.2,
the live run evidence): inside `config <table>` the prompt names the last word of the
table, after `edit <name>` it names the object (`FortiGate-60F (netops sa1 a) $`), `next` returns
to the table and `end` to the level above. On FortiOS 8.0.x `next` of an API user and `delete` in
`config system api-user` ask "Please enter current administrator password: " and, once answered,
return to the prompt of the table (`(api-user)`), not to the one of the object.
"""
import base64
import json
import os
import pickle
import re
import sys
import time
import tty
from dataclasses import dataclass
from pathlib import Path

from netops_core import prompt
from netops_core.plugins.ft.identity import fortios

BLOB = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))).decode()
PUBLIC_KEY = "ssh-ed25519 " + BLOB

# The interactive client emits output and then normally waits for more input.
# Use a shorter quiet interval for these Admin tests. The production session
# still reads the terminal and handles prompt probes, pagination, continuations,
# idle timeouts and deadlines. The netops-core Fortinet session tests use their
# own client and retain the production interval.
TEST_QUIET_SECONDS = 0.005
# The fake ssh process starts Python and unpickles the device before emitting
# its login prompt. Some fakes live in test modules with expensive imports.
TEST_LOGIN_SECONDS = 120.0


def install_clients(directory, monkeypatch, pycache):
    """Install the fixture clients in directory and set PATH to that directory.

    Give the fixture process time to start on shared runners. Use the shorter
    Fortinet quiet interval and share a bytecode cache across client processes.
    """
    from netops_admin import access
    from netops_core import session

    directory = Path(directory)
    fixture_path = Path(__file__).resolve().parent
    repository = fixture_path.parents[2]
    # SSH starts with a clean environment. Keep the source imports even when the checkout is mounted outside /repo.
    search_path = [str(fixture_path)]
    search_path.extend(str(path) for item in sys.path if item and (path := Path(item).resolve()).is_relative_to(repository))
    for client in ("ssh", "ssh-keyscan"):
        path = directory / client
        path.write_text(f"#!{sys.executable}\n"
                        f"import sys\nsys.dont_write_bytecode = False\nsys.pycache_prefix = {str(pycache)!r}\n"
                        f"sys.path[:0] = {search_path!r}\n"
                        f"from fortinet_ssh_fixture import main\nmain({str(directory)!r})\n")
        path.chmod(0o700)
    monkeypatch.setenv("PATH", str(directory))
    monkeypatch.setattr(session, "FORTINET_QUIET_SECONDS", TEST_QUIET_SECONDS)
    monkeypatch.setattr(access, "LOGIN_TIMEOUT_SECONDS", TEST_LOGIN_SECONDS)


@dataclass
class Counter:
    value: int

    def __next__(self):
        value = self.value
        self.value += 1
        return value


def main(directory):
    directory = Path(directory)
    events, state = directory / "events", directory / "device"
    args = sys.argv[1:]
    client = Path(sys.argv[0]).name
    if client == "ssh-keyscan":
        with events.open("a") as out:
            out.write(json.dumps([client, args[-1]]) + "\n")
        print(args[-1], PUBLIC_KEY)
        return
    at = args.index("-p")
    login, address = args[at + 2].split("@")
    assert "StrictHostKeyChecking=yes" in args
    hosts = Path(next(arg.split("=", 1)[1] for arg in args if arg.startswith("UserKnownHostsFile=")))
    assert hosts.read_text() == f"{address} {PUBLIC_KEY}\n"
    with events.open("a") as out:
        out.write(json.dumps([client, login, address, str(hosts)]) + "\n")
    platform = (directory / "platform").read_text()
    device = pickle.loads(state.read_bytes())
    check = login == device.check_credential.login
    if not check and (directory / "refuse-write-login").exists():
        client_log = Path(args[args.index("-E") + 1])
        client_log.write_text(f"{login}@{address}: Permission denied (publickey,password,keyboard-interactive).\n")
        raise SystemExit(255)
    check_prompt = directory / "check-prompt"
    check_prompt = check_prompt.read_text() if check and check_prompt.exists() else None
    block, frames = [], []
    # the object an `edit` opened in each config level of the block (FortiOS only; None between edit and next)
    objects = []
    quotes = (False, False)
    status_reads = 0
    scope = domain = None

    def handle(line):
        nonlocal quotes, status_reads, scope, domain
        if hasattr(device, "scope_query") and not block:
            current = pickle.loads(state.read_bytes())
            if line in ("config global", "config vdom") and scope is None:
                scope = line.split()[1]
                return ""
            if line.startswith("edit ") and scope == "vdom" and domain is None:
                target = fortios.tokenize(line)[1]
                if target not in current.domains:
                    return "Command fail. Return code -3\n"
                domain = target
                return ""
            if line == "end" and scope is not None:
                scope = domain = None
                return ""
            if not line.startswith("config "):
                answer = current.scope_query(domain, scope, check, line)
                state.write_bytes(pickle.dumps(current))
                return answer
        if line == "abort" and block:
            # FortiOS: discards the unfinished edit and returns to the top level (measured on the FortiGate-60F)
            block.clear()
            frames.clear()
            objects.clear()
            return ""
        refused = directory / "refuse-line"
        if block and refused.exists() and refused.read_text() in line:
            return "Command fail. Return code -651\n"
        if block or line.startswith("config "):
            block.append(line)
            if quotes[0]:
                quotes = fortios._quote_state("\n" + line, *quotes)
            elif line.startswith("config "):
                frames.append(line.split()[-1])
                objects.append(None)
            elif line.startswith("edit ") and objects:
                names = fortios.tokenize(line)
                objects[-1] = names[1] if len(names) == 2 else None
            elif line == "next" and objects:
                objects[-1] = None
            elif line == "end":
                frames.pop()
                objects.pop()
                if not frames:
                    current = pickle.loads(state.read_bytes())
                    spec = __import__("netops_admin.execute", fromlist=["_adapter"])._adapter(platform).prompt_spec(
                        current.hostname)
                    if hasattr(current, "scope_query"):
                        current.scope_apply(domain, scope, block, spec)
                    else:
                        current.apply(block, spec)
                    state.write_bytes(pickle.dumps(current))
                    block.clear()
                    if (directory / "disconnect-after-write").exists():
                        return None
                    refusal = directory / "refuse-after-write"
                    if refusal.exists():
                        refusal.unlink()
                        return "Command fail. Return code -3\n"
            elif line.startswith('set script "'):
                quotes = fortios._quote_state(line)
            return ""
        current = pickle.loads(state.read_bytes())
        if line == "get system console":
            answer = "output : standard\n"
        elif line == 'execute vpn ipsec tunnel down "netops-ipsec" "netops-ipsec" 1':
            capture = Path(__file__).parent / "fixtures/fortios_7_6_8_firewall_cleanup/execute-refused.txt"
            answer = capture.read_text()
        elif line == "show" and platform == "fortios":
            answer = current.snapshot()
        elif line == "show load-balance pool" and not check and (directory / "disconnect-on-snapshot").exists():
            return None
        elif line == "get system status" and platform == "fortiadc":
            status_reads += 1
            disconnect = directory / "disconnect-on-second-status"
            if not check and status_reads == 2 and disconnect.exists():
                disconnect.unlink()
                return None
            answer = (current.check_query if check else current.query)(line)
        elif line == "show full-configuration" and platform == "fortiadc" and not check:
            answer = current.query(line)
            if current.applied_blocks:
                if (directory / "disconnect-post-audit").exists():
                    answer = None
                elif (directory / "refuse-post-audit").exists():
                    answer = "Command fail. Return code -284\n"
        elif line == "diagnose system ps" and platform == "fortiadc" and not check:
            answer = ("PID USER VSZ STAT COMMAND\n"
                      "10 root 100 S sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups\n"
                      f"11 root 100 S sshd: {current.credential.login}@pts/0\n"
                      f"12 root 100 S sshd: {current.check_credential.login}@pts/1\n")
        elif line.startswith("diagnose ") and not check:
            answer = current.diagnose_query(line)
        elif re.match(r'show system (?:accprofile|admin) "', line):
            answer = current.own_query(line, check=check)
        else:
            answer = (current.check_query if check else current.query)(line)
        state.write_bytes(pickle.dumps(current))
        return answer

    role_file = directory / "adc-ha-role"
    standby_unset = False

    def marker():
        if check_prompt is not None:
            return check_prompt
        if platform == "fortios" and objects and objects[-1] is not None:
            return device.hostname + f" ({objects[-1]})" + " # "
        role = f"({role_file.read_text()}) " if platform == "fortiadc" and role_file.exists() else ""
        context = frames[-1] if frames else domain or scope
        return role + device.hostname + (f" ({context})" if context else "") + " # "

    def asks_password(line):
        # measured on FortiOS 8.0.2 build0251: next of a new API user and its delete ask for the administrator password
        password_api = str(getattr(device, "firmware", ("",))[0]).startswith("8.")
        if getattr(device, "api_password_dialog", False):
            password_api = True
            line = line.strip()
        return (platform == "fortios" and password_api
                and frames == ["api-user"] and (line == "next" or line.startswith("delete ")))

    if len(args) > at + 3:
        answer = handle(args[at + 3])
        sys.stdout.write(answer)
        return
    tty.setraw(0)
    sys.stdout.write(marker())
    sys.stdout.flush()
    for raw in sys.stdin.buffer:
        line = raw.decode().rstrip("\n")
        if not line:
            sys.stdout.write("\r\n" + marker())
            sys.stdout.flush()
            continue
        if platform == "fortiadc" and role_file.exists():
            if line == "execute ha force failover-standby unset":
                with events.open("a") as out:
                    out.write(json.dumps(["standby-unset", line]) + "\n")
                standby_unset = True
            if standby_unset and line in ("execute ha force failover-standby unset",
                                         "execute ha force failover-standby status"):
                sys.stdout.write(line + "\r\nHA failover-standby is unset.\r\n" + marker())
                sys.stdout.flush()
                continue
        if platform == "fortiadc" and role_file.exists() and line == "execute ha force failover-standby set":
            expected = not (directory / "wrong-confirmation").exists()
            warning = ("This operation will force this device to failover to standby!" if expected
                       else "This operation will reboot the system !")
            sys.stdout.write(line + "\r\n" + warning + "\r\nDo you want to continue? (y/n)")
            sys.stdout.flush()
            if sys.stdin.buffer.readline() != b"y\n":
                return
            with events.open("a") as out:
                out.write(json.dumps(["confirmation", line]) + "\n")
            role_file.write_text("S")
            sys.stdout.write("y\r\nHA failover-standby is set.\r\n" + marker())
            sys.stdout.flush()
            continue
        if (line.startswith("execute api-user generate-key ") and line != 'execute api-user generate-key "fixture"'
                and hasattr(device, "generate_api_key")):
            # the webhook fake issues the key of its API user after the password prompt of FortiOS 8.0.x
            sys.stdout.write(line + "\r\r\nPlease enter current administrator password: ")
            sys.stdout.flush()
            assert sys.stdin.buffer.readline() == b"fixture-password\n"
            with events.open("a") as out:
                out.write(json.dumps(["password", login, line]) + "\n")
            current = pickle.loads(state.read_bytes())
            answer = current.generate_api_key(line, __import__("netops_admin.execute", fromlist=["_adapter"])
                                              ._adapter(platform).prompt_spec(current.hostname))
            state.write_bytes(pickle.dumps(current))
            answer = answer.split("Please enter current administrator password:", 1)[-1].lstrip("\n")
            sys.stdout.write("\r\n" + answer.replace("\n", "\r\n") + marker())
            sys.stdout.flush()
            continue
        if line == 'execute api-user generate-key "fixture"':
            if (directory / "no-password-prompt").exists():
                sys.stdout.write("\r\nCommand fail. Return code -3\r\n" + marker())
            else:
                sys.stdout.write("\r\nPlease enter current administrator password: ")
                sys.stdout.flush()
                assert sys.stdin.buffer.readline() == b"fixture-password\n"
                # the answer to the password loses every part of the password (access.PASSWORD_FRAGMENT_BYTES):
                # the issued key shares none with the fixture password, as a random key of the device
                sys.stdout.write("\r\nNew API key: k7Qm2Zr9Wd4Lb8Nc\r\n" + marker())
            sys.stdout.flush()
            continue
        if asks_password(line):
            sys.stdout.write(line + "\r\r\nPlease enter current administrator password: ")
            sys.stdout.flush()
            supplied = sys.stdin.buffer.readline().decode().rstrip("\n")
            assert supplied == "fixture-password"
            with events.open("a") as out:
                out.write(json.dumps(["password", login, line]) + "\n")
            if getattr(device, "api_password_refusal", False):
                answer = f"Command fail. Return code -3 ({supplied})\n"
            else:
                answer = handle(line)
            if answer is None:
                return
            # the webhook fake takes the answered line as a password step
            at_line = len(block) - 1 if block and block[-1] == line else None
            if at_line is not None:
                block[at_line] = ("password", line)
            # an answer of the line (the refusal of refuse-line) reaches the client before the prompt of the table,
            # as in the general branch below
            answer = prompt.cleaned(answer, platform)
            sys.stdout.write("\r\n" + (answer.replace("\n", "\r\n") if answer else "\r\n") + marker())
            sys.stdout.flush()
            continue
        if "?" in line:
            assert "\x16?" in line
        echo = line.replace("\x16", "")
        wrap = directory / "echo-wrap"
        if wrap.exists():
            # Terminal line wrapping: the terminal wraps a long echoed line after WIDTH columns with a space, a backspace and a
            # line end (the form of the FG-60F terminal record, fixtures/fortios_7_6_8_firewall_cleanup/PROVENANCE.md)
            width = int(wrap.read_text())
            echo = " \x08\r\n".join(echo[index:index + width] for index in range(0, len(echo), width))
        noise = directory / "echo-noise"
        step, _, noisy = noise.read_text().partition("|") if noise.exists() else ("", "", "")
        if step and noisy in line:
            # Terminal line redraw: a terminal that redraws the echo of a long line puts ANSI sequences, a carriage
            # return without a line end and a backspace overstrike into it, every STEP characters (file echo-noise:
            # "STEP|TEXT", only the lines that hold TEXT)
            step, marks = int(step), ("\x1b[K", "x\x08", "\r", "\x1b[0m")
            echo = "".join(echo[index:index + step] + marks[(index // step) % len(marks)]
                           for index in range(0, len(echo), step))
        cut = directory / "cut-line"
        if cut.exists():
            text, _, mode = cut.read_text().partition("|")
            if text in line:
                # The session ends (eof), or the device falls silent (stall), in the middle of the echo of
                # this line, or right after its whole echo (eof-after-echo); the device never gets the line
                sys.stdout.write(echo + "\r\n" if mode == "eof-after-echo" else echo[:len(echo) // 2])
                sys.stdout.flush()
                if mode == "stall":
                    time.sleep(600)
                return
        sys.stdout.write(echo + "\r\n")
        answer = handle(line.replace("\x16", ""))
        if answer is None:
            return
        answer = prompt.cleaned(answer, platform)
        # FakeADC also models repeated exec prompts and embedded pager erasures.
        pages = answer.replace("FortiADC-KVM # ", "").split("--More-- \r         \r")
        for page in pages[:-1]:
            sys.stdout.write(page.replace("\n", "\r\n") + "--More-- ")
            sys.stdout.flush()
            assert sys.stdin.buffer.read(1) == b" "
            sys.stdout.write("\r         \r")
        last = pages[-1]
        if last and not last.endswith("\n") and not quotes[0]:
            # FortiOS prints its prompt at the start of a line. Output cut inside a line (a test's
            # incomplete readback) must not hide the prompt, or the client would wait for its read
            # deadline (about a minute) instead of judging the readback.
            last += "\n"
        sys.stdout.write(last.replace("\n", "\r\n") + ("> " if quotes[0] else marker()))
        sys.stdout.flush()
