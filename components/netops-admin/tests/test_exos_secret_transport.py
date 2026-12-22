"""The vault secrets of an ExtremeXOS write on the real transport (exos_secrets, 1.0.16).

The production ``access.DeviceAccess.apply`` runs with ``exos_secrets.SecretSpec`` over the ExtremeXOS prompt spec
(``exec_exos.prompt_spec``) on an emulated interactive ExtremeXOS session: the session echoes every line it receives
(also the secret of a ``shared-secret`` line), keeps the lines of a UPM profile without a prompt until ``.`` and, when
told so, refuses a line with an error row that repeats the refused value. Only the lines of the session may hold a
value; no answer kept by the transport, passed to ``line_answered`` or named by an error does."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from netops_admin import access, plugin_host
from netops_core import session

exec_exos = plugin_host.xt_layer("adapter.exec_exos")

aaa = plugin_host.xt_layer("plan.exos_aaa")
exos = plugin_host.xt_layer("plan.exos")
exos_secrets = plugin_host.xt_layer("plan.exos_secrets")

HOST = "lab-sw"
PLAIN = "Rad1usSharedSecret42"
ROTATED = "Pw-second.5678"
PREVIOUS = "Pw-first.1234"
DEVICE = "$5$saltsalt$" + "d" * 43
REFS = {"shared-secret": "RADIUS_LAB", "password": "SVC_PW2", "previous-password": "SVC_PW1"}
VALUES = {"RADIUS_LAB": PLAIN, "SVC_PW2": ROTATED, "SVC_PW1": PREVIOUS}
SECRETS = (PLAIN, ROTATED, PREVIOUS, DEVICE)
SERVER = {"server": "192.0.2.66", "port": "1812", "client-ip": "192.0.2.111", "vr": "VR-Default"}
START = ("Start typing the profile and end with a . as the first and the only character on a line.\r\n"
         "Use - edit upm profile <name> - for block mode capability\r\n")


class Terminal:
    """An emulated interactive ExtremeXOS session (the shell of access.DeviceAccess)."""

    def __init__(self, refuse=None, fail=None):
        self.refuse, self.fail = refuse, fail
        self.received, self.number, self.profile, self.closed = [], 1, False, False
        self.buffer = b"\r\n" + self._prompt()

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.closed = True
        return False

    def _prompt(self):
        prompt = "%s.%d # " % (HOST, self.number)
        self.number += 1
        return prompt.encode("ascii")

    def discard(self, data):
        return len(data)

    def expect(self, patterns, timeout_seconds, **_options):
        found = session.Session._match(None, self.buffer, list(patterns))
        if found is None:
            # the error of a broken session names what the session printed last (also the echo of a value)
            raise session.SessionError("no awaited pattern in %r" % self.buffer[-200:].decode("utf-8", "replace"))
        index, cut = found
        data, self.buffer = self.buffer[:cut], self.buffer[cut:]
        return index, data

    def send(self, line):
        if self.closed:
            raise session.SessionError("the session is already closed")
        self.received.append(line)
        echo = (line + "\r\n").encode("utf-8")
        if self.profile:
            self.buffer += echo
            if line == ".":
                self.profile = False
                self.buffer += self._prompt()
            return
        if line.startswith("create upm profile "):
            self.profile = True
            self.buffer += echo + START.encode("ascii")
            return
        if self.fail is not None and self.fail in line:
            self.buffer += echo
            self.closed = True
            return
        if self.refuse is not None and self.refuse in line:
            value = line.split()[-1]
            self.buffer += echo + ("                                ^\r\n%%%% Invalid input detected at '^' marker "
                                   "(%s).\r\n" % value).encode("utf-8") + self._prompt()
            return
        self.buffer += echo + self._prompt()


def transport(terminal):
    handle = access.DeviceAccess.__new__(access.DeviceAccess)
    handle.device = SimpleNamespace(legacy_ssh=None, platform="exos")
    handle.credential = SimpleNamespace(kind="password")
    handle._session = lambda: terminal
    handle.answered = []
    handle.line_answered = lambda number, answer: handle.answered.append(answer)
    return handle


def secret_spec(device=True):
    bundle = exos_secrets.ExosSecrets({name: (entry, None) for name, entry in REFS.items()}, VALUES,
                                      {"password": DEVICE} if device else {})
    return exos_secrets.SecretSpec(exec_exos.prompt_spec(HOST), bundle)


def plan_steps():
    """The lines of a write as the plan holds them: the safeguard profile restores the encrypted password of the
    switch (device placeholder), the change writes a RADIUS server and rotates an account (vault placeholders)."""
    inverse = aaa.safeguard_inverse(aaa.ACCOUNT, "svc", {"role": "user"}, {"role": "user"})
    radius = aaa.render(aaa.RADIUS, "netlogin-primary", None, SERVER, {"shared-secret": REFS["shared-secret"]})
    rotation = aaa.render(aaa.ACCOUNT, "svc", {"role": "user"}, {"role": "user"},
                          {"password": REFS["password"], "previous-password": REFS["previous-password"]})
    return exos.render_safeguard("e20r3abcdef", inverse, 180) + radius + rotation


def kept(handle, error=None):
    return "\n".join(list(handle.last_answers) + list(handle.answered) + ([str(error)] if error is not None else []))


def test_the_transport_writes_the_values_and_keeps_none():
    terminal = Terminal()
    handle = transport(terminal)
    steps = plan_steps()
    assert not [value for value in SECRETS if value in repr(steps)]
    accepted = handle.apply(steps, secret_spec())
    assert accepted == len(steps)
    sent = "\n".join(terminal.received)
    # the switch received every value, never a placeholder
    assert all(value in sent for value in SECRETS)
    assert 'configure account svc encrypted "%s"' % DEVICE in terminal.received
    assert "<vault-secret:" not in sent and "<device-secret:" not in sent
    # the echo of every line (also the raw lines of the profile) is cleaned before it is kept or passed on
    text = kept(handle)
    assert "<redacted>" in text
    assert not [value for value in SECRETS if value in text]
    assert len(handle.answered) == len(handle.last_answers) == len([s for s in steps if not
                                                                    (isinstance(s, tuple) and s[0] == "raw")])


def test_a_refused_secret_line_names_no_value_in_the_error():
    terminal = Terminal(refuse="shared-secret")
    handle = transport(terminal)
    steps = plan_steps()
    with pytest.raises(access.AccessError) as caught:
        handle.apply(steps, secret_spec())
    message = str(caught.value)
    assert "refused by the device" in message and "<redacted>" in message
    assert PLAIN in "\n".join(terminal.received)
    assert not [value for value in SECRETS if value in kept(handle, caught.value)]
    # the rotation after the refused line was never sent
    assert not any(line.startswith("configure account svc password") for line in terminal.received)


def test_a_broken_session_after_a_secret_line_names_no_value():
    terminal = Terminal(fail="shared-secret")
    handle = transport(terminal)
    with pytest.raises(access.AccessError) as caught:
        handle.apply(plan_steps(), secret_spec())
    message = str(caught.value)
    assert message.startswith("interactive session failed") and "<redacted>" in message
    assert not [value for value in SECRETS if value in kept(handle, caught.value)]


@pytest.mark.parametrize("line", [
    "configure radius netlogin primary server 192.0.2.66 1812 client-ip 192.0.2.111 vr VR-Default shared-secret "
    "<vault-secret:OTHER_ENTRY>",
    'configure account svc encrypted "<device-secret:shared-secret>"',
    "configure tacacs primary shared-secret %s" % PLAIN,
])
def test_a_line_the_bundle_cannot_resolve_is_never_sent(line):
    """A placeholder of an entry or a device value the operation did not load, or a value outside its placeholder,
    stops the write before the line reaches the session; the error names no value."""
    terminal = Terminal()
    handle = transport(terminal)
    with pytest.raises(access.AccessError) as caught:
        handle.apply(["disable clipaging", line, "show switch"], secret_spec())
    assert caught.value.accepted_lines == 1
    assert terminal.received == ["disable clipaging"]
    assert exos_secrets.REF_UNUSABLE in str(caught.value)
    assert not [value for value in SECRETS if value in str(caught.value)]
