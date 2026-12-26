"""Derived CLI transcripts and outcomes from the original Admin write dialogs."""

from contextlib import nullcontext
from threading import Lock
from types import SimpleNamespace

import pytest

from netops_core import session_steps
from netops_core.api import AccessError, Rejected
from netops_core.plugins.ft.adapter import schema_access
from netops_core.plugins.ft.adapter import apply
from netops_core.plugins.ft.identity.session import _fortinet_prompt

HOME = b"unit # "
ASK = b"Do you want to continue? (y/n)"
ADC = b"(P) unit # "
CASES = {
    "write": [b"ok\n" + HOME, HOME],
    "guard": [HOME],
    "refusal": [b"unit (global) # ", b"Command fail. Return code -1\nunit (global) # ", HOME],
    "context": [b"unit (wrong) # "],
    "hostname": [],
    "password": [b"Password:", b"Password:"],
    "maintenance": [b"Proceed\n" + ASK, b"done\n" + HOME],
    "unexpected": [b"Other\n" + ASK],
    "unsigned": [b"Proceed\n" + ASK, b"Unsigned\n" + ASK, HOME],
    "key": [b"Password:", b"New API key: ExampleOnly\n" + HOME],
    "missing": [HOME],
    "adc_query": [b"ready\n(S) unit # "],
    "adc_invalid": [],
    "adc_action": [b"This operation will reboot the system !\n" + ASK, b"System is rebooting...\n" + ADC],
    "adc_wrong": [b"Different action\n" + ASK],
    "adc_return": [],
    "adc_timeout": [],
}


EXTRA = {
    "token": [b"SampleOnly\n" + HOME],
    "bundle": [b"fixturevalue\n" + HOME],
    "bundle_bad": [],
    "password_error": [b"Password:", None],
    "poe": [ASK, HOME],
    "quotes": [b"> ", HOME],
    "unscoped": [],
    "vdom": [b"unit (vdom) # ", b"new entry added\nunit (blue) # "],
    "adc_disconnect": [b"This operation will reboot the system !\n" + ASK, None],
    "adc_context": [b"Command fail. Return code -1\n(S) unit # "],
    "key_error": [b"Password:", b"invalid\n" + HOME],
}
CASES.update(EXTRA)


class Terminal:
    """Supply bytes below the real dialog parser, recording sends and closes."""
    error = apply.SessionError

    def __init__(self, platform, replies):
        self._platform = platform
        self._context_prompt = self._last_prompt = ADC if platform == "fortiadc" else HOME
        self._prompt_pattern = _fortinet_prompt(platform)
        self._command_lock = Lock()
        self._limits = (0, 0, 4096, 1)
        self.context = None
        self.replies = iter(replies)
        self.events = []
        self.closed = False

    def _alive(self):
        assert not self.closed

    def _expected_prompt(self, *args, **kwargs):
        return None

    def _write_input(self, data, deadline):
        masked = data == b"dummy\n" or data.startswith(b'set value "Bearer ')
        self.events.append("<input>" if masked else data.decode().rstrip())

    def _read_output(self, output, *limits):
        data = next(self.replies)
        if data is None:
            raise self.error("dialog failed: dummy")
        output.feed(data)
        return output.prompt()

    def _accept_prompt(self, match):
        self._context_prompt = self._last_prompt = match[0]
        self.context = match["context"].decode() if match["context"] else None

    def close(self):
        self.closed = True


def scenario(name, invoke, error, rejected=Rejected):
    platform = "fortiadc" if name.startswith("adc_") else "fortios"
    shell = Terminal(platform, CASES[name])
    spec = SimpleNamespace(anchor=b"\nother" if name == "hostname" else b"\nunit",
                           typed=None, error=lambda text: None)
    access = SimpleNamespace(device=SimpleNamespace(platform=platform, address="example.invalid", port=22),
                             credential=SimpleNamespace(kind="password", login="user", use=lambda: "dummy"),
                             line_guard=lambda: name != "guard" or not shell.events,
                             line_sent=lambda: shell.events.append("sent"),
                             line_answered=lambda n, answer: shell.events.append((n, answer)), last_answers=[])

    if name in ("vdom", "unscoped"):
        access.device.vdom = "blue"

    def connect(address, timeout):
        shell.events.append(timeout)
        if name == "adc_timeout":
            raise OSError
        return nullcontext()

    try:
        result = invoke(name, shell, spec, access, connect)
    except rejected as exc:
        result = (exc.reasons, exc.reason_codes, exc.reason_details)
    except error as exc:
        result = (str(exc), exc.accepted_lines)
    assert list(shell.replies) == []
    return result, shell.events, list(access.last_answers), shell.closed


STEPS = {
    "unscoped": ["set a"],
    "token": ['set value "Bearer SampleOnly"'],
    "bundle": ["set a"], "bundle_bad": ["set a", "set b fixturevalue"],
    "password_error": [("password", "next")],
    "poe": ["execute switch-controller switch-action poe reset S12345678901 port1"],
    "quotes": ['set script "first', 'second"'],
    "vdom": ["config vdom", 'edit "blue"', "config firewall address", "end", "end"],
    "write": ["set a", "set b"], "guard": ["set a", "set b"],
    "refusal": ["config global", "set a"], "context": ["set a"],
    "password": [("password", "next")], "hostname": ["set a"],
}


def invoke(name, shell, spec, access, connect):
    def session():
        return nullcontext(shell)

    if name in STEPS:
        if name.startswith("bundle"):
            spec.secret_bundle = apply.fortios_secrets.SecretBundle({}, {"ITEM": "fixturevalue"}, profiles=None)
        tools = apply.LineTools(
            step=session_steps._step, enter=schema_access._enter, leave=schema_access._leave,
            where=session_steps._where, without_secret=session_steps._without_secret,
            answer=session_steps._answer, line_seconds=session_steps._line_seconds,
            scope_transition=schema_access._scope_transition,
        )
        return apply.fortinet_apply(session, access, STEPS[name], spec, tools=tools,
                                    begin_answers=lambda rows: setattr(access, "last_answers", rows),
                                    require_vdom=lambda active, domain: None)
    if name in ("key", "missing", "key_error"):
        return apply.generate_api_key(session, access.credential.use, "generate", spec)
    if name in ("adc_query", "adc_invalid", "adc_context"):
        command = "get system status" if name != "adc_invalid" else "other"
        return apply.fortiadc_ha_query(session, access.device.platform, command)
    if name in ("adc_action", "adc_wrong", "adc_disconnect"):
        return apply.fortiadc_confirm_action(session, access, "execute reboot", spec)
    if name in ("adc_return", "adc_timeout"):
        return apply.fortiadc_reboot_return(access.device, shell.close, shell.events.append, connect)
    return apply.fortios_maintenance_command(session, "maintenance", question="^Proceed$", required=True,
                                             sent=access.line_sent)

EXPECTED = {
    "unscoped": ((["the FortiOS write lacks its approved CLI scope"], ["fortios_vdom_scope"], []), [], [], False),
    'token': (1, ['<input>', 'sent', (1, '\n<token>\n')], ['\n<token>\n'], False),
    'bundle': (1, ['set a', 'sent', (1, '\n<redacted-secret>\n')], ['\n<redacted-secret>\n'], False),
    'bundle_bad': (('no line was sent: a vault value would be written outside its secret attribute '
          '(secret_ref_unusable)',
          0),
         [],
         [],
         False),
    'password_error': (('interactive session failed after 0 lines: dialog failed: <redacted>', 0),
         ['next', '<input>'],
         [],
         True),
    'poe': (1,
         ['execute switch-controller switch-action poe reset S12345678901 port1', 'sent', 'y', (1, '\n')],
         ['\n'],
         False),
    'quotes': (2, ['set script "first', 'sent', (1, '\n'), 'second"', (2, '\n')], ['\n', '\n'], False),
    'vdom': (('the approved FortiOS VDOM disappeared before the write', 1),
         ['config vdom', 'sent', (1, '\n'), 'edit "blue"'],
         ['\n', '\nnew entry added\n'],
         True),
    'adc_disconnect': (None, ['execute reboot', 'y'], [], True),
    'adc_context': (('FortiADC HA query did not return to its original context', 0), ['get system status'], [], False),
    'key_error': ((['the device did not return one API key for the safeguard'], ['device_answer_unreadable'], []),
         ['generate', '<input>'],
         [],
         False),

    'write': (2, ['set a', 'sent', (1, '\nok\n'), 'set b', (2, '\n')], ['\nok\n', '\n'], False),
    'guard': (('line 2 was not sent: the safeguard of the device has too little time left', 1),
              ['set a', 'sent', (1, '\n')],
              ['\n'],
              False),
    'refusal': (('line 2 (config global) was refused by the device: CLI error', 1),
                ['config global', 'sent', (1, '\n'), 'set a', 'abort'],
                ['\n', '\nCommand fail. Return code -1\n'],
                False),
    'context': (('Fortinet write did not return to its original CLI context', 1),
                ['set a', 'sent', (1, '\n')],
                ['\n'],
                True),
    'hostname': (('the Fortinet prompt does not match the device hostname', 0), [], [], True),
    'password': (('the device did not accept the administrator password', 0), ['next', '<input>'], [], True),
    'maintenance': (('accepted', 'done\n'), ['maintenance', 'y', 'sent'], [], False),
    'unexpected': (('FortiOS presented an unexpected maintenance question', 0), ['maintenance'], [], True),
    'unsigned': (('unsigned', ''), ['maintenance', 'y', 'sent', 'n'], [], False),
    'key': ('New API key: ExampleOnly', ['generate', '<input>'], [], False),
    'missing': (('the device did not ask for the administrator password', 0), ['generate'], [], False),
    'adc_query': ('ready\n', ['get system status'], [], False),
    'adc_invalid': (('unsupported FortiADC HA status command', 0), [], [], False),
    'adc_action': (None, ['execute reboot', 'y'], [], False),
    'adc_wrong': (('the FortiADC confirmation did not name the requested action', 0),
                  ['execute reboot'],
                  [],
                  True),
    'adc_return': (None, [60, 3, 10], [], True), 'adc_timeout': (('FortiADC SSH port did not return after reboot', 0), [60, 3, 15, 3, 15, 3, 15, 3, 15, 3, 15, 3, 15, 3, 15, 3, 15, 3, 15, 3, 15, 3, 15, 3, 15, 3, 15, 3, 15, 3, 15, 3],
                    [],
                    True),
}


@pytest.mark.parametrize("name", CASES)
def test_write_dialog(name):
    assert scenario(name, invoke, AccessError) == EXPECTED[name]
