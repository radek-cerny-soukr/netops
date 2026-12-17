"""Synthetic dialog inputs with results captured from the original Admin session."""

from types import SimpleNamespace

from netops_core import session_steps
from netops_core.api import AccessError
from netops_core.plugins.ft.adapter import schema_access


def dialog(core, ft, error):
    frames = []
    trace = []
    for line in ('config vdom', 'edit "blue net"', ' config system interface ', 'edit port1',
                 'set status up', 'next', 'end', 'next', 'end', 'end'):
        ft._enter(frames, line)
        ft._leave(frames, line)
        trace.append(core._where(frames))

    def step(value):
        try:
            return core._step(value)
        except error as exc:
            return str(exc), exc.accepted_lines

    spec = SimpleNamespace(anchor=b"\n\nunit#", seconds=lambda line: len(line),
                           error=lambda row: "error" if row.startswith("\n!") else None)
    missing = "entry is not found in table"
    return {
        "frames": trace,
        "scope": [ft._scope_transition([[scope, None]], line, "root", actual, continuing)
                  for scope, line, actual, continuing in (
                      ("config global", "config global", "global", False),
                      ("config global", "end", "global", False),
                      ("config vdom", "end", "root", False),
                      ("config vdom", 'edit "blue net"', "blue net", False),
                      ("config vdom", "edit blue net", "blue", False),
                      ("config vdom", "edit blue", "red", True))] + [
                      ft._scope_transition(frames, "end", "root", "other", False)
                      for frames in ([], [["config system interface", None]])],
        "show": [ft._fortios_show(line) for line in (None, "", "s", " SH\tx", "Sho", "show", "shows", "get")],
        "missing": [ft._fortios_missing(missing + tail) for tail in
                    ("", "\r\n Command fail. Return code -3\n", "\nextra", "\nCommand fail. Return code -2")],
        "seconds": [core._line_seconds(obj, "abc") for obj in (object(), spec)],
        "anchor": core._login_anchor(spec),
        "answers": [core._answer(spec, data, "fallback") for data in ("!echo\r\n!one\nok\n!two ", "echo\nok")],
        "filtered": [core._without_secret(data, value) for data, value in (
            (b"abcdef/abcd/def", "abcdef"), (b"aaaaaa", "aaaa"), (b"xy.", "xy"), (b"plain", ""))],
        "disconnect": [core._linger_disconnect(line) for line in (
            "client_loop: send disconnect: Broken pipe", "Timeout, server unit not responding.",
            "Connection closed", "", "ssh: unknown failure", "Write failed: error",
            "Timeout, server example busy", "Read from example")],
        "steps": [step(item) for item in ("line", ("raw", b"x"), ("password", "field"), ("ask", "y", b"?"),
                                         ("linger", 300), ("linger", 0.5), ("linger", True), ("linger", 0),
                                         ("linger", 301), ("ask", "y"), ("other",), ("raw",), ("password",))],
    }


def test_session_dialog():
    expected = (
        {'frames': [' (config vdom)',
                    ' (config vdom, edit "blue net")',
                    ' (config vdom, edit "blue net", config system interface)',
                    ' (config vdom, edit "blue net", config system interface, edit port1)',
                    ' (config vdom, edit "blue net", config system interface, edit port1)',
                    ' (config vdom, edit "blue net", config system interface)',
                    ' (config vdom, edit "blue net")',
                    ' (config vdom)',
                    '',
                    ''],
         'scope': [True, False, True, True, False, True, True, True],
         'show': [True, False, False, True, True, True, False, False],
         'missing': [True, True, False, False],
         'seconds': [30.0, 3.0],
         'anchor': b'unit#',
         'answers': ['!one | !two', 'fallback'],
         'filtered': [b'<redacted>/<redacted>/def', b'<redacted>', b'<redacted>.', b'plain'],
         'disconnect': [True, True, True, True, False, False, False, False],
         'steps': [('line', 'line', None),
                   ('raw', b'x', None),
                   ('password', 'field', None),
                   ('ask', 'y', b'?'),
                   ('linger', None, 300),
                   ('linger', None, 0.5),
                   ('unknown session step', 0),
                   ('unknown session step', 0),
                   ('unknown session step', 0),
                   ('unknown session step', 0),
                   ('unknown session step', 0),
                   ('unknown session step', 0),
                   ('unknown session step', 0)]}
    )
    assert dialog(session_steps, schema_access, AccessError) == expected
