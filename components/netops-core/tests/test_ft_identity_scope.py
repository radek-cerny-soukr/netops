"""P/ft identity.scope: product identity, VDOM scope and context/sequence reads of one verified read.

Expected values come from the 1.0.23 Helper engine using synthetic documentation addresses.
These tests use the recorded values without importing the Helper.
"""
from contextlib import contextmanager

import pytest

from netops_core import ssh as core_ssh
from netops_core.api import PluginError
from netops_core.plugins.ft.identity import scope
from netops_core.plugins.ft.read import fortios_vdom

STATUS_ROOT = ("Version: FortiGate-60F v7.6.8,build3456,260101 (GA.M)\n"
               "Virtual domain configuration: disable\n")
STATUS_MULTI = ("Version: FortiGate-60F v7.6.8,build3456,260101 (GA.M)\n"
                "Virtual domain configuration: multiple\nCurrent virtual domain: corp\n"
                "Virtual domains status: 2 in NAT mode, 0 in TP mode\n")
STATUS_ADC = "Version: FortiADC-VM v7.4.2,build0100,260101\n"
BANNER_ONLY = "Version: FortiGate-60F v7.6.8\nVirtual domain configuration: disable\n"
REFUSAL = "8462: Unknown action 0\nCommand fail. Return code -1\n"
ARP = "Address Age(min) Hardware Addr Interface\n192.0.2.1 0 00:00:5e:00:53:01 port1\n"


def refused(text, command=None):
    return "Unknown action" in text or "Command fail" in text


class Shell:
    """A scripted Fortinet CLI shell: the answers per command, the prompt and the sent lines."""

    def __init__(self, answers=None, navigate=None, prompt=b"fgt # "):
        self.answers = answers or {}
        self.moves = navigate or {}
        self.prompt = prompt
        self.sent = []
        self.left = []

    def command(self, text, timeout):
        self.sent.append((text, timeout))
        return self.answers[text]

    def navigate(self, text):
        self.sent.append((text, None))
        move = self.moves[text]
        if isinstance(move, Exception):
            raise move
        answer, self.prompt = move
        return answer

    def leave(self, initial):
        self.left.append(initial)


def session_of(shell):
    @contextmanager
    def opened():
        yield shell
    return opened


def vdom_read(shell, **options):
    values = dict(standard_verified=True, require_sequence=lambda commands: commands, mark_attempt=lambda: None,
                  admin_refused=frozenset())
    values.update(options)
    return scope.vdom_context_read(session_of(shell), refused, "fortinet", values.pop("vdom", "corp"),
                                   values.pop("commands", ("get system arp",)), **values)


# --- product identity -------------------------------------------------------------------------------

def test_require_product_accepts_the_selected_product():
    assert scope.require_product("fortinet", 0, STATUS_ROOT, False) is None
    assert scope.require_product("fortiadc", None, STATUS_ADC, False) is None


@pytest.mark.parametrize("platform, rc, status, flag, reason", [
    ("fortinet", 0, REFUSAL, True, "identity_refused"),
    ("fortinet", 1, STATUS_ROOT, False, "identity_os_mismatch"),
    ("fortinet", 0, STATUS_ADC, False, "identity_os_mismatch"),
    ("fortiadc", 0, STATUS_ROOT, False, "identity_os_mismatch"),
    ("fortiadc", 0, REFUSAL, True, "identity_os_mismatch"),
    ("fortinet", 0, BANNER_ONLY, False, "identity_os_mismatch"),
])
def test_require_product_refuses_with_the_reason(platform, rc, status, flag, reason):
    with pytest.raises(scope.ProductIdentityRefused) as caught:
        scope.require_product(platform, rc, status, flag)
    assert caught.value.reason == reason and caught.value.rc == rc
    assert isinstance(caught.value, PluginError)


def test_identity_refusal_texts_are_pinned():
    refusal = scope.ProductIdentityRefused("fortinet", 0, "identity_refused")
    assert str(refusal) == (
        "The live device refused the identity command `get system status` (fortios); the account may lack "
        "the permission to run it (FortiOS admin profile `cli-get enable`). No query output was returned")
    assert str(scope.ProductIdentityRefused("fortinet", 0)) == (
        "The live device did not identify itself as the selected product (fortios); no query output was returned")
    assert str(scope.ProductIdentityRefused("fortiadc", 1, "identity_refused")) == (
        "The live device did not identify itself as the selected product (fortiadc); "
        "no query output was returned")


def test_release_only_banner_is_accepted_only_for_scoped_reads():
    assert scope.require_product("fortinet", 0, BANNER_ONLY, False, allow_missing_build=True) is None
    with pytest.raises(scope.ProductIdentityRefused):
        scope.require_product("fortiadc", 0, BANNER_ONLY, False, allow_missing_build=True)


def test_confirm_identity_records_the_device_identity():
    holder = {}
    scope.confirm_identity("fortinet", 0, STATUS_ROOT, holder, False)
    identity = holder["device_identity"]
    assert (identity.os, identity.version, identity.model, identity.build) == ("fortios", "7.6.8", "FortiGate-60F", "3456")


def test_confirm_identity_without_a_build_needs_a_scoped_read():
    holder = {}
    scope.confirm_identity("fortinet", 0, BANNER_ONLY, holder, False)
    assert holder == {"device_identity": None}
    firmware = {"fortios_firmware": True}
    with pytest.raises(scope.ProductIdentityRefused):
        scope.confirm_identity("fortinet", 0, BANNER_ONLY, firmware, False)


def test_confirm_identity_keeps_the_form_record_and_ignores_a_missing_holder():
    holder = {"fortios_form_identity": True}
    scope.confirm_identity("fortinet", 0, STATUS_ROOT, holder, False)
    assert holder["fortios_form_identity"] == ("FortiGate-60F", "7.6.8", "3456")
    assert scope.confirm_identity("fortiadc", 0, STATUS_ADC, None, False) is None
    adc = {}
    scope.confirm_identity("fortiadc", 0, STATUS_ADC, adc, False)
    assert adc == {}


def test_output_standard_and_prompt_read_selection():
    assert scope.require_output_standard(True) is None
    with pytest.raises(ValueError) as caught:
        scope.require_output_standard(False)
    assert str(caught.value) == "FortiOS output standard must be independently verified before enrollment"
    assert scope.uses_prompt_read("fortinet", None) and scope.uses_prompt_read("fortiadc", None)
    assert not scope.uses_prompt_read("fortinet", print) and not scope.uses_prompt_read("cisco_ios", None)


# --- scope -------------------------------------------------------------------------------------------

def test_session_scope_records_the_verified_scope():
    holder = {}
    found = scope.session_scope(holder, {"diagnostic_vdoms": ("corp",)}, STATUS_MULTI, False)
    assert found == {"vdom_mode": "multiple", "vdom": "corp"} and holder["scope"] == found
    assert scope.session_scope(None, {}, STATUS_ROOT, False) == {"vdom_mode": "disable", "vdom": "root"}


def test_session_scope_refuses_a_vdom_that_is_not_enrolled():
    holder = {}
    with pytest.raises(fortios_vdom.VdomRefused) as caught:
        scope.session_scope(holder, {"diagnostic_vdoms": ("other",)}, STATUS_MULTI, False)
    assert caught.value.code == "vdom_scope_required"
    assert holder["scope"] == {"vdom_mode": "multiple", "vdom": "corp"}


def test_session_scope_of_the_identity_read_never_refuses_for_its_scope():
    holder = {}
    assert scope.session_scope(holder, {}, STATUS_MULTI, True) == {"vdom_mode": "multiple", "vdom": "corp"}
    holder = {}
    assert scope.session_scope(holder, {}, "Version: x\n", True) is None
    assert holder == {"scope": None}
    with pytest.raises(fortios_vdom.VdomRefused) as caught:
        scope.session_scope(None, {}, "Version: x\n", False)
    assert caught.value.code == "vdom_unverified"


def test_context_read_fills_the_holder_and_passes_the_extras():
    calls = []

    def read(vdom, commands, *, sequence, extra):
        calls.append((vdom, commands, sequence, extra))
        return 0, "text", 3, ("member",)

    holder = {"extra": ("show system interface",)}
    assert scope.context_read(holder, read, {"vdom": "corp"}, ("get system arp",)) == (0, "text")
    assert calls == [("corp", ("get system arp",), False, ("show system interface",))]
    assert holder == {"extra": ("show system interface",), "index": 3, "extras": ("member",)}
    assert scope.context_read(None, read, {"vdom": "corp"}, ("a", "b"), sequence=True) == (0, "text")
    assert calls[-1] == ("corp", ("a", "b"), True, ())


# --- login context, VDOM context, global context ----------------------------------------------------

def test_login_context_needs_the_status_and_the_probe():
    shell = Shell({"get system status": STATUS_MULTI, "get system arp": ARP})
    assert scope.login_vdom_context(shell, "corp", refused) is True
    assert shell.sent == [("get system status", 30), ("get system arp", 30)]


@pytest.mark.parametrize("prompt, answers, vdom, sent", [
    (b"fgt (corp) # ", {}, "corp", []),
    (b"fgt # ", {"get system status": STATUS_MULTI}, "other", ["get system status"]),
    (b"fgt # ", {"get system status": REFUSAL}, "corp", ["get system status"]),
    (b"fgt # ", {"get system status": STATUS_ROOT}, "root", ["get system status"]),
    (b"fgt # ", {"get system status": STATUS_MULTI, "get system arp": REFUSAL}, "corp",
     ["get system status", "get system arp"]),
])
def test_login_context_is_refused_without_positive_signals(prompt, answers, vdom, sent):
    shell = Shell(answers, prompt=prompt)
    assert scope.login_vdom_context(shell, vdom, refused) is False
    assert [line for line, _ in shell.sent] == sent


def test_vdom_context_read_enters_reads_and_leaves():
    shell = Shell({"get system arp": ARP, "show system interface": "membership"},
                  {"config vdom": ("", b"fgt (vdom) # "), "edit corp": ("current vf=corp:3\n", b"fgt (corp) # ")})
    result = vdom_read(shell, extra=("show system interface",))
    assert result == (None, ARP, 3, ("membership",))
    assert shell.sent == [("config vdom", None), ("edit corp", None), ("get system arp", 30),
                          ("show system interface", 30)]
    assert shell.left == [b"fgt # "]


def test_vdom_context_read_refuses_a_marker_of_another_vdom_and_still_leaves():
    shell = Shell({}, {"config vdom": ("", b"fgt (vdom) # "), "edit corp": ("current vf=other:3\n", b"fgt (corp) # ")})
    with pytest.raises(fortios_vdom.VdomRefused) as caught:
        vdom_read(shell)
    assert caught.value.code == "vdom_context_unverified" and shell.left == [b"fgt # "]


def test_vdom_context_read_refuses_a_prompt_outside_the_vdom():
    shell = Shell({}, {"config vdom": ("", b"fgt (vdom) # "), "edit corp": ("current vf=corp:3\n", b"fgt (root) # ")})
    with pytest.raises(fortios_vdom.VdomRefused) as caught:
        vdom_read(shell)
    assert caught.value.code == "vdom_context_unverified" and shell.left == [b"fgt # "]


def test_vdom_context_read_of_a_per_vdom_administrator_runs_in_its_login_context():
    shell = Shell({"get system status": STATUS_MULTI, "get system arp": ARP},
                  {"config vdom": ValueError("the command was refused")})
    assert vdom_read(shell) == (None, ARP, None, ())
    assert [line for line, _ in shell.sent] == ["config vdom", "get system status", "get system arp", "get system arp"]
    assert shell.left == []


def test_vdom_context_read_of_a_per_vdom_administrator_never_sends_a_global_command():
    shell = Shell({"get system status": STATUS_MULTI, "get system arp": ARP},
                  {"config vdom": ValueError("the command was refused")})
    with pytest.raises(fortios_vdom.VdomRefused) as caught:
        vdom_read(shell, extra=("show system interface",), admin_refused=frozenset({"show system interface"}))
    assert caught.value.code == "vdom_admin_global_scope_unavailable"
    assert caught.value.scope == {"vdom_mode": "multiple", "vdom": "corp"}
    assert [line for line, _ in shell.sent] == ["config vdom", "get system status", "get system arp"]


def test_vdom_context_read_refuses_when_config_vdom_fails_for_another_reason():
    shell = Shell({}, {"config vdom": ValueError("timeout")})
    with pytest.raises(fortios_vdom.VdomRefused) as caught:
        vdom_read(shell)
    assert caught.value.code == "vdom_context_unverified"


def test_vdom_context_read_sequence_stops_at_a_filter_that_prints():
    moves = {"config vdom": ("", b"fgt (vdom) # "), "edit corp": ("current vf=corp:1\n", b"fgt (corp) # ")}
    shell = Shell({"f1": "", "f2": "oops", "f3": "late"}, moves)
    assert vdom_read(shell, commands=("f1", "f2", "f3"), sequence=True)[:2] == (None, "oops")
    shell = Shell({"f1": "", "f2": "", "f3": "late"}, moves)
    assert vdom_read(shell, commands=("f1", "f2", "f3"), sequence=True)[:2] == (None, "late")


def test_vdom_context_read_argument_refusals_send_nothing():
    shell = Shell()
    marks = []
    for options, message in (
            (dict(standard_verified=False), "FortiOS output standard must be independently verified before enrollment"),
            (dict(commands=("a", "b")), "a VDOM context read runs exactly one catalogue command")):
        with pytest.raises(ValueError) as caught:
            vdom_read(shell, mark_attempt=lambda: marks.append(1), **options)
        assert str(caught.value) == message
    with pytest.raises(fortios_vdom.VdomRefused) as caught:
        vdom_read(shell, vdom="bad vdom")
    assert caught.value.code == "vdom_unverified"
    with pytest.raises(ValueError) as caught:
        scope.vdom_context_read(session_of(shell), refused, "fortiadc", "corp", ("a",), standard_verified=True,
                                require_sequence=None, mark_attempt=None, admin_refused=frozenset())
    assert str(caught.value) == "VDOM context reads are supported only for FortiOS"
    assert shell.sent == [] and marks == []


def test_vdom_context_read_marks_the_attempt_after_the_checks():
    marks = []
    shell = Shell({"get system arp": ARP}, {"config vdom": ValueError("refused"), })
    shell.answers["get system status"] = STATUS_MULTI
    vdom_read(shell, mark_attempt=lambda: marks.append(1))
    assert marks == [1]


def test_global_context_read_runs_inside_config_global():
    shell = Shell({"get system performance status": "cpu"}, {"config global": ("", b"fgt (global) # ")})
    assert scope.global_context_read(session_of(shell), refused, "fortinet", "get system performance status", "corp",
                                     standard_verified=True, mark_attempt=lambda: None) == (None, "cpu")
    assert shell.sent == [("config global", None), ("get system performance status", 30)]
    assert shell.left == [b"fgt # "]


@pytest.mark.parametrize("move, prompt_ok, code", [
    (ValueError("the command was refused"), True, "global_context_not_permitted"),
    (ValueError("timeout"), True, "global_context_unverified"),
    (("noise", b"fgt (global) # "), True, "global_context_unverified"),
    (("", b"fgt (root) # "), True, "global_context_unverified"),
])
def test_global_context_read_refusals(move, prompt_ok, code):
    shell = Shell({}, {"config global": move})
    with pytest.raises(fortios_vdom.VdomRefused) as caught:
        scope.global_context_read(session_of(shell), refused, "fortinet", "x", None,
                                  standard_verified=True, mark_attempt=lambda: None)
    assert caught.value.code == code
    assert shell.left == ([b"fgt # "] if isinstance(move, tuple) else [])


def test_global_context_read_of_a_per_vdom_administrator():
    shell = Shell({"get system status": STATUS_MULTI, "get system arp": ARP},
                  {"config global": ValueError("the command was refused")})
    with pytest.raises(fortios_vdom.VdomRefused) as caught:
        scope.global_context_read(session_of(shell), refused, "fortinet", "x", "corp",
                                  standard_verified=True, mark_attempt=lambda: None)
    assert caught.value.code == "vdom_admin_global_scope_unavailable"


def test_global_context_read_argument_refusals():
    shell = Shell()
    with pytest.raises(ValueError) as caught:
        scope.global_context_read(session_of(shell), refused, "fortiadc", "x", None,
                                  standard_verified=True, mark_attempt=lambda: None)
    assert str(caught.value) == "global context reads are supported only for FortiOS"
    with pytest.raises(ValueError):
        scope.global_context_read(session_of(shell), refused, "fortinet", "x", None,
                                  standard_verified=False, mark_attempt=lambda: None)
    assert shell.sent == []


# --- sequences ---------------------------------------------------------------------------------------

def test_sequence_read_answers_the_last_command_or_the_first_filter_that_prints():
    shell = Shell({"f1": "", "f2": "", "show": "rows"})
    assert scope.sequence_read(session_of(shell), "fortinet", ("f1", "f2", "show"), lambda c: c) == (None, "rows")
    assert [line for line, _ in shell.sent] == ["f1", "f2", "show"]
    shell = Shell({"f1": "  \n", "f2": "denied", "show": "rows"})
    assert scope.sequence_read(session_of(shell), "fortinet", ["f1", "f2", "show"], lambda c: c) == (None, "denied")
    assert [line for line, _ in shell.sent] == ["f1", "f2"]


def test_sequence_read_checks_the_sequence_before_the_platform():
    def reject(commands):
        raise ValueError("not a reviewed sequence")

    with pytest.raises(ValueError) as caught:
        scope.sequence_read(session_of(Shell()), "fortiadc", ("a",), reject)
    assert str(caught.value) == "not a reviewed sequence"
    with pytest.raises(ValueError) as caught:
        scope.sequence_read(session_of(Shell()), "fortiadc", ("a",), lambda c: c)
    assert str(caught.value) == "command sequences are supported only for FortiOS"


class Trace:
    def __init__(self, status=STATUS_MULTI, found=None, extra=None):
        self.events = []
        self.status = status
        self.found = found

    @contextmanager
    def operation(self):
        self.events.append("enter")
        try:
            yield
        finally:
            self.events.append("exit")

    def check_identity(self):
        self.events.append("identity")
        return "get system status", 0, self.status

    def scope_of(self, status, identity):
        self.events.append(("scope", identity))
        return self.found

    def vdom_read(self, found, commands):
        self.events.append(("vdom", commands))
        return 0, "context"

    def plain(self, *args):
        self.events.append(("plain",) + args)
        return 0, "plain"


def test_verified_read_returns_the_identity_answer_for_the_status_command():
    trace = Trace(found={"vdom_mode": "multiple", "vdom": "corp"})
    assert scope.verified_read("fortinet", "get system status", False, operation=trace.operation,
                               check_identity=trace.check_identity, scope_of=trace.scope_of,
                               vdom_read=trace.vdom_read, read=trace.plain,
                               unverified_commands=frozenset()) == (0, STATUS_MULTI)
    assert trace.events == ["enter", "identity", ("scope", True), "exit"]


def test_verified_read_runs_a_per_vdom_command_in_its_context():
    trace = Trace(found={"vdom_mode": "multiple", "vdom": "corp"})
    assert scope.verified_read("fortinet", "get system arp", True, operation=trace.operation,
                               check_identity=trace.check_identity, scope_of=trace.scope_of,
                               vdom_read=trace.vdom_read, read=trace.plain,
                               unverified_commands=frozenset()) == (0, "context")
    assert trace.events == ["enter", "identity", ("scope", False), ("vdom", ("get system arp",)), "exit"]


def test_verified_read_refuses_an_owner_unverified_command_in_multi_vdom_mode():
    trace = Trace(found={"vdom_mode": "multiple", "vdom": "corp"})
    with pytest.raises(fortios_vdom.VdomRefused) as caught:
        scope.verified_read("fortinet", "get system admin list", False, operation=trace.operation,
                            check_identity=trace.check_identity, scope_of=trace.scope_of,
                            vdom_read=trace.vdom_read, read=trace.plain,
                            unverified_commands=frozenset({"get system admin list"}))
    assert caught.value.code == "vdom_operational_scope_unverified"
    assert caught.value.scope == {"vdom_mode": "multiple", "vdom": "corp"}
    assert trace.events == ["enter", "identity", ("scope", False), "exit"]


def test_verified_read_reads_plainly_without_a_vdom_context_and_for_fortiadc():
    trace = Trace(found={"vdom_mode": "disable", "vdom": "root"})
    assert scope.verified_read("fortinet", "get system arp", True, operation=trace.operation,
                               check_identity=trace.check_identity, scope_of=trace.scope_of,
                               vdom_read=trace.vdom_read, read=trace.plain,
                               unverified_commands=frozenset()) == (0, "plain")
    assert trace.events == ["enter", "identity", ("scope", False), ("plain", True), "exit"]
    trace = Trace(status=STATUS_ADC)
    assert scope.verified_read("fortiadc", "get system arp", False, operation=trace.operation,
                               check_identity=trace.check_identity, scope_of=trace.scope_of,
                               vdom_read=trace.vdom_read, read=trace.plain,
                               unverified_commands=frozenset()) == (0, "plain")
    assert trace.events == ["enter", "identity", ("plain", False), "exit"]


def test_verified_sequence_chooses_the_context_the_plain_session_or_refuses():
    trace = Trace(found={"vdom_mode": "multiple", "vdom": "corp"})
    assert scope.verified_sequence("fortinet", ["a", "b"], operation=trace.operation,
                                   check_identity=trace.check_identity, scope_of=trace.scope_of,
                                   vdom_read=trace.vdom_read, plain_read=trace.plain) == (0, "context")
    assert trace.events == ["enter", "identity", ("scope", False), ("vdom", ("a", "b")), "exit"]
    trace = Trace(found={"vdom_mode": "disable", "vdom": "root"})
    assert scope.verified_sequence("fortinet", ("a",), operation=trace.operation,
                                   check_identity=trace.check_identity, scope_of=trace.scope_of,
                                   vdom_read=trace.vdom_read, plain_read=trace.plain) == (0, "plain")
    assert trace.events[-2] == ("plain", ("a",))
    trace = Trace()
    with pytest.raises(ValueError) as caught:
        scope.verified_sequence("cisco_ios", ("a",), operation=trace.operation, check_identity=trace.check_identity,
                                scope_of=trace.scope_of, vdom_read=trace.vdom_read, plain_read=trace.plain)
    assert str(caught.value) == "command sequences are supported only for FortiOS" and trace.events == []


def sequence_chain(shell, trace, required, sequence):
    """The role's binding: ``verified_sequence`` -> ``context_read`` -> ``vdom_context_read`` over a scripted shell."""
    holder = {}

    def vdom_of(vdom, commands, sequence, extra):
        return vdom_read(shell, vdom=vdom, commands=commands, sequence=sequence, extra=extra,
                         require_sequence=lambda checked: required.append(checked) or checked)

    def bound(found, commands):
        return scope.context_read(holder, vdom_of, found, commands, sequence=sequence)
    return scope.verified_sequence("fortinet", ("f1", "f2"), operation=trace.operation,
                                   check_identity=trace.check_identity, scope_of=trace.scope_of,
                                   vdom_read=bound, plain_read=trace.plain)


def test_verified_sequence_runs_through_the_sequence_binding_of_the_context_read():
    moves = {"config vdom": ("", b"fgt (vdom) # "), "edit corp": ("current vf=corp:1\n", b"fgt (corp) # ")}
    trace, required = Trace(found={"vdom_mode": "multiple", "vdom": "corp"}), []
    shell = Shell({"f1": "", "f2": "table"}, moves)
    assert sequence_chain(shell, trace, required, True) == (None, "table")
    # the reviewed sequence is checked once, and both commands reach the VDOM context
    assert required == [("f1", "f2")] and [text for text, _ in shell.sent][-2:] == ["f1", "f2"]
    # bound without ``sequence=True`` the two-command sequence is refused before anything is sent
    shell = Shell({}, moves)
    with pytest.raises(ValueError, match="runs exactly one catalogue command"):
        sequence_chain(shell, Trace(found={"vdom_mode": "multiple", "vdom": "corp"}), [], False)
    assert shell.sent == []


# --- FortiADC interface summary ----------------------------------------------------------------------

CONFIGURATION = "== [ port1 ]\nip: 192.0.2.2/24\nstatus: up\n"
NIC_DETAIL = "Settings for port1:\n    Speed: 1000Mb/s\n    Link detected: yes\nInterface: port1\n"


def adc_summary(answers, limit=1 << 20, refused_for=lambda output, command: False):
    trace = Trace(status=STATUS_ADC)

    def read(command):
        trace.events.append(("read", command))
        return answers[command]
    result = scope.verified_fortiadc_interface_summary(
        ("show system interface", "diagnose nic"), operation=trace.operation, check_identity=trace.check_identity,
        read=read, refused=refused_for, capture_max_bytes=limit)
    return result, trace.events


def test_fortiadc_interface_summary_stops_on_the_first_unsuccessful_source():
    answers = {"show system interface": (0, CONFIGURATION), "diagnose nic": (1, "bad")}
    assert adc_summary(answers)[0] == (1, "bad", "diagnose nic")
    answers = {"show system interface": (0, REFUSAL), "diagnose nic": (0, NIC_DETAIL)}
    result, events = adc_summary(answers, refused_for=lambda output, command: "Command fail" in output)
    assert result == (0, REFUSAL, "show system interface")
    assert ("read", "diagnose nic") not in events


def test_fortiadc_interface_summary_refuses_an_oversized_first_source():
    answers = {"show system interface": (0, CONFIGURATION), "diagnose nic": (0, "x" * 20)}
    with pytest.raises(core_ssh.OutputLimitError):
        adc_summary(answers, limit=10)


def test_fortiadc_interface_summary_refuses_an_oversized_second_source_after_the_first_fits():
    answers = {"show system interface": (0, CONFIGURATION), "diagnose nic": (0, "x" * (len(CONFIGURATION) + 1))}
    events = []
    trace = Trace(status=STATUS_ADC)
    with pytest.raises(core_ssh.OutputLimitError):
        scope.verified_fortiadc_interface_summary(
            ("show system interface", "diagnose nic"), operation=trace.operation, check_identity=trace.check_identity,
            read=lambda command: events.append(command) or answers[command], refused=lambda output, command: False,
            capture_max_bytes=len(CONFIGURATION))
    assert events == ["show system interface", "diagnose nic"]


def test_fortiadc_interface_summary_answers_one_json_row_per_line():
    answers = {"show system interface": (0, CONFIGURATION), "diagnose nic": (0, NIC_DETAIL)}
    (rc, text, failed), events = adc_summary(answers)
    assert rc == 0 and failed is None
    assert events == ["enter", "identity", ("read", "show system interface"), ("read", "diagnose nic"), "exit"]
    assert text == ('{"name":"port1","ipv4":"192.0.2.2/24","ipv6":null,"admin_status":"up","link_up":true,'
                    '"speed_mbps":1000,"complete":false,"missing_fields":["ipv6"]}\n')


# --- observed access point ids -----------------------------------------------------------------------

def test_observed_key_is_the_target_and_the_category():
    assert scope.observed_key("fgt", "192.0.2.1", 22, "admin") == ("fgt", "192.0.2.1", 22, "admin")
    assert scope.observed_key("fgt", "192.0.2.1", 22, "admin", "wlan_names") == ("fgt", "192.0.2.1", 22, "admin",
                                                                              "wlan_names")


def test_remember_and_observe_ids_with_expiry():
    seen = {}
    key = scope.observed_key("fgt", "192.0.2.1", 22, "admin")
    scope.remember_ids(seen, key, frozenset({"FP1", "FP2"}), 100.0)
    assert seen == {key: {"FP1": 3700.0, "FP2": 3700.0}}
    assert scope.observed_ids(seen, key, 200.0) == frozenset({"FP1", "FP2"})
    scope.remember_ids(seen, key, frozenset({"FP3"}), 3000.0)
    assert seen == {key: {"FP1": 3700.0, "FP2": 3700.0, "FP3": 6600.0}}
    assert scope.observed_ids(seen, key, 3700.0) == frozenset({"FP3"})
    assert seen == {key: {"FP3": 6600.0}}
    assert scope.observed_ids(seen, key, 7000.0) == frozenset() and seen == {}
    assert scope.observed_ids(seen, ("other",), 0.0) == frozenset()


def test_remember_ids_bounds_targets_and_ids():
    seen = {}
    for number in range(66):
        scope.remember_ids(seen, ("t", number), frozenset({"FP"}), float(number))
    assert len(seen) == 64 and ("t", 0) not in seen and ("t", 1) not in seen and ("t", 65) in seen
    key = ("one",)
    for number in range(300):
        scope.remember_ids(seen, key, frozenset({"FP%03d" % number}), 10.0 + number)
    assert len(seen[key]) == 256
    assert "FP000" not in seen[key] and "FP043" not in seen[key] and "FP044" in seen[key] and "FP299" in seen[key]


def test_observed_id_pattern():
    assert scope.OBSERVED_ID.fullmatch("FP221E5918000001")
    assert not scope.OBSERVED_ID.fullmatch("-bad") and not scope.OBSERVED_ID.fullmatch("A" * 36)
    assert scope.OBSERVED_ID.fullmatch("A" * 35)
