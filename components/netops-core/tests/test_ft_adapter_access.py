"""Admin read pins. Inputs derived from fake_fortios and Core's FortiADC collector fixture."""
from contextlib import nullcontext
from types import SimpleNamespace as Record

import pytest

import ft_redact_service
from netops_core import api
from netops_core.plugins.ft.adapter import access
from test_ft_collect_adc import EXPORT_OPEN, STATUS

VERSION = "Version: FortiGate-60F v7.6.8,build3744,260420 (GA.F)\n"
CONFIG = "config system global\n    set hostname edge\nend\n"
HOST = Record(configuration=ft_redact_service, access=Record(
    fortios_version_record=lambda text: ("FortiGate-60F", "7.6.8", "3744") if text.startswith(VERSION) else None,
    fortiadc_audit_rejected=lambda failure: api.Rejected(
        [failure], reason_codes=["fortiadc_audit_unreadable"],
        reason_details=[{"code": "fortiadc_audit_unreadable", "class": failure}])))


class Shell:
    context = None
    _closed = False
    seen_bytes = 0
    failure = None

    def close(self):
        self._closed = True

    def run(self, command, **limits):
        if self.failure:
            if self.failure in ("timeout", "output_limit", "unknown"):
                raise access.fortiadc_audit.BudgetSpent(self.failure)
            if self.failure in ("lost", "open"):
                if self.failure == "lost":
                    self.close()
                raise OSError("synthetic transport failure")
            return Record(rc={"refused": 1, "other": 2}.get(self.failure, 0),
                          context="other" if self.failure == "context" else None,
                          continuation=self.failure == "more", stdout=b"")
        data = {"get system status": STATUS, "show full-configuration": EXPORT_OPEN}[command]
        self.seen_bytes += len(data)
        return Record(rc=0, context=None, continuation=False, stdout=data)


def fixture(domain=None):
    shell = Shell()
    answers = {"get system console": "output : standard\n", "show": CONFIG,
               "get system status": VERSION + "Virtual domain configuration: multiple\n",
               "show full-configuration system vdom-property": 'config system vdom-property\nedit "blue"\nnext\nend\n',
               "show full-configuration system global": CONFIG}
    if domain:
        answers["show"] = "config firewall address\nend\n"
    calls = []

    def read(active, command, seconds, keep_refusal=False):
        assert active is shell
        calls.append((command, seconds, keep_refusal))
        text = answers.get(command, "config " + command[5:] + "\nend\n")
        return Record(rc=int(text.startswith("entry ")), stdout=text.encode())

    device = Record(name="example", platform="fortios", vdom=domain, address="192.0.2.1")
    client = Record(device=device, credential=Record(login="admin"), secret_tag_key=None,
                    fortios_redaction_values=(), _fortinet=lambda credential: nullcontext(shell), _fortinet_read=read)
    return client, shell, answers, calls


def dialog(shell, command, seconds, *, confirmation):
    assert seconds == 60 and confirmation
    shell.context = {"config global": "global", "config vdom": "vdom", 'edit "blue"': "blue", "end": None}[command]
    return Record(rc=0, context=shell.context, continuation=False, confirmation=False, stdout=b"")


def test_snapshot_refusals():
    client, shell, answers, calls = fixture()
    answers["show"] = " "
    with pytest.raises(api.AccessError) as error:
        access.fortios_snapshot(HOST, client)
    assert str(error.value) == "snapshot collection failed: show did not return a complete snapshot"
    assert error.value.accepted_lines == 0
    answers["get system console"] = "output : more"
    with pytest.raises(api.AccessError) as error:
        access.fortios_snapshot(HOST, client)
    assert str(error.value) == "snapshot collection failed: set console output to standard first"


def test_session_policy():
    assert access.fortios_login_wait(100, {"admin": (95, 98)}, 146) == 15
    with pytest.raises(api.AccessError) as error:
        access.fortios_login_wait(100, {"admin": (95, 98)}, 145)
    assert str(error.value) == "no time left for a new FortiOS SSH session"
    with pytest.raises(api.AccessError) as error:
        access.require_shell(None, audited_writer=False)
    assert str(error.value) == "Fortinet SSH login already failed in this operation"
    rescue = {"name": "example", "address": "192.0.2.1"}
    assert access.require_rescue("example", rescue) == "192.0.2.1"
    with pytest.raises(api.AccessError) as error:
        access.require_rescue("other", rescue)
    assert str(error.value) == "the rescue credential does not match the rescue administrator"


def test_path():
    client, shell, answers, calls = fixture()
    assert access.verify_fortios_path(HOST, client, shell) is None
    assert calls == [("get system status", 60, False)]
    answers["get system status"] = ""
    with pytest.raises(api.AccessError) as error:
        access.verify_fortios_path(HOST, client, shell)
    assert str(error.value) == "the independent FortiOS session could not be verified"


def test_context_refusal_closes_shell():
    shell = Shell()
    shell.context = "other"
    with pytest.raises(api.Rejected) as error, access.fortios_context(shell, "blue"):
        pytest.fail("unverified context")
    assert shell._closed
    assert error.value.reason_codes == ["fortios_vdom_scope"]
    assert error.value.reasons == ["the FortiOS session did not start at the top-level prompt"]


def test_snapshot_and_fresh_query():
    client, shell, answers, calls = fixture()
    expected = "config system global\n    set hostname edge\nend\n"
    assert access.fortios_snapshot(HOST, client, True) == (expected, expected)
    assert calls == [("get system console", 180, False), ("show", 180, False)]
    assert access.fresh_fortios_query(HOST, client, shell, "show") == expected
    answers["show"] = "entry is not found in table\n"
    assert access.fresh_fortios_query(HOST, client, shell, "show", allow_missing=True) == "entry is not found in table\n"
    with pytest.raises(api.AccessError) as error:
        access.fresh_fortios_query(HOST, client, shell, "show")
    assert str(error.value) == "the new FortiOS session could not read the administrator slots"


def test_vdom_snapshot_and_profile(monkeypatch):
    client, shell, answers, calls = fixture("blue")
    monkeypatch.setattr(access.fortinet_cli, "dialog", dialog)
    expected = """#config-version=FGT60F-7.6.8-FW-build3744-0:opmode=0:vdom=1
#netops-vdom=blue
config system global
    set vdom-mode multi-vdom
    set hostname edge
end
config system accprofile
end
config system admin
end
config system automation-action
end
config system automation-stitch
end
config system automation-trigger
end
config system interface
end
config firewall address
end
"""
    assert access.fortios_snapshot(HOST, client, True) == (expected, expected)
    assert [command for command, _, _ in calls] == [
        "get system status", "show full-configuration system vdom-property", "get system console",
        "show full-configuration system global", "show system accprofile", "show system admin",
        "show system automation-action", "show system automation-stitch", "show system automation-trigger",
        "show system interface", "show"]
    result = access.profile_read(client, shell, "show", 15, True)
    assert (result.stdout, shell.context, calls[-1]) == (b"config firewall address\nend\n", None, ("show", 15, True))


def test_audit_and_lost_writer():
    client, shell, _, _ = fixture()
    client.device.platform = "fortiadc"
    result = access.fortiadc_audit_read(HOST, client, shell, "admin")
    assert (result.identity, result.size_bytes, result.integrity_reason, result.context.live) == (
        ("FortiADC-KVM", "7.6.7", "0676"), 393, "", True)
    shell.close()
    with pytest.raises(api.AuditSessionLost) as error:
        access.fortiadc_audit_read(HOST, client, shell, "admin")
    assert error.value.failure == "session-lost"
    assert error.value.accepted_lines == 0


@pytest.mark.parametrize("failure,expected,closed", [
    ("more", "transport-error", True), ("context", "transport-error", True),
    ("lost", "transport-error", True), ("open", "transport-error", False),
    ("refused", "command-refused", False), ("other", "transport-error", False),
    ("timeout", "timeout", False), ("output_limit", "output-limit", False),
    ("unknown", "transport-error", False),
])
def test_export_failure(failure, expected, closed):
    client, shell, _, _ = fixture()
    client.device.platform = "fortiadc"
    shell.failure = failure
    with pytest.raises(api.AuditSessionLost if closed else api.Rejected) as caught:
        access.fortiadc_audit_read(HOST, client, shell, "admin")
    assert shell._closed is closed
    if closed:
        assert caught.value.failure == expected
    else:
        assert caught.value.reason_codes == ["fortiadc_audit_unreadable"]
        assert caught.value.reason_details == [{"code": "fortiadc_audit_unreadable", "class": expected}]


def test_snapshot_and_fresh_query_mask_assignment(monkeypatch):
    class CheckedStream(ft_redact_service.StreamRedactor):
        def __init__(self, forbidden, mode, *, policy):
            assert forbidden == ("synthetic",)
            super().__init__((), mode, policy=policy)

    monkeypatch.setattr(ft_redact_service, "StreamRedactor", CheckedStream)
    client, shell, answers, _ = fixture()
    client.fortios_redaction_values = ("synthetic",)
    raw = 'config system admin\nedit "example"\nset password "synthetic"\nnext\nend\n'
    answers["show"] = raw
    public = 'config system admin\nedit "example"\nset password ENC <redacted-secret>\nnext\nend\n'
    assert access.fortios_snapshot(HOST, client, True) == (public, raw)
    assert access.fresh_fortios_query(HOST, client, shell, "show") == public


def test_vdom_rejection_passes_through():
    client, shell, _, _ = fixture("blue")
    shell.context = "other"
    with pytest.raises(api.Rejected) as caught:
        access.fortios_snapshot(HOST, client)
    assert caught.value.reason_codes == ["fortios_vdom_scope"]
