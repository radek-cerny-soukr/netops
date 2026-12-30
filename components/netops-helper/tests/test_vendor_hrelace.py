"""Synthetic reads shared by the released and the split engine."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
from threading import Event
from types import SimpleNamespace

import pytest

from conftest import _target
from netops_helper import engine, plugin_host


def test_nested_operations_restore_the_reader_even_on_cancellation(monkeypatch):
    auth = _target("fortinet", "system_status")
    other = replace(auth)  # Equal even in the alias, but a separate caller.
    events = []
    budget = SimpleNamespace(sessions=0, cancel_io=True, cancelled=Event(), remaining=lambda: 3)

    @contextmanager
    def connect(device, credential, **options):
        number = budget.sessions + 1
        events.append(("open", number, options["connect_timeout_seconds"], options["capture_max_bytes"]))
        try:
            yield SimpleNamespace(cancelled=options["cancelled"])
        finally:
            events.append(("close", number))

    monkeypatch.setattr(engine.core_session, "fortinet_session", connect)
    monkeypatch.setattr(engine.core_hostkey, "scan", lambda *a: pytest.fail("unexpected scan"))
    monkeypatch.setattr(engine, "_paced_connection", lambda *a: nullcontext())
    token = engine._OVERVIEW_BUDGET.set(budget)
    try:
        with engine._fortinet_operation(auth) as outer:
            assert not events
            cli = outer.session("fortinet", capture_max_bytes=512)
            with engine._fortinet_operation(auth) as nested:
                assert nested is outer and nested.session("fortinet") is cli
            with pytest.raises(TimeoutError), engine._fortinet_operation(other) as inner:
                assert inner is not outer and engine._FORTINET_READER.get() is inner
                second = inner.session("fortinet", capture_max_bytes=128)
                assert second is not cli and not second.cancelled()
                budget.cancelled.set()
                assert second.cancelled()
                raise TimeoutError
            assert engine._FORTINET_READER.get() is outer
            with engine._fortinet_operation(auth, finish=True) as last:
                assert last is outer and cli.cancelled()
            assert events[-1] == ("close", 1)
    finally:
        engine._OVERVIEW_BUDGET.reset(token)
    assert engine._FORTINET_READER.get() is None
    assert budget.sessions == 2
    assert events == [("open", 1, 3, 512), ("open", 2, 3, 128), ("close", 2), ("close", 1)]


def test_a_registry_call_only_carries_its_own_session(monkeypatch):
    auth = _target("fortinet", "system_status")
    seen = []

    def invoke(name, platform, request, **context):
        seen.append((context["device"] is auth, context["target"], context["session"]))

    with engine._fortinet_operation(auth) as reader:
        reader.cli = object()
        monkeypatch.setattr(plugin_host, "plugin_call", invoke)
        for target in (auth, replace(auth)):
            engine._ft_call("ssh_page.page", target, "fortinet")
    assert seen == [(True, auth.alias, reader.cli), (False, auth.alias, None)]


@pytest.mark.parametrize("restricted", [False, True])
def test_context_extras_are_separate_and_refused_before_any_payload(monkeypatch, restricted):
    auth = _target("fortinet", "arp_table")
    calls = []

    class Shell:
        prompt = b"unit # "

        def navigate(self, command):
            calls.append(command)
            if restricted:
                raise ValueError("refused")
            if command == "edit blue":
                self.prompt = b"unit (blue) # "
                return "current vf=blue:7"
            return ""

        def command(self, command, timeout):
            calls.append(command)
            return {"get system status": "Virtual domain configuration: multiple\nCurrent virtual domain: blue\n",
                    "get system arp": "Address Age(min) Hardware Addr Interface\n",
                    "get router info routing-table all": "table",
                    "show system interface": "owners"}[command]

        def leave(self, initial):
            assert initial == b"unit # "
            calls.append("end")

    reader = SimpleNamespace(session=lambda platform: object())
    monkeypatch.setattr(engine, "_fortinet_operation", lambda target: nullcontext(reader))
    monkeypatch.setattr(engine, "_FortiosDiagnosticShell", lambda *a, **kw: Shell())
    command = "get router info routing-table all"
    extra = ("show system interface",)
    with engine._scope_capture(extra) as holder:
        if restricted:
            refused = plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=())
            with pytest.raises(refused) as failure:
                engine._context_read(auth, "fortinet", {"vdom": "blue"}, (command,))
            assert failure.value.code == "vdom_admin_global_scope_unavailable"
            assert calls == ["config vdom", "get system status", "get system arp"]
            assert holder == {"extra": extra}
        else:
            assert engine._context_read(auth, "fortinet", {"vdom": "blue"}, (command,)) == (None, "table")
            assert calls == ["config vdom", "edit blue", command, *extra, "end"]
            assert list(holder.items()) == [("extra", extra), ("index", 7), ("extras", ("owners",))]


def test_transport_does_not_consult_fortinet_operations_for_other_families(monkeypatch):
    transport = plugin_host.family_layer("fortinet", "read.transport_probe")

    def unexpected(*args, **kwargs):
        pytest.fail("unexpected Fortinet operation")

    monkeypatch.setattr(plugin_host, "plugin_call", unexpected)
    auth = SimpleNamespace(ssh_platform="linux")
    with engine._fortinet_operation(auth) as reader:
        assert reader is None
    assert not engine._probe_recorded("linux", "ping")
    transport.require_output_standard(auth, "linux", call=unexpected)
    assert transport.prompt_read(auth, "linux", "hostname", None, platforms=engine._IDENTITY_PLATFORMS,
                                 call=unexpected, read=unexpected) is None
    assert transport.identity_refusal("linux", "identity_refused") is None
    assert transport.product_name("linux") == "linux"


def test_interface_sample_command_order_midpoints_and_parser_cache(monkeypatch):
    auth = _target("fortinet", "interface_list")
    commands = []
    ticks = iter((0, 2, 3, 4, 5, 9))

    def read(target, platform, command):
        assert target is auth and platform == "fortinet"
        commands.append(command)
        return 0, str(len(commands))

    monkeypatch.setattr(engine, "_verified_read", read)
    monkeypatch.setattr(engine, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    assert engine._fortigate_interface_samples(auth) == "\n--- Interface telemetry ---\n6.000000\n---\n1\n---\n2\n---\n3"
    assert commands == ["diagnose netlink device list", "diagnose netlink interface packet-rate",
                        "diagnose netlink device list"]
    parsers = engine._ft_page_parsers()
    assert engine._ft_page_parsers() is parsers
    assert parsers[engine.SENSORS_QUERY] is engine.hardware_sensors_summarize
    assert parsers["crash_log"] is engine.crash_log_summarize
    assert all(parsers[key] is engine.bgp_neighbors_summarize for key in engine.BGP_NEIGHBOR_QUERIES)


def test_certificate_login_failure_after_refused_optional_identity(monkeypatch):
    from netops_core.plugins.ft.identity import fortiadc_https

    calls = []
    auth = SimpleNamespace(alias="sample", credential_kind="password", fortios_rest_port=443,
                           login="fixture", secret="unused", fortios_rest_certificate_sha256="0" * 64,
                           require_tcp_port=int)
    reader = SimpleNamespace(target=lambda platform: ("192.0.2.1", None))

    def refused(target, platform, command):
        calls.append(command)
        raise engine._ProductIdentityError(platform, 1, "identity_refused")

    def login(client, user, credential):
        calls.append("login")
        raise fortiadc_https.RequestError("login_failed")

    monkeypatch.setattr(engine, "_ssh_read_state", lambda *a: (None, "listing", None))
    monkeypatch.setattr(engine, "_fortinet_operation", lambda target: nullcontext(reader))
    monkeypatch.setattr(engine, "_verified_read", refused)
    monkeypatch.setattr(fortiadc_https.Management, "login", login)
    result = engine._adc_certificate_inventory(auth, "fortiadc", "certificate_inventory", {}, 0, 16000, None)
    assert calls == ["listing", "login"]
    assert list(result.items()) == [("target", "sample"), ("platform", "fortiadc"),
                                    ("query", "certificate_inventory"), ("scope", "account-visible global VDOM"),
                                    ("ok", False), ("complete", False), ("error_code", "login_failed")]


def test_sequence_verifies_before_filters_and_stops_on_first_answer(monkeypatch):
    auth = _target("fortinet", "wifi_events")
    commands = ("execute log filter category event", "execute log filter field subtype wireless",
                "execute log filter view-lines 50", "execute log display")
    events = []

    def identity(target, platform, read):
        events.append("identity")
        return "get system status", 0, "Virtual domain configuration: disable\n"

    def run(command, timeout):
        events.append((command, timeout))
        return "refused" if command == commands[1] else ""

    reader = SimpleNamespace(session=lambda platform: object())
    monkeypatch.setattr(engine, "_check_identity", identity)
    monkeypatch.setattr(engine, "_fortinet_operation", lambda target: nullcontext(reader))
    monkeypatch.setattr(engine, "_FortiosDiagnosticShell", lambda *a, **kw: SimpleNamespace(command=run))
    with pytest.raises(ValueError, match="outside the reviewed shapes"):
        engine._verified_sequence(auth, "fortinet", commands[1:])
    assert events == ["identity"]
    events.clear()
    assert engine._verified_sequence(auth, "fortinet", commands) == (None, "refused")
    assert events == ["identity", (commands[0], 30), (commands[1], 30)]


def test_prompt_and_exec_share_a_pinned_reader_and_honor_the_deadline(monkeypatch):
    auth = replace(_target("fortinet", "system_status"), ssh_platform="fortios")
    events = []

    def run(command, **options):
        events.append(("run", command, options["timeout_seconds"]))
        return SimpleNamespace(rc=0, stdout=b"ok", continuation=False)

    def prompt(command, timeout):
        events.append(("prompt", command, timeout))
        return "ok"

    @contextmanager
    def connect(device, credential, **options):
        events.append(("open", device.platform))
        try:
            yield SimpleNamespace(run=run, command=prompt)
        finally:
            events.append("close")

    monkeypatch.setattr(engine, "_paced_connection", lambda *args: nullcontext())
    monkeypatch.setattr(engine.core_session, "fortinet_session", connect)
    monkeypatch.setattr(engine, "_FortiosDiagnosticShell", lambda cli, *args, **kw: cli)
    monkeypatch.setattr(engine, "_read_timeout", lambda seconds: min(2, seconds))
    monkeypatch.setattr(engine, "_charge_command", lambda: events.append("charge"))
    with engine._fortinet_operation(auth):
        command = "get system status"
        result = engine._fortinet_exec(auth, "fortinet", command)
        assert (result.rc, result.stdout) == (0, b"ok")
        assert engine._prompt_read(auth, "fortinet", command) == (None, "ok")
    assert events == [("open", "fortinet"), "charge", ("run", command, 2), ("prompt", command, 2), "close"]
