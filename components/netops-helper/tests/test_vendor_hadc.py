"""Anonymized FortiADC state tables. No device or wall-clock waits are needed."""

from contextlib import contextmanager, nullcontext
import hashlib
from types import SimpleNamespace

import pytest

from netops_core import target_lock
from netops_core.plugins.ft.read import fortiadc_diagnostics as adc, tool_options
from netops_core.plugins.ft.read.diagnostic_reads import DiagnosticServices
from netops_core.tools import PlanArgumentError
from netops_helper import disclosure, engine, proxy, server
from support.virtual_clock import Clock, install
from test_engine_diagnostics_parity import ADC, Wire, target
from test_tool_visibility import STANDARD, STRICT

VS = "host01"
FIRST, SECOND = "host02", "host03"
TOOL = "fortios_diagnostics"
TABLE = {
    "session": """client-ip/port virtual-server-ip/port local-ip/port real-server-ip/port protocol service state in-bytes out-bytes expire virtual-server-name real-server-name
192.0.2.100 35011 192.0.2.10 80 198.51.100.1 46820 198.51.100.11 80 6 http ESTABLISHED 0 0 100 host01      host02
192.0.2.101 40133 192.0.2.10 80 198.51.100.1 62784 198.51.100.12 80 6 http ESTABLISHED 0 0 100 host01      host03""",
    "persistence": """client-ip/port virtual-server-ip/port local-ip/port real-server-ip/port protocol service expire virtual-server-name real-server-name
192.0.2.100 0 192.0.2.10 80 0.0.0.0 0 198.51.100.11 80 6 http 598 host01      host02
192.0.2.101 0 192.0.2.10 80 0.0.0.0 0 198.51.100.12 80 6 http 598 host01      host03""",
}
RANGES = """source ip range: any
source port range: any
dest ip range: any
dest port range: any"""
BASE = {
    "session": f"""filter flag: 0
type: any
protocol: any
{RANGES}
trans source ip range: any
trans source port range: any
trans dest ip range: any
trans dest port range: any
virtual server: any
real server: any""",
    "persistence": f"filter flag:0\n{RANGES}\nvirtual server: any",
}


def selected(family):
    return BASE[family].replace("0", "1000", 1).replace("virtual server: any", "virtual server: " + VS)


def replies(family, table=None):
    return [ADC, BASE[family], "", selected(family), TABLE[family] if table is None else table, "", BASE[family]]


def commands(family):
    prefix = "diagnose server-load-balance " + family
    show = prefix + " filter show"
    return ["get system status", show, prefix + " filter 'vs-name host01'", show, prefix + " list",
            prefix + " filter clear", show]


def enrolled(family):
    auth = target("fortiadc", family + "_list")
    auth.legacy_ssh = None
    auth.read_inventory.update(diagnostic_virtual_servers=[VS], addresses=["192.0.2.101"])
    return auth


@pytest.fixture(params=["session", "persistence"])
def family(request):
    return request.param


@pytest.fixture
def replay(monkeypatch, family):
    auth = enrolled(family)
    monkeypatch.setattr(target_lock, "target_lock", lambda pin: nullcontext())
    monkeypatch.setattr(server, "_paged_auth", lambda *_: auth)
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)

    def call(responses=None, *, mode=STANDARD, **options):
        wire = Wire(replies(family) if responses is None else responses)
        monkeypatch.setattr(engine, "_fortinet_operation", lambda auth, finish=False: nullcontext(wire))
        with disclosure.use(mode):
            result = server.fortios_diagnostics(auth.alias, family + "_list", VS, "", **options)
        return result, wire.commands
    return call


@pytest.mark.parametrize("name,index", [(FIRST, 1), (SECOND, 2), ("Host03", 0), ("host0", 0)])
def test_exact_name_before_count(family, replay, name, index):
    lines = TABLE[family].splitlines()
    result, sent = replay(real_server=name, count=1)
    assert sent == commands(family)
    assert result["ok"] and result["complete"] and result["cleanup"] == "verified"
    assert result["loaded_records"] == 2 and not result["header_only"] and not result["truncated"]
    assert result["matched_records"] == result["returned_records"] == int(bool(index))
    assert "exact real_server" in result["scope"] and result["real_server"] == name
    assert result["untrusted_device_output"].splitlines() == [lines[0]] + ([lines[index]] if index else [])
    assert [row["real_server"] for row in result["records"]] == ([name] if index else [])
    if index:
        row, = result["records"]
        assert row["client_ip"] == lines[index].split()[0]
        if family == "session":
            assert row["state"] == "ESTABLISHED"
        else:
            assert row["expire"] == 598
    strict, _ = replay(real_server=name, count=1, mode=STRICT)
    assert strict.pop("strict_coverage") == "facts"
    assert strict.pop("strict_layer") and strict == result


def test_empty_table_and_limits(family, replay):
    header, _, line = TABLE[family].splitlines()
    empty, _ = replay(replies(family, header), real_server=SECOND)
    assert empty["ok"] and empty["header_only"] and empty["matched_records"] == 0
    assert empty["untrusted_device_output"] == header and empty["records"] == []
    data = replies(family, "\n".join([header] + [line] * 51))
    limited, _ = replay(data, real_server=SECOND, count=1)
    assert limited["count_truncated"] and limited["matched_records"] == 51 and limited["returned_records"] == 1
    assert limited["untrusted_device_output"] == header + "\n" + line
    clipped, _ = replay(data, real_server=SECOND, count=50, max_bytes=1000)
    assert not clipped["complete"] and not clipped["ok"] and clipped["truncated"]
    assert clipped["returned_records"] == 0 and not clipped["records"] and not clipped["untrusted_device_output"]


@pytest.mark.parametrize("selector", [None, SECOND])
def test_real_server_in_a_row_is_not_an_input_parameter(family, replay, selector):
    table = TABLE[family].replace(FIRST, "_rs1")
    options = {} if selector is None else {"real_server": selector}
    result, sent = replay(replies(family, table), **options)
    assert sent == commands(family)
    assert result["ok"] and result["complete"] and result["state"] == "data"
    assert result["loaded_records"] == 2
    expected = ["_rs1", SECOND] if selector is None else [SECOND]
    assert [row["real_server"] for row in result["records"]] == expected
    assert ("_rs1" in result["untrusted_device_output"]) == (selector is None)
    if selector is not None:
        assert result["matched_records"] == result["returned_records"] == 1


@pytest.mark.parametrize("damage", ["bad_port", "wrong_vs", "short", "pager", "cleanup"])
def test_damage_even_outside_matches_withholds_the_answer(family, replay, damage):
    header, first, second = TABLE[family].splitlines()
    tail = {"bad_port": first.replace(" 80 ", " 65536 "),
            "wrong_vs": first.replace(VS, "other"), "short": first[:-10], "pager": "--More--",
            "cleanup": first}[damage]
    data = replies(family, "\n".join((header, second, tail)))
    if damage == "cleanup":
        data[-1] = selected(family)
    result, sent = replay(data, real_server=SECOND, count=1)
    assert sent == commands(family)
    assert result["cleanup"] == ("unverified" if damage == "cleanup" else "verified")
    assert result["state"] == "incomplete" and not result["ok"] and not result["complete"]
    assert result["matched_records"] is None and not result["records"] and not result["untrusted_device_output"]


def test_client_is_checked_before_local_filter(family, replay):
    data = replies(family)
    data[3] = data[3].replace("1000", "1010").replace("source ip range: any", "source ip range: 192.0.2.101 - 192.0.2.101", 1)
    for valid in (False, True):
        if valid:
            header, _, second = TABLE[family].splitlines()
            data[4] = header + "\n" + second
        answer, sent = replay(data, source_address="192.0.2.101", real_server=SECOND)
        assert sent[2] == commands(family)[2][:-1] + " source-ip 192.0.2.101'"
        assert answer["ok"] == valid and answer["filter_mismatch"] != valid
        assert answer["returned_records"] == int(valid)


@pytest.mark.parametrize("value", ["", "-bad", "_rs1", "x" * 64, "db*", "x y", "x\n", 1, True])
def test_bad_names_before_connection(family, value, monkeypatch):
    recipe = family + "_list"
    args = dict(recipe=recipe, address=VS, interface="", real_server=value)
    with pytest.raises(proxy.ToolArgumentsError):
        proxy.Proxy._validate_tool_arguments(TOOL, dict(args, target="unit"))
    with pytest.raises(PlanArgumentError):
        tool_options._adc_state(args)
    monkeypatch.setattr(engine, "_fortinet_operation", lambda *a, **k: pytest.fail("connection attempted"))
    with pytest.raises(ValueError, match="real_server"):
        engine.fortios_diagnostics.__wrapped__(enrolled(family), **args)


@pytest.mark.parametrize("profile,recipe", [
    ("fortinet", "sessions"), ("fortinet", "ping"), ("fortinet", "speedtest"),
    ("fortiadc", "system_event_logs"), ("fortiadc", "packet_capture"), ("fortiadc", "ntp_status"),
    ("fortiadc", "health_check_verify"), ("fortiadc", "ping"),
])
def test_other_recipes_reject_before_connection(monkeypatch, profile, recipe):
    args = dict(recipe=recipe, address=VS, interface="", real_server=SECOND)
    with pytest.raises(proxy.ToolArgumentsError) as error:
        proxy.Proxy._validate_tool_arguments(TOOL, dict(args, target="unit"))
    assert error.value.data["field"] == "real_server"
    with pytest.raises(PlanArgumentError):
        tool_options._adc_state(args)
    monkeypatch.setattr(engine, "_fortinet_operation", lambda *a, **k: pytest.fail("connection attempted"))
    with pytest.raises(ValueError, match="real_server"):
        engine.fortios_diagnostics.__wrapped__(target(profile, recipe), **args)


def test_inventory_and_platform_still_required(family, monkeypatch):
    args = dict(recipe=family + "_list", address=VS, interface="", real_server=SECOND)
    auth = enrolled(family)
    section = SimpleNamespace(egress={}, catalog_platform=lambda: "fortiadc", read_inventory=auth.read_inventory,
                              enabled_queries=["system_status"])
    validated = proxy.Proxy._validate_tool_arguments(TOOL, dict(args, target="unit"))
    proxy.Proxy._authorize_tool(TOOL, validated, None, section)
    monkeypatch.setattr(engine, "_fortinet_operation", lambda *a, **k: pytest.fail("connection attempted"))
    with pytest.raises(ValueError, match="real_server"):
        engine.fortios_diagnostics.__wrapped__(target("fortinet", args["recipe"]), **args)
    for invalid in (dict(address="other"), dict(source_address="192.0.2.5"), dict(vdom="root")):
        denied = {**args, **invalid}
        with pytest.raises(ValueError):
            engine.fortios_diagnostics.__wrapped__(auth, **denied)
    for field in ("diagnostic_recipes", "diagnostic_virtual_servers"):
        monkeypatch.setitem(auth.read_inventory, field, [])
        with pytest.raises(proxy.PolicyScopeError):
            proxy.Proxy._authorize_tool(TOOL, validated, None, section)
        with pytest.raises(ValueError, match="not enrolled"):
            engine.fortios_diagnostics.__wrapped__(auth, **args)
        auth.read_inventory[field] = enrolled(family).read_inventory[field]


def test_foreign_filter_is_untouched(family, monkeypatch):
    foreign = selected(family).replace(VS, "other")
    wire = Wire([ADC, foreign])
    monkeypatch.setattr(target_lock, "target_lock", lambda pin: nullcontext())
    monkeypatch.setattr(engine, "_fortinet_operation", lambda auth, finish=False: nullcontext(wire))
    with pytest.raises(ValueError, match="bounded"):
        engine.fortios_diagnostics.__wrapped__(enrolled(family), family + "_list", VS, "", real_server=SECOND)
    assert wire.commands == commands(family)[:2]


@pytest.mark.parametrize("repair", [False, True], ids=["original", "repair"])
@pytest.mark.parametrize("readback", ["vs_only", "client_only", "flag_only", "foreign_vs", "foreign_client"])
def test_partial_filter_ownership(family, repair, readback):
    client = "192.0.2.101"
    sequence = commands(family)
    sequence[2] = sequence[2][:-1] + f" source-ip {client}'"
    baseline = BASE[family]
    vs_only = selected(family)
    client_only = baseline.replace("0", "10", 1).replace(
        "source ip range: any", f"source ip range: {client} - {client}", 1)
    both = client_only.replace("10", "1010", 1).replace("virtual server: any", "virtual server: " + VS)
    current = {
        "vs_only": vs_only,
        "client_only": client_only,
        "flag_only": baseline.replace("0", "1000", 1),
        "foreign_vs": both.replace(VS, "other"),
        "foreign_client": both.replace(client, "192.0.2.100"),
    }[readback]
    owned = readback in ("vs_only", "client_only", "flag_only")

    class Shell:
        ready = True

        def __init__(self, answers):
            self.answers = iter(answers)
            self.sent = []

        def command(self, command, timeout):
            self.sent.append(command)
            if repair and command == sequence[2]:
                self.ready = False
                raise TimeoutError
            return next(self.answers)

    first = Shell([ADC, baseline, "", current, "", baseline])
    second = Shell([ADC, current, "", baseline])
    result = adc.run_state_list(first, family + "_list", VS, 1, 10, source_address=client,
                                verify_identity=lambda text: (text,), reconnect=lambda: nullcontext(second))
    assert not result["ok"] and result["state"] == "incomplete" and result["records"] == []
    assert result["cleanup"] == ("verified" if owned else "unverified")
    cleanup = sequence[-2:] if owned else []
    assert first.sent == (sequence[:3] if repair else sequence[:4] + cleanup)
    assert second.sent == (sequence[:2] + cleanup if repair else [])


@pytest.mark.parametrize("selector", [None, SECOND])
def test_deadline_after_verified_cleanup(monkeypatch, family, replay, selector):
    clock = Clock(100)
    install(monkeypatch, clock)
    monkeypatch.setattr(engine.time, "monotonic", clock.monotonic)

    def audit(event, **fields):
        if fields["status"] == "ok":
            clock.advance(adc.STATE_CALL_SECONDS)

    monkeypatch.setattr(engine, "record", audit)
    options = {} if selector is None else {"real_server": selector}
    table = TABLE[family].replace(FIRST, SECOND)
    result, sent = replay(replies(family, table), count=1, **options)
    assert sent == commands(family) and result["cleanup"] == "verified"
    assert result["deadline_reached"] and result["state"] == "incomplete"
    assert not result["ok"] and not result["complete"]
    assert result["records"] == [] and result["untrusted_device_output"] == ""
    assert result["selected_sha256"] == hashlib.sha256(b"").hexdigest()
    without_digest = {key: value for key, value in result.items() if key != "selected_sha256"}
    assert DiagnosticServices.finish_state_read("fortiadc", family + "_list", 100, without_digest) == without_digest
    if selector is None:
        assert "matched_records" not in result
    else:
        assert result["matched_records"] is None
    assert result["loaded_records"] == result["returned_records"] == result["returned_bytes"] == 0
    assert not result["count_truncated"] and not result["truncated"] and not result["header_only"]


@pytest.mark.parametrize("phase", [
    "preflight", "spacing", "login", "identity", "baseline", "selection", "verification",
    "too_late", "listing", "parse", "clear", "restored", "close", "audit", "success",
])
def test_one_budget_including_setup_and_cleanup(monkeypatch, family, phase):
    from dataclasses import replace
    from conftest import _target

    clock = Clock(100)
    install(monkeypatch, clock)
    monkeypatch.setattr(engine.time, "monotonic", clock.monotonic)
    auth = replace(_target("fortiadc", "system_status"), read_inventory=enrolled(family).read_inventory)
    monkeypatch.setattr(server, "_paged_auth", lambda *_: auth)
    with engine._paced_connection(auth.host, auth.port, "fortiadc"):
        pass

    def audit(event, **fields):
        if fields["status"] == "started" and phase == "preflight":
            clock.value = 125
        if fields["status"] == "ok" and phase == "audit":
            clock.value = 155

    def sleep(seconds):
        clock.sleep(seconds)
        if phase == "spacing":
            clock.value = 125

    reads = []
    steps = ["identity", "baseline", "selection", "verification", "listing", "clear", "restored"]

    class TimedWire(Wire):
        def expect(self, markers, timeout):
            step = steps[len(self.commands) - 1]
            reads.append((step, timeout))
            if step == phase:
                clock.value = 155 if step in ("clear", "restored") else 125
            elif step == "verification" and phase == "too_late":
                clock.value = 123
            else:
                clock.advance(1)
            return super().expect(markers, timeout)

    data = replies(family)
    if phase == "selection":
        data = data[:4] + data[5:]
    if phase in ("verification", "too_late"):
        data = data[:4] + (data[3:4] if phase == "verification" else []) + data[5:]
    wire = TimedWire(data)

    @contextmanager
    def connect(*args, connect_timeout_seconds, **kwargs):
        reads.append(("login", connect_timeout_seconds))
        if phase == "login":
            clock.advance(connect_timeout_seconds)
            raise TimeoutError
        clock.advance(10)
        yield wire
        if phase == "close":
            clock.value = 155

    parse = adc.parse_rows

    def parse_rows(*args):
        if phase == "parse":
            clock.value = 155
        return parse(*args)

    monkeypatch.setattr(engine, "record", audit)
    monkeypatch.setattr(engine, "_sleep", sleep)
    monkeypatch.setattr(engine.core_session, "fortinet_session", connect)
    monkeypatch.setattr(adc, "parse_rows", parse_rows)
    result = server.fortios_diagnostics(auth.alias, family + "_list", VS, "", real_server=SECOND)
    assert engine._SSH_READ_DEADLINE.get() is None and engine._OVERVIEW_BUDGET.get() is None
    if phase == "success":
        assert reads == [("login", 20), *zip(steps, (10, 9, 8, 7, 6, 10, 10))]
        assert result["complete"] and result["ok"] and not result["deadline_reached"]
        return
    assert not result["complete"] and not result["ok"] and result["state"] == "incomplete"
    assert result["deadline_reached"] and result["records"] == []
    if phase in ("preflight", "spacing"):
        assert not reads
    if phase in ("identity", "baseline", "login"):
        assert commands(family)[2] not in wire.commands
    if phase in ("too_late", "selection", "verification"):
        assert commands(family)[4] not in wire.commands
        assert wire.commands[-2:] == commands(family)[-2:] and result["cleanup"] == "verified"
    if phase in ("parse", "clear", "restored"):
        assert result["cleanup"] == "unverified"


@pytest.mark.parametrize("phase", ["login", "identity", "foreign", "empty", "clear", "check", "success"])
def test_repair_uses_the_same_deadline_and_checks_ownership(monkeypatch, family, phase):
    clock = Clock()
    monkeypatch.setattr(engine.time, "monotonic", clock.monotonic)
    sent = []
    sequence = commands(family)

    class Dropped:
        ready = True

        def command(self, command, timeout):
            if command == sequence[4]:
                clock.value = 25
                self.ready = False
                raise TimeoutError
            return self.answers.pop(0)

        answers = replies(family)[:4]

    def command(cmd, timeout):
        sent.append((cmd, timeout))
        step = ("identity", "show", "clear", "check")[len(sent) - 1]
        if phase == step:
            clock.value = 55
        else:
            clock.advance(1)
        current = {"foreign": selected(family).replace(VS, "other"), "empty": BASE[family]}.get(phase, selected(family))
        return {"identity": ADC, "show": current, "clear": "", "check": BASE[family]}[step]

    @contextmanager
    def reconnect():
        clock.advance(30 if phase == "login" else 25)
        yield SimpleNamespace(command=command)

    result = adc.run_state_list(Dropped(), family + "_list", VS, 1, 10, real_server=SECOND,
                                verify_identity=lambda text: (text,), reconnect=reconnect)
    assert not result["ok"] and result["timed_out"] and not result["records"]
    assert (result["cleanup"] == "verified") == (phase in ("success", "empty"))
    expected = [sequence[0], sequence[1], *sequence[-2:]]
    length = {"login": 0, "identity": 1, "foreign": 2, "empty": 2, "clear": 3}.get(phase, 4)
    assert sent == list(zip(expected, (5, 4, 3, 2)))[:length]


def released_state_cases(family, monkeypatch):
    """Fingerprint ordered JSON, including commands and both audit events, for the unfiltered call."""
    import json
    from netops_core import audit_fields

    auth = enrolled(family)
    auth.secrets = auth.redaction_secrets = (FIRST,)
    monkeypatch.setattr(target_lock, "target_lock", lambda pin: nullcontext())
    monkeypatch.setattr(server, "_paged_auth", lambda *_: auth)
    monkeypatch.setattr(audit_fields.secrets, "token_hex", lambda size: "1a" * size)
    monkeypatch.setattr(engine.time, "monotonic", lambda: 100.0)
    events = []
    monkeypatch.setattr(engine, "record", lambda event, **fields: events.append([event, fields]))
    header, first, second = TABLE[family].splitlines()
    cases = {"data": replies(family), "empty": replies(family, header),
             "underscore": replies(family, TABLE[family].replace(FIRST, "_rs1")),
             "malformed": replies(family, header + "\n" + first + "\nunknown"),
             "cleanup": replies(family)[:-1] + [selected(family)],
             "foreign": [ADC, selected(family)], "refusal": replies(family, "Permission denied"),
             "limited": replies(family, "\n".join([header] + [first, second] * 10))}
    fingerprints = {}
    for case, responses in cases.items():
        events.clear()
        wire = Wire(responses)
        monkeypatch.setattr(engine, "_fortinet_operation", lambda auth, finish=False: nullcontext(wire))
        with disclosure.use(STANDARD):
            try:
                result = server.fortios_diagnostics(auth.alias, family + "_list", VS, "",
                                                    count=50 if case == "limited" else 1, max_bytes=1000)
            except server.ToolError as error:
                assert case == "foreign"
                result = [type(error).__name__, str(error)]
        if case == "data":
            assert result["ok"] and result["count_truncated"] and FIRST not in json.dumps(result)
            assert "matched_records" not in result and "real_server" not in result
        assert len(events) == 2
        encoded = json.dumps([result, wire.commands, events], separators=(",", ":"), allow_nan=False).encode()
        fingerprints[case] = hashlib.sha256(encoded).hexdigest()
    return fingerprints


# Recorded on the release baseline with the same masked rows, clock and operation ID.
RELEASED = {
    "session": {
        "data": "79ab5abf60804ff4428080b34a2d21f2a61396699bc57f544d98950eb0103f7d",
        "empty": "3facb1669421849cc340cc09e5cdf085fec7a075740867b77ae5ad172f057b54",
        "underscore": "d02d99ccb6049fd7c140a34a2d1dac692d038cce11b916c41b3716739e269f50",
        "malformed": "573909351c296116ad3bc8eda3dcf6b879b84cbce404c1f861d9f1fabef0e9b2",
        "cleanup": "86edef1d4212af069dfe6844fb2593bb6c1af56a3e52210bd651404da28e665e",
        "foreign": "f563686bb40380b3c1948ab50fb00f1b6be8658954fdace0c8d6a8f63437b807",
        "refusal": "88d0602b3f584ee8cac0f043e54d3fa7fe8cbcfb2eaf9197144786680656d1d7",
        "limited": "d39e2c1e39e8959c4fae9f1f298bea8749ac6876b99fb167f153ce5a14d790ba"
    },
    "persistence": {
        "data": "5c456fbb56d20a7879fc9d6be65752a165a762da9e26ab314ad2b3c390ad35be",
        "empty": "9b30fd4e7b2309f56721cb40ef41418c349833d33e7ff7dc81b3869aef405cce",
        "underscore": "07fd74df018caa10808748b8bb97e2a1ed76703165a721bec9d96a9dc76e178e",
        "malformed": "f627617a8b5f9f26792efbb009968cf5bd991913dda80e68b08543ce2ef6fe80",
        "cleanup": "b7f751798b8a652363f800b18ce5185ae22024bb0e26988ac98be20496a0efea",
        "foreign": "eda3648842f10ff0633ec9fb86b5f7d3c4468ad08ed71d42b1a0ffc8b23439b0",
        "refusal": "f04d0da04327f0e667bff535a78c31d2345f10e17bf4522d222106dbfe53b560",
        "limited": "3d127ddc4db922cee4f5aa7df237f158d1a7a0a7af268b3e636f18740b40d4d9"
    }
}


def test_calls_without_a_real_server_match_the_release(family, monkeypatch):
    assert released_state_cases(family, monkeypatch) == RELEASED[family]


def test_real_server_masking(family, monkeypatch):
    auth = enrolled(family)
    auth.secrets = auth.redaction_secrets = (SECOND,)
    wire = Wire(replies(family))
    monkeypatch.setattr(target_lock, "target_lock", lambda pin: nullcontext())
    monkeypatch.setattr(engine, "_fortinet_operation", lambda auth, finish=False: nullcontext(wire))
    result = engine.fortios_diagnostics.__wrapped__(auth, family + "_list", VS, "", real_server=SECOND)
    assert result["ok"] and result["matched_records"] == 1
    assert SECOND not in str(result) and FIRST not in result["untrusted_device_output"]
    assert result["real_server"] == result["records"][0]["real_server"]


def test_foreign_readback_after_selection_is_not_cleared(family, replay):
    data = replies(family)[:4]
    data[-1] = selected(family).replace(VS, "other")
    result, sent = replay(data, real_server=SECOND)
    assert sent == commands(family)[:4]
    assert not result["ok"] and result["cleanup"] == "unverified"


def test_low_level_probe_validators_refuse_real_server(family):
    diagnostics = engine._diagnostic_services(enrolled(family)).recipes
    for validate in (diagnostics.validate, diagnostics.adc_validate):
        with pytest.raises(ValueError, match="real_server"):
            validate("ping", "192.0.2.1", "port1", 3, 10, 16000, real_server=SECOND)
