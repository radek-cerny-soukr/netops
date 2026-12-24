"""The Helper engine's diagnostics answer as the 1.0.23 engine did.

`fixtures/k_parity/diagnostics.json` holds the replies of the device wire and the results recorded from the 1.0.23
engine (the original `_fortiadc_logs`, `_fortiadc_monitoring`, `_fortiadc_capture`, `_fortiadc_diagnostics` and the
FortiOS branch of `fortios_diagnostics`, `ssh_statistics`, `_adc_certificate_inventory`, before the engine handed them
to the plugin). The cases run through the real engine (`engine.fortios_diagnostics`, the engine's services of the
plugin, its redaction, pseudonyms and firmware fields); only the SSH operation is replaced by the recorded wire.
"""
from contextlib import nullcontext
import copy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_helper import engine, login_pseudonyms
from support.k_parity import load, plain

REFERENCE = load("diagnostics")

# SHA-256 of the reference recorded from the 1.0.23 engine (`486e505bd`); the replay below is meaningless if it moves.
PIN_SHA256 = "46f0fe19f34f51d74795af9d0bf66412e0705ec851fc467e1f440b55fa3f97d4"
IP = "192.0.2.183"
MARKER = "fixture-marker"


def test_the_replayed_reference_is_the_recorded_one():
    path = Path(__file__).parent / "fixtures" / "k_parity" / "diagnostics.json"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == PIN_SHA256


class Wire:
    _last_prompt = b"unit # "

    def __init__(self, replies):
        self.replies = iter(TimeoutError() if isinstance(reply, dict) else reply for reply in replies)
        self.commands = []
        self.echo = ""

    def session(self, platform, *, capture_max_bytes):
        return self

    def cleanup_shell(self, platform):
        raise AssertionError("the recorded wire never loses its session")

    def send(self, command):
        self.commands.append(command)
        self.echo = command

    def expect(self, markers, timeout):
        reply = next(self.replies)
        if isinstance(reply, Exception):
            raise reply
        echo, self.echo = self.echo, ""
        return 0, (echo + "\r\n" + reply + "\r\n").encode() + self._last_prompt


def target(platform, recipe):
    return SimpleNamespace(
        ssh_platform=platform, alias="unit", login="user01", secrets=(MARKER,), redaction_secrets=(MARKER,),
        fortios_output_standard_verified=True, host_key_fingerprint=None,
        require_icmp=lambda: None, require_ssh_query=lambda family, query: None,
        read_inventory={"diagnostic_recipes": [recipe], "interfaces": ["port1", "any"], "addresses": [IP]},
    )


@pytest.fixture
def wire_for(monkeypatch):
    import netops_core.target_lock

    def build(replies):
        wire = Wire(replies)
        monkeypatch.setattr(netops_core.target_lock, "target_lock", lambda fingerprint: nullcontext())
        monkeypatch.setattr(engine, "_fortinet_operation", lambda auth, finish=False: nullcontext(wire))
        # the recorded pseudonym of a login name: a fixed one, as in the recording
        monkeypatch.setattr(login_pseudonyms, "pseudonymize", _pseudonymize)
        return wire
    return build


def _pseudonymize(text, auth, platform):
    from netops_core import failed_login
    return failed_login.pseudonymize_failed_logins(
        text, platform, pseudonym=lambda name: "user-001", netops_logins=(auth.login,)).text


@pytest.mark.parametrize("key", REFERENCE["cases"])
def test_engine_diagnostic_matches_the_reference(key, wire_for):
    platform, recipe, address, interface, replies = REFERENCE["cases"][key]
    wire = wire_for(replies)
    try:
        result = engine.fortios_diagnostics.__wrapped__(
            target(platform, recipe), recipe, address, interface, max_bytes=1000,
            count=3 if recipe in ("admin_sessions", "disk_usage", "ping") else 1)
    except ValueError as exc:
        result = (type(exc).__name__, str(exc))
    expected = copy.deepcopy(REFERENCE["expected"][key])
    if platform == "fortiadc" and recipe in ("ping", "packet_capture"):
        # The one declared difference: these recipes were also run on 7.6.8 build0711.
        support = expected[0]["firmware_support"]
        assert support["tested_versions"] == ["FortiADC-KVM 7.6.7 build0676"]
        support["tested_versions"].append("FortiADC-KVM 7.6.8 build0711")
    assert plain((result, wire.commands)) == expected


STATS = """vdom name is root
\tvirtual-server: web, availability:UP
\t\tAPP Response: 1
\t\tClient RTT: 2
\t\tConcurrent Connections: 3
\t\tInbound Throughput: 4
\t\tOutbound Throughput: 5
\t\tRequests: 6
\t\tServer RTT: 7
\t\treal-server-pool: backend
\t\tid:1, hc_state: UP, last-state-change-time:
\t\t\tAPP Response: 1
\t\t\tConcurrent Connections: 3
\t\t\tInbound Throughput: 4
\t\t\tOutbound Throughput: 5
\t\t\tRequests: 6
\t\t\tServer RTT: 7"""
PARAMS = {"vdom": "root", "virtual_server": "web", "real_server": "1"}
ADC = "Version: FortiADC-KVM v7.6.7,build0676,260522 (GA.M)"


@pytest.mark.parametrize("query", ["slb_vs_overview", "slb_rs_stat"])
def test_engine_statistics_match_the_reference(query, monkeypatch):
    page = {"ok": True, "platform": "fortiadc", "untrusted_device_output": STATS}
    monkeypatch.setattr(engine, "_ssh_read", lambda *args: dict(page))
    monkeypatch.setattr(engine, "normalize_platform", lambda platform: platform)
    result = engine.ssh_read.__wrapped__(target("fortiadc", query), "fortiadc", query, PARAMS, 0, 16000)
    expected = REFERENCE["expected"][query]
    assert {key: plain(result[key]) for key in expected if key in result} == expected
    assert all(key in result for key in expected)


class Rest:
    cookies = {}
    token = ""

    def read(self, endpoint, **kwargs):
        if endpoint == "platform/info":
            return {"firmwareVersion": ADC.removeprefix("Version: ")}
        if endpoint == "system_certificate_ca":
            return [{"mkey": "ca", "status": "valid", "subject": "example", "issuer": "example",
                     "validfrom": "2025-01-01 00:00:00 UTC", "validto": "2026-12-10 00:00:00 UTC", "extension": []}]
        return []


def certificate_inventory(monkeypatch, rc, session, credential=""):
    from netops_core.plugins.ft.identity import fortiadc_https

    reader = SimpleNamespace(target=lambda platform: ("192.0.2.1", None))
    auth = SimpleNamespace(alias="unit", credential_kind="password", fortios_rest_port=443, login="user01",
                           secret=credential, fortios_rest_certificate_sha256="0" * 64, require_tcp_port=int,
                           secrets=(credential,) if credential else ())
    monkeypatch.setattr(engine, "_ssh_read_state", lambda *args: (None, "listing", None))
    monkeypatch.setattr(engine, "_fortinet_operation", lambda target, finish=False: nullcontext(reader))
    monkeypatch.setattr(engine, "_verified_read", lambda *args: (rc, ""))
    monkeypatch.setattr(fortiadc_https.Management, "login", lambda self, login, secret: nullcontext(session))
    monkeypatch.setattr(engine, "datetime", SimpleNamespace(now=lambda zone: datetime(2026, 12, 1, tzinfo=timezone.utc)))
    return engine._adc_certificate_inventory(auth, "fortiadc", "certificate_inventory", {}, 0, 16000, None)


@pytest.mark.parametrize("key,rc", [("certificate", 0), ("missing", 1)])
def test_engine_certificate_inventory_matches_the_reference(key, rc, monkeypatch):
    assert plain(certificate_inventory(monkeypatch, rc, Rest())) == REFERENCE["expected"][key]


def test_certificate_masks_credential_token_and_both_cookies(monkeypatch):
    markers = tuple(f"test-marker-{n}-end" for n in range(4))

    class Session(Rest):
        token = markers[1]
        cookies = {"first": markers[2], "second": markers[3]}

        def read(self, endpoint, **kwargs):
            rows = super().read(endpoint, **kwargs)
            if endpoint == "system_certificate_ca":
                rows[0].update(subject=f"subject {markers[0]} / {self.token}",
                               issuer=f"issuer {self.cookies['first']} / {self.cookies['second']}")
            return rows

    result = certificate_inventory(monkeypatch, 0, Session(), markers[0])
    assert result["ok"] and result["observed_count"] == 1
    entry, = result["certificates"]
    assert entry["subject"] == "subject <REDACTED> / <REDACTED>"
    assert entry["issuer"] == "issuer <REDACTED> / <REDACTED>"
    assert not any(marker in json.dumps(result) for marker in markers)
