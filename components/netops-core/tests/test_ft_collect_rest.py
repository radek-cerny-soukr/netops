"""FortiOS REST collection and the Core bounded HTTPS transport.

Expected values are pinned literals (texts, digests and events of the 1.0.23 Auditor collector). The
host services Snapshot, ChannelEvent, finished and moment are a local stand-in with the same contract.
"""
from contextlib import contextmanager
import hashlib
import http.client
import http.server
import re
import ssl
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from netops_core import rules, transport_rest as rest
from netops_core.api import CollectError
from netops_core.plugins.ft.audit import collect_rest

CONFIG = (
    "#config-version=FGT60F-7.4.3-FW-build2573-240101:opmode=0:vdom=0:user=admin\n"
    'config system global\n    set hostname "fw1"\nend\n'
)
CONFIG_SHA = "f45a16f5f15deb0fb3be998351217b899a191fcc911e601d2d28fe3c05fb4a8b"
CONFIG_BYTES = 124
EMPTY = hashlib.sha256(b"").hexdigest()
REQUEST = "POST https://fw.example:8443/api/v2/monitor/system/config/backup?scope=global"
SOURCE = "https://fw.example:8443"
PIN = "ab" * 32
MOMENT = "%Y-%m-%dT%H:%M:%SZ"


@dataclass(frozen=True)
class Event:
    device: str
    channel: str
    request: str
    response_sha256: str = field(repr=False)
    response_bytes: int
    started_at: str
    finished_at: str
    outcome: str


@dataclass(frozen=True)
class Snap:
    device: str
    platform: str
    channel: str
    source: str
    sha256: str = field(repr=False)
    size_bytes: int
    collected_at: str
    profile: str
    text: str = field(repr=False)
    metadata: object = field(default=None, repr=False)


def moment(clock):
    return clock().astimezone(timezone.utc).strftime(MOMENT)


def finished(device, request, started_at, clock, digest, size, outcome, channel="file"):
    at = moment(clock)
    return Event(device, channel, request, digest, size, started_at, max(at, started_at), outcome)


HOST = SimpleNamespace(
    collect=SimpleNamespace(
        ANSI=re.compile("\x1b\\[[0-9;]*[A-Za-z]"),
        PAGER=re.compile(r"(?:^|[\r\n]) *--[ \t]*More[ \t]*--(?=[ \t]*(?:[\r\n\x08]|$))", re.I | re.M),
        EMPTY_SHA256=EMPTY, OUTCOME_OK="ok", OUTCOME_FAILED="failed",
        Snapshot=Snap, ChannelEvent=Event, finished=finished, moment=moment),
    platforms=SimpleNamespace(SnapshotMetadata=rules.SnapshotMetadata),
)


def ticks():
    start = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
    seconds = iter(range(100))
    return lambda: start + timedelta(seconds=next(seconds))


class Credential:
    def use(self):
        return "token-value"


class Link:
    def __init__(self, answer=(200, CONFIG.encode()), seen="", fail=None):
        self.answer, self.seen, self.fail, self.calls, self.shut = answer, seen or PIN, fail, [], 0

    def fingerprint(self):
        return self.seen

    def request(self, method, target, headers, max_bytes):
        self.calls.append((method, target, headers, max_bytes))
        if self.fail is not None:
            raise self.fail
        return self.answer

    def close(self):
        self.shut += 1


def collect(link=None, **named):
    link = link or Link()
    options = dict(tls_fingerprint=PIN, opener=lambda name, port, seconds, pinned: link, now=ticks(), host=HOST)
    options.update(named)
    return collect_rest.collect_fortios_rest("fw1", "fw.example:8443", Credential(), "audit-readonly", **options), link


def refusal(**named):
    with pytest.raises(CollectError) as caught:
        collect(**named)
    return caught.value


def test_success_pins_snapshot_event_and_request():
    (snapshot, event), link = collect()
    assert link.calls == [(
        "POST", "/api/v2/monitor/system/config/backup?scope=global",
        {"Authorization": "Bearer token-value", "Accept": "text/plain"}, 8 * 1024 * 1024)]
    assert link.shut == 1
    assert event == Event("fw1", "fortios-rest", REQUEST, CONFIG_SHA, CONFIG_BYTES,
                          "2026-12-15T12:00:00Z", "2026-12-15T12:00:01Z", "ok")
    assert (snapshot.device, snapshot.platform, snapshot.channel, snapshot.source) == (
        "fw1", "fortios", "fortios-rest", SOURCE)
    assert (snapshot.sha256, snapshot.size_bytes, snapshot.collected_at, snapshot.profile, snapshot.text) == (
        CONFIG_SHA, CONFIG_BYTES, "2026-12-15T12:00:01Z", "audit-readonly", CONFIG)
    meta = snapshot.metadata
    assert (meta.inventory_platform, meta.complete, meta.integrity_reason) == ("fortios", True, "")
    assert (meta.identity.os, meta.identity.version, meta.identity.build, meta.identity.model) == (
        "fortios", "7.4.3", "2573", "FGT60F")


class NeverFingerprint(Link):
    """A connection whose certificate must not be read: asking for the fingerprint is a failure of the test."""

    def fingerprint(self):
        raise AssertionError("the fingerprint of an unpinned connection must not be read")


def test_unpinned_connection_skips_the_fingerprint():
    opened = []
    link = NeverFingerprint()
    (snapshot, _), _ = collect(tls_fingerprint=None, opener=lambda *a: opened.append(a) or link)
    assert opened == [("fw.example", 8443, 30.0, False)]
    assert snapshot.sha256 == CONFIG_SHA
    assert len(link.calls) == 1


def test_a_mismatching_certificate_is_refused_before_any_request_leaves():
    link = Link(seen="cd" * 32)
    error = refusal(link=link)
    assert str(error).startswith("certificate of %s does not match the pinned fingerprint" % SOURCE)
    assert link.calls == [] and link.shut == 1


@pytest.mark.parametrize("named,message,digest,size", [
    (dict(link=Link(answer=(500, b"denied\n"))), "POST %s returned http status 500" % SOURCE,
     "ad9c44baa1b750f4391d73516cd9d55019fbf44f552efde461f9965d598d7640", 7),
    (dict(link=Link(answer=(200, b"\xff\xfe"))),
     "snapshot is not valid UTF-8 (%s): invalid start byte" % SOURCE,
     "b3d510ef04275ca8e698e5b3cbb0ece3949ef9252f0cdc839e9ee347409a2209", 2),
    (dict(link=Link(answer=(200, b"x" * 10)), max_response_bytes=5),
     "POST %s answered with more than 5 bytes, the collector read no further" % SOURCE,
     hashlib.sha256(b"x" * 10).hexdigest(), 10),
    (dict(link=Link(fail=rest.ResponseTooLarge(5)), max_response_bytes=5),
     "POST %s answered with more than 5 bytes, the collector read no further" % SOURCE, EMPTY, 0),
    (dict(link=Link(fail=OSError("reset"))), "POST %s failed (OSError)" % SOURCE, EMPTY, 0),
    (dict(link=Link(answer=200)), "the rest channel must answer with status and body, got int", EMPTY, 0),
    (dict(link=Link(answer=(200, "text"))), "the rest channel must answer with bytes, got str", EMPTY, 0),
    (dict(link=Link(seen="cd" * 32)),
     "certificate of %s does not match the pinned fingerprint (expected %s, got %s)" % (SOURCE, PIN, "cd" * 32),
     EMPTY, 0),
])
def test_answer_refusals_carry_a_failed_event(named, message, digest, size):
    link = named.pop("link")
    error = refusal(opener=lambda *a: link, **named)
    assert str(error) == message
    assert error.events == (error.event,)
    assert error.event == Event("fw1", "fortios-rest", REQUEST, digest, size,
                                "2026-12-15T12:00:00Z", "2026-12-15T12:00:01Z", "failed")
    assert link.shut == 1


def test_open_failure_has_a_failed_event():
    def opener(*arguments):
        raise OSError("no route")
    error = refusal(opener=opener)
    assert str(error) == "cannot open %s: no route" % SOURCE
    assert error.event.outcome == "failed" and error.event.response_sha256 == EMPTY


def test_unreadable_certificate_has_a_failed_event():
    class Broken(Link):
        def fingerprint(self):
            raise ValueError("secret detail")
    link = Broken()
    error = refusal(opener=lambda *a: link)
    assert str(error) == "cannot read the certificate of %s (ValueError)" % SOURCE
    assert link.shut == 1


@pytest.mark.parametrize("named,message", [
    (dict(tls_fingerprint="abc"),
     "tls_fingerprint must be the sha256 certificate fingerprint of the device, 64 hexadecimal characters,"
     " or None, got str"),
    (dict(timeout=True), "timeout must be a positive number of seconds, got bool"),
    (dict(timeout=0), "timeout must be a positive number of seconds, got int"),
    (dict(max_response_bytes=0), "max_response_bytes must be a positive whole number of bytes, got int"),
    (dict(now=5), "now must be a callable returning an aware datetime, got 5"),
])
def test_argument_refusals(named, message):
    with pytest.raises(CollectError) as caught:
        collect(**named)
    assert str(caught.value) == message and caught.value.events == ()


def test_clock_checks():
    assert rest.moment(lambda: datetime(2026, 12, 15, 14, 0, 0, tzinfo=timezone(timedelta(hours=2)))) == (
        "2026-12-15T12:00:00Z")
    for value, message in ((datetime(2026, 12, 15), "clock must return a timezone aware datetime, got %r"),
                           ("now", "clock must return a datetime, got %r")):
        with pytest.raises(CollectError) as caught:
            rest.moment(lambda: value)
        assert str(caught.value) == message % (value,)
    assert rest.clock(ticks) is ticks
    assert rest.clock(None)().tzinfo is not None


def test_device_credential_and_address_refusals():
    with pytest.raises(CollectError, match=r"^device must be a non-empty string, got str$"):
        collect_rest.collect_fortios_rest(" ", "fw", Credential(), "p", host=HOST)
    with pytest.raises(CollectError, match=r"^credential must be a credential store handle with use\(\), got str$"):
        collect_rest.collect_fortios_rest("d", "fw", "secret", "p", host=HOST)
    with pytest.raises(CollectError, match=r"^host must not carry credentials, name a credential store record$"):
        collect_rest.collect_fortios_rest("d", "u@fw", Credential(), "p", host=HOST)


@pytest.mark.parametrize("address,expected", [
    ("fw.example", ("fw.example", 443, "https://fw.example")),
    (" HTTPS://fw.example:8443/ ", ("fw.example", 8443, "https://fw.example:8443")),
    ("192.0.2.1:65535", ("192.0.2.1", 65535, "https://192.0.2.1:65535")),
])
def test_rest_target_parses(address, expected):
    assert rest.rest_target(address) == expected


@pytest.mark.parametrize("address,message", [
    ("", "host must be a non-empty string"),
    ("   ", "host must be a non-empty string"),
    ("http://fw", "host must be reached over https"),
    ("https://fw/path", "host must be a bare host or host:port"),
    ("fw:0", "host port must be a number between 1 and 65535"),
    ("fw:65536", "host port must be a number between 1 and 65535"),
    ("fw:٣", "host port must be a number between 1 and 65535"),
    ("fw:http", "host port must be a number between 1 and 65535"),
    (":443", "host must be a bare host or host:port"),
    ("fw\x00", "host must not contain a null byte at offset 2"),
    (7, "host must be a non-empty string"),
])
def test_rest_target_refusals(address, message):
    with pytest.raises(CollectError) as caught:
        rest.rest_target(address)
    assert str(caught.value) == message


def test_fingerprint_is_normalised_to_lower_case():
    assert rest.checked_tls_fingerprint("AB" * 32) == PIN
    assert rest.checked_tls_fingerprint(None) is None


def test_verified_accepts_a_matching_pin_and_ignores_none():
    rest.verified(Link(), PIN, SOURCE, lambda: None)
    rest.verified(Link(seen="zz"), None, SOURCE, lambda: None)
    for seen in (None, 5):
        link = SimpleNamespace(fingerprint=lambda seen=seen: seen)
        with pytest.raises(CollectError) as caught:
            rest.verified(link, PIN, SOURCE, lambda: "event")
        assert caught.value.event == "event"
        assert str(caught.value).startswith("certificate of %s does not match the pinned fingerprint" % SOURCE)


# Bounded transport over a loopback server (the connection class does not depend on TLS).

class Server:
    def __init__(self, handler):
        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.port = self.http.server_address[1]

    def link(self, timeout=5):
        return rest.RestConnection(http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout), timeout)

    def stop(self):
        self.http.shutdown()
        self.http.server_close()


def serve(raw):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *arguments):
            pass

        def do_POST(self):
            self.wfile.write(raw)
            self.wfile.flush()
    server = Server(Handler)
    return server


def ask(raw, **named):
    server = serve(raw)
    link = server.link(named.pop("timeout", 5))
    try:
        return link.request("POST", "/x", {}, **named)
    finally:
        link.close()
        server.stop()


def test_length_framed_body_is_read():
    assert ask(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello") == (200, b"hello")


def test_chunked_body_is_read():
    raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;ext=1\r\nde\r\n0\r\n\r\n"
    assert ask(raw) == (200, b"abcde")


def test_merged_content_length_values_are_read_exactly():
    assert ask(b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello") == (200, b"hello")


def test_other_status_returns_an_empty_body():
    assert ask(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nnope") == (403, b"")


@pytest.mark.parametrize("head", [
    b"Content-Length: 5\r\nTransfer-Encoding: chunked",
    b"Content-Length: 5\r\nContent-Length: 6",
    b"Content-Length: 5x",
])
def test_ambiguous_framing_is_refused(head):
    with pytest.raises(http.client.HTTPException):
        ask(b"HTTP/1.1 200 OK\r\n" + head + b"\r\n\r\nhello")


def test_bad_chunk_size_is_refused():
    raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n0\r\n\r\n"
    with pytest.raises(http.client.IncompleteRead):
        ask(raw)


def test_short_body_is_incomplete():
    with pytest.raises(http.client.IncompleteRead):
        ask(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhello")


def test_oversize_body_is_refused():
    with pytest.raises(rest.ResponseTooLarge):
        ask(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n12345678", max_bytes=5)


def test_silent_peer_hits_the_total_deadline():
    class Silent(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            threading.Event().wait(2)
    server = Server(Silent)
    link = server.link(timeout=0.3)
    try:
        with pytest.raises(TimeoutError, match="^the device did not finish the answer within the timeout$"):
            link.request("POST", "/x", {})
    finally:
        link.close()
        server.stop()


def slow_answer(pieces, gap):
    """A server that sends a 200 answer of ``pieces`` bytes, one byte every ``gap`` seconds."""
    class Slow(http.server.BaseHTTPRequestHandler):
        def log_message(self, *arguments):
            pass

        def do_POST(self):
            try:
                self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % pieces)
                self.wfile.flush()
                for _ in range(pieces):
                    threading.Event().wait(gap)
                    self.wfile.write(b"x")
                    self.wfile.flush()
            except OSError:
                pass
    return Server(Slow)


def test_a_slow_answer_is_cut_by_the_total_deadline_though_every_part_arrives_within_the_limit():
    # Each part comes 0.2 s after the previous one, the whole answer takes 1 s: the 0.7 s limit is a limit of
    # the whole answer, not of one receive, so the time left is recomputed before every receive.
    server = slow_answer(5, 0.2)
    link = server.link(timeout=5)
    try:
        assert link.request("POST", "/x", {}) == (200, b"xxxxx")
    finally:
        link.close()
        server.stop()
    server = slow_answer(5, 0.2)
    link = server.link(timeout=0.7)
    try:
        with pytest.raises(TimeoutError, match="^the device did not finish the answer within the timeout$"):
            link.request("POST", "/x", {})
    finally:
        link.close()
        server.stop()


def test_the_chunk_size_check_is_one_function_shared_with_the_wifi_read():
    from netops_core.plugins.ft.read import wifi_rest
    assert wifi_rest.read_chunk_size is rest.read_chunk_size


def test_closed_ignores_missing_and_failing_close():
    rest.closed(object())
    rest.closed(SimpleNamespace(close=lambda: 1 / 0))


@contextmanager
def tls_replies(tmp_path, *replies):
    """Serve synthetic HTTP/1.1 wire bytes, recording which TLS connection carried each request."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test.invalid")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    pem = tmp_path / "server.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    peers = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            reply = replies[len(peers)]
            peers.append(self.client_address)
            self.close_connection = b"Connection: close" in reply
            self.wfile.write(reply)

        do_POST = do_GET

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            yield server.server_port, cert.fingerprint(hashes.SHA256()).hex(), peers
        finally:
            server.shutdown()
            thread.join()


def conflicting_reply(status, body, reverse):
    sizes = (len(body), len(body) + 1)
    lengths = sizes[::-1] if reverse else sizes
    return (b"HTTP/1.1 %d Response\r\n" % status + b"Content-Length: %d\r\nContent-Length: %d\r\n" % lengths
            + b"Set-Cookie: authid=invalid\r\n\r\n" + body + b" ")


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("status", [200, 403])
def test_tls_framing_conflict_fails_collection(tmp_path, reverse, status):
    with tls_replies(tmp_path, conflicting_reply(status, CONFIG.encode(), reverse)) as (port, pin, peers):
        address = "127.0.0.1:%d" % port
        with pytest.raises(CollectError) as caught:
            collect_rest.collect_fortios_rest("fw1", address, Credential(), "audit-readonly", pin, host=HOST)
        assert str(caught.value) == "POST https://%s failed (HTTPException)" % address
        event = caught.value.event
        assert (event.outcome, event.response_bytes, event.response_sha256) == ("failed", 0, EMPTY)
        assert len(peers) == 1


@pytest.mark.parametrize("status", [401, 403, 404])
def test_tls_framing_valid_status_keeps_failed_event(tmp_path, status):
    reply = b"HTTP/1.1 %d Denied\r\nContent-Length: 4\r\n\r\nnope" % status
    with tls_replies(tmp_path, reply) as (port, pin, peers):
        address = "127.0.0.1:%d" % port
        with pytest.raises(CollectError) as caught:
            collect_rest.collect_fortios_rest("fw1", address, Credential(), "audit-readonly", pin, host=HOST)
        assert str(caught.value) == "POST https://%s returned http status %d" % (address, status)
        event = caught.value.event
        assert (event.outcome, event.response_bytes, event.response_sha256) == ("failed", 0, EMPTY)


@pytest.mark.parametrize("reply,expected", [
    (b"HTTP/1.1 403 Denied\r\nContent-Length: 8192\r\n\r\n" + b"x" * 8192, (403, b"")),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok", (200, b"ok")),
    (conflicting_reply(403, b"no", False), None),
], ids=["unread-tail", "connection-close", "conflict"])
def test_tls_framing_never_reuses_or_reconnects(tmp_path, reply, expected):
    with tls_replies(tmp_path, reply, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n") as (port, pin, peers):
        link = rest.open_connection("127.0.0.1", port, 5, True)
        try:
            rest.verified(link, pin, SOURCE, lambda: None)
            if expected is None:
                with pytest.raises(http.client.HTTPException, match="conflicting"):
                    link.request("GET", "/", {})
            else:
                assert link.request("GET", "/", {}) == expected
            with pytest.raises(http.client.CannotSendRequest):
                link.request("GET", "/next", {})
            assert len(peers) == 1
            assert link.fingerprint() is None
        finally:
            link.close()
