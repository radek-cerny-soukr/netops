"""Gateway resilience: connection limits and deadlines, slot quotas with immediate 503, truthful CA monitor,
401 and TLS details, generic JSON-RPC transport errors (audit findings F-01, F-02, F-05, F-13, F-16)."""
import asyncio
import errno
import io
import ipaddress
import json
import os
import resource
import ssl
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack, contextmanager
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastmcp import FastMCP

from netops import certificates, gateway, init
from netops.audit import Audit
from netops.files import MAX_MESSAGE, write_private
from state_key_support import gateway_record, install
from test_admission_uvicorn import TOKEN, TOKEN_RECORD, capacity_available, certificate

READ_TOKEN = "synthetic-read-token-for-test-only-1234567890"
READ_RECORD = gateway_record(READ_TOKEN, "token-read")
CANARY = "SYNTHETIC-BATCH-INPUT-CANARY"
NAME = "mcp.example.invalid"


def records(audit):
    return [json.loads(line) for path in audit._files() for line in path.read_bytes().splitlines()]


@contextmanager
def descriptors_exhausted():
    """Real EMFILE: lower the soft descriptor limit and open descriptors until the next open fails."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    opened = []
    resource.setrlimit(resource.RLIMIT_NOFILE, (len(os.listdir("/proc/self/fd")) + 16, hard))
    try:
        while True:
            try:
                opened.append(os.open(os.devnull, os.O_RDONLY))
            except OSError as error:
                if error.errno != errno.EMFILE:
                    raise
                break
        yield
    finally:
        for descriptor in opened:
            os.close(descriptor)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


class Served(unittest.IsolatedAsyncioTestCase):
    """The gateway's own uvicorn configuration, server class and listening socket around an AuditBoundary."""
    trusted = None

    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        cert_path, key_path = certificate(self.directory.name)
        async def app(scope, receive, send):
            if scope["type"] == "lifespan":
                return
            await receive()
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json"), (b"content-length", b"2")]})
            await send({"type": "http.response.body", "body": b"{}"})
        self.audit = Audit(Path(self.directory.name) / "audit", {"mode": "local"})
        self.boundary = gateway.AuditBoundary(app, self.audit)
        self.boundary.token = lambda: TOKEN_RECORD
        if self.trusted is None:
            self.listener = gateway.gateway_listener("0.0.0.0", 0)
        else:
            self.listener = gateway.gateway_listener("0.0.0.0", 0, trusted=self.trusted)
        self.port = self.listener.getsockname()[1]
        config = gateway.gateway_config(self.boundary, cert_path, key_path, lifespan="off", log_level="critical")
        self.server = gateway.GatewayServer(config)
        self.serving = asyncio.create_task(self.server.serve(sockets=[self.listener]))
        while not self.server.started:
            if self.serving.done():
                self.serving.result()
            await asyncio.sleep(0.01)
        self.context = ssl.create_default_context(cafile=str(cert_path))
        self.writers = []

    async def asyncTearDown(self):
        for writer in self.writers:
            writer.close()
        self.server.should_exit = True
        await asyncio.wait_for(self.serving, 10)
        self.directory.cleanup()

    async def connect(self, source="127.0.0.1", context=None, tls=True):
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", self.port, ssl=(context or self.context) if tls else None,
            server_hostname="localhost" if tls else None, local_addr=(source, 0))
        self.writers.append(writer)
        return reader, writer

    def head(self, path="/health", token=TOKEN):
        lines = ["GET %s HTTP/1.1" % path, "Host: localhost"]
        if token is not None:
            lines.append("Authorization: Bearer " + token)
        return ("\r\n".join(lines) + "\r\n\r\n").encode()

    async def response(self, reader, seconds=5):
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), seconds)
        lines = head.decode("latin-1").split("\r\n")
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers.setdefault(name.strip().lower(), []).append(value.strip())
        length = int(headers.get("content-length", ["0"])[0])
        body = await asyncio.wait_for(reader.readexactly(length), seconds)
        return int(lines[0].split()[1]), headers, body

    async def closed_within(self, reader, seconds):
        """Seconds until the server closed the connection, or None while it stays open."""
        started = time.monotonic()
        try:
            data = await asyncio.wait_for(reader.read(), seconds)
        except TimeoutError:
            return None
        except (ConnectionError, ssl.SSLError):
            return time.monotonic() - started
        self.assertEqual(data, b"", "the server answered instead of closing")
        return time.monotonic() - started


class ConnectionDeadlines(Served):
    async def test_a_partial_request_head_is_closed_at_the_head_deadline(self):
        with patch.object(gateway, "REQUEST_HEAD_SECONDS", 0.5):
            reader, writer = await self.connect()
            writer.write(b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " + TOKEN.encode() + b"\r\n")
            await writer.drain()
            elapsed = await self.closed_within(reader, 5)
        self.assertIsNotNone(elapsed, "a connection with an incomplete request head stayed open")
        self.assertGreaterEqual(elapsed, 0.3)
        self.assertEqual(records(self.audit), [], "an incomplete request head reached the audit")

    async def test_a_silent_connection_after_tls_is_closed_at_the_head_deadline(self):
        with patch.object(gateway, "REQUEST_HEAD_SECONDS", 0.5):
            reader, _ = await self.connect()
            self.assertIsNotNone(await self.closed_within(reader, 5), "a silent TLS connection stayed open")

    async def test_a_silent_tcp_connection_is_closed_at_the_tls_handshake_deadline(self):
        await self.asyncTearDown()
        with patch.object(gateway, "TLS_HANDSHAKE_SECONDS", 0.5):
            await self.asyncSetUp()
        reader, _ = await self.connect(tls=False)
        self.assertIsNotNone(await self.closed_within(reader, 5), "a connection without a TLS handshake stayed open")

    async def test_a_complete_request_is_served_and_a_partial_next_head_is_closed(self):
        with patch.object(gateway, "REQUEST_HEAD_SECONDS", 0.5):
            reader, writer = await self.connect()
            await asyncio.sleep(0.3)
            writer.write(self.head())
            await writer.drain()
            status, headers, body = await self.response(reader)
            self.assertEqual((status, json.loads(body)["status"]), (200, "ready"))
            self.assertNotIn("server", headers, "uvicorn still announces itself in a Server header")
            writer.write(b"GET /health HTTP/1.1\r\nHost: local")
            await writer.drain()
            self.assertIsNotNone(await self.closed_within(reader, 5), "a partial second request head stayed open")

    async def test_unauthenticated_requests_get_401_with_bearer_challenge_and_no_server_header(self):
        for path, token in (("/health", None), ("/mcp", "synthetic-wrong-token-0000000000000000"), ("/healthz", None)):
            with self.subTest(path=path):
                reader, writer = await self.connect()
                writer.write(self.head(path, token))
                await writer.drain()
                status, headers, body = await self.response(reader)
                self.assertEqual(status, 401)
                self.assertEqual(headers.get("www-authenticate"), ["Bearer"])
                self.assertNotIn("server", headers)
                self.assertEqual(json.loads(body), {"error": "authentication_required"})


class GatewayStartup(unittest.IsolatedAsyncioTestCase):
    async def test_lifespan_can_open_an_unrelated_plain_listener(self):
        errors = []

        async def app(scope, receive, send):
            await receive()
            try:
                server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
            except ValueError as error:
                # Finish the lifespan protocol so uvicorn does not exit the test process.
                errors.append(str(error))
            else:
                server.close()
                await server.wait_closed()
            await send({"type": "lifespan.startup.complete"})
            await receive()
            await send({"type": "lifespan.shutdown.complete"})

        with tempfile.TemporaryDirectory() as directory, gateway.gateway_listener("127.0.0.1", 0) as listener:
            cert, key = certificate(directory)
            config = gateway.gateway_config(app, cert, key, lifespan="on", log_level="critical")
            server = gateway.GatewayServer(config)
            task = asyncio.create_task(server.serve(sockets=[listener]))
            try:
                async with asyncio.timeout(5):
                    while not server.started and not task.done():
                        await asyncio.sleep(0.01)
                    self.assertTrue(server.started)
                    self.assertEqual(errors, [])
                    _, writer = await asyncio.open_connection("127.0.0.1", listener.getsockname()[1],
                                                              ssl=ssl.create_default_context(cafile=str(cert)),
                                                              server_hostname="localhost")
                    writer.close()
                    await writer.wait_closed()
            finally:
                server.should_exit = True
                await task


class AdmissionAndHealth(Served):
    async def request(self, head):
        reader, writer = await self.connect()
        writer.write(head)
        await writer.drain()
        return await self.response(reader)

    async def test_large_lane_timeout_is_audited_without_reading_or_releasing_the_holder(self):
        head = self.head("/mcp")[:-2] + b"Content-Length: 70000\r\n\r\n"
        holder, writer = await self.connect()
        writer.write(head)
        await writer.drain()
        async with asyncio.timeout(2):
            while not self.boundary.large_requests.locked():
                await asyncio.sleep(0.01)
        with patch.object(gateway, "LARGE_REQUEST_WAIT_SECONDS", 0.3, create=True):
            started = time.monotonic()
            status, headers, body = await self.request(head)
            self.assertGreaterEqual(time.monotonic() - started, 0.25)
        self.assertEqual((status, json.loads(body)["error"]), (503, "server_busy"))
        self.assertEqual(headers["retry-after"], [str(gateway.BUSY_RETRY_SECONDS)])
        self.assertTrue(self.boundary.no_waiters.is_set())
        self.assertTrue(self.boundary.large_requests.locked())
        self.assertEqual([row["payload"] for row in records(self.audit)],
                         [{"reason": "server_busy", "phase": "admission", "body_read": False,
                           "received_bytes": 0, "operation_executed": False}])
        writer.write(b"{}" + b" " * 69998)
        await writer.drain()
        self.assertEqual((await self.response(holder))[0], 200)
        self.assertEqual((await self.request(head + b"{}" + b" " * 69998))[0], 200)

    async def test_malformed_eviction_journal_keeps_health_available(self):
        journal = self.audit.directory / "segment-evictions.json"
        for state in ({"count": 0, "events": []}, {"count": None, "events": [], "pending": []},
                      {"count": 1, "events": [{}], "pending": []}):
            with self.subTest(state=state):
                write_private(journal, json.dumps(state).encode(), os.geteuid(), replace=True)
                status, _, body = await self.request(self.head("/healthz"))
                self.assertEqual(status, 503)
                result = json.loads(body)
                self.assertEqual((result["status"], result["audit"]["writable"]), ("failed", False))
        journal.unlink()
        self.assertEqual((await self.request(self.head("/healthz")))[0], 200)

    async def test_read_writes_do_not_clear_a_protected_failure(self):
        self.audit.settings["mode"] = "syslog"
        self.boundary.read_token = lambda: READ_RECORD
        queued = self.audit.directory / ("1000-" + "0" * 32 + ".queue")
        with queued.open("wb") as stream:
            stream.truncate(self.audit.budget)
        self.assertEqual((await self.request(self.head()))[0], 503)
        queued.unlink()
        self.assertEqual((await self.request(self.head("/mcp", token=READ_TOKEN)))[0], 200)
        status, _, body = await self.request(self.head("/healthz"))
        self.assertEqual((status, json.loads(body)["audit"]["writable"]), (503, False))
        # Recording the failed diagnostic is itself a successful protected write.
        self.assertEqual((await self.request(self.head("/healthz")))[0], 200)

    async def test_role_poll_error_degrades_health(self):
        class Child:
            def poll(self):
                raise OSError(errno.EIO, "temporary")

        self.boundary.roles["helper"] = Child()
        status, _, body = await self.request(self.head("/healthz"))
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual((result["status"], result["roles"]["helper"]), ("degraded", "unavailable"))

    async def test_protected_writes_do_not_hide_a_read_queue_failure(self):
        self.audit.settings["mode"] = "syslog"
        self.boundary.read_token = lambda: READ_RECORD
        queued = self.audit.directory / ("1000-" + "0" * 32 + "-read.queue")
        with queued.open("wb") as stream:
            stream.truncate(self.audit.budget // 2)
        read = self.head("/mcp", token=READ_TOKEN)
        self.assertEqual((await self.request(read))[0], 503)
        self.assertEqual((await self.request(self.head()))[0], 200)
        for _ in range(2):
            status, _, body = await self.request(self.head("/healthz"))
            self.assertEqual((status, json.loads(body)["audit"]["writable"]), (503, False))
        queued.unlink()
        self.assertEqual((await self.request(read))[0], 200)
        self.assertEqual((await self.request(self.head("/healthz")))[0], 200)


class ConnectionProbes(Served):
    async def open_idle(self, source, count):
        connections = []
        for _ in range(count):
            reader, writer = await self.connect(source)
            connections.append((reader, writer))
        return connections

    async def refused(self, source):
        try:
            reader, writer = await asyncio.wait_for(self.connect(source), 5)
        except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError, OSError):
            return True
        writer.write(self.head())
        try:
            await writer.drain()
            status, _, _ = await self.response(reader, 2)
        except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError, TimeoutError, OSError):
            return True
        return status is None

    async def served(self, source):
        reader, writer = await self.connect(source)
        writer.write(self.head())
        await writer.drain()
        status, _, _ = await self.response(reader)
        writer.close()
        return status == 200


class ConnectionLimits(ConnectionProbes):
    async def test_one_client_address_is_limited_before_tls_and_other_clients_are_served(self):
        log = io.StringIO()
        with patch.object(gateway, "MAX_CLIENT_CONNECTIONS", 3), patch.object(gateway, "MAX_CONNECTIONS", 10), \
                patch.object(gateway, "RESERVED_CONNECTIONS", 2, create=True), patch("sys.stderr", log):
            held = await self.open_idle("127.0.0.1", 3)
            self.assertTrue(await self.refused("127.0.0.1"), "a fourth connection of one client was accepted")
            self.assertTrue(await self.served("127.0.0.2"), "another client was refused while one client was at its limit")
            held[0][1].close()
            await held[0][1].wait_closed()
            for _ in range(100):
                if self.listener.open_by_client.get("127.0.0.1", 0) < 3:
                    break
                await asyncio.sleep(0.02)
            self.assertTrue(await self.served("127.0.0.1"), "a closed connection did not return its place")
        report = log.getvalue()
        self.assertIn("netops: connection limit reached", report)
        self.assertIn("127.0.0.1", report)
        self.assertEqual(report.count("netops: connection limit reached"), 1, "refusals are not reported in a limited way")

    async def test_the_total_limit_counts_every_client(self):
        # Without a reserved part; ReservedConnections covers the split between trusted and other addresses.
        with patch.object(gateway, "MAX_CLIENT_CONNECTIONS", 3), patch.object(gateway, "MAX_CONNECTIONS", 4), \
                patch.object(gateway, "RESERVED_CONNECTIONS", 0, create=True), patch("sys.stderr", io.StringIO()):
            await self.open_idle("127.0.0.1", 3)
            await self.open_idle("127.0.0.2", 1)
            self.assertTrue(await self.refused("127.0.0.3"), "a connection over the total limit was accepted")
        self.assertEqual(self.listener.open_total, 4)

    async def test_connections_closed_by_the_deadlines_return_their_places(self):
        with patch.object(gateway, "MAX_CLIENT_CONNECTIONS", 2), patch.object(gateway, "REQUEST_HEAD_SECONDS", 0.3), \
                patch("sys.stderr", io.StringIO()):
            held = await self.open_idle("127.0.0.1", 2)
            for reader, _ in held:
                self.assertIsNotNone(await self.closed_within(reader, 5))
            for _ in range(100):
                if not self.listener.open_by_client:
                    break
                await asyncio.sleep(0.02)
            self.assertEqual((self.listener.open_total, self.listener.open_by_client), (0, {}))
            self.assertTrue(await self.served("127.0.0.1"))


class ReservedConnections(ConnectionProbes):
    """Connections reserved for trusted sources (audit finding F-01): a flood from many other addresses fills only the
    shared part of the connection limit; the owner on a trusted address still completes TLS and a request."""
    OWNER = "127.0.0.200"
    trusted = (ipaddress.ip_network(OWNER + "/32"),)

    async def flood(self, sources, count):
        """Plain TCP connections, counted by the gateway at accept before any TLS, like the F-01 attack."""
        connections = []
        for source in sources:
            for _ in range(count):
                connections.append(await self.connect(source, tls=False))
        return connections

    async def still_open(self, connections):
        async def open_(reader):
            try:
                await asyncio.wait_for(reader.read(1), 1)
            except TimeoutError:
                return True
            except (ConnectionError, OSError):
                return False
            return False
        return sum(await asyncio.gather(*(open_(reader) for reader, _ in connections)))

    async def test_a_flood_from_five_addresses_leaves_the_reserved_connections_to_the_trusted_owner(self):
        shared = gateway.MAX_CONNECTIONS - gateway.RESERVED_CONNECTIONS
        self.assertGreater(gateway.RESERVED_CONNECTIONS, 0)
        self.assertLessEqual(gateway.RESERVED_CONNECTIONS, gateway.MAX_CONNECTIONS // 8)
        sources = ["127.0.0.%d" % number for number in range(11, 16)]
        per_source = shared // len(sources) + 1
        self.assertLessEqual(per_source, gateway.MAX_CLIENT_CONNECTIONS)
        log = io.StringIO()
        with patch("sys.stderr", log):
            attack = await self.flood(sources, per_source)
            self.assertEqual(await self.still_open(attack), shared,
                             "the flood did not fill exactly the shared part of the connection limit")
            self.assertTrue(await self.refused("127.0.0.16"), "an untrusted address got a connection over the shared part")
            owner = await self.open_idle(self.OWNER, gateway.RESERVED_CONNECTIONS - 1)
            self.assertTrue(await self.served(self.OWNER), "the trusted owner was refused during the flood")
            self.assertTrue(await self.refused(self.OWNER), "a connection over the total limit was accepted")
            for _, writer in owner:
                writer.close()
            for _ in range(200):
                if await self.served_or_refused(self.OWNER):
                    break
                await asyncio.sleep(0.02)
            else:
                self.fail("the trusted owner's closed connections did not return their places")
            self.assertTrue(await self.refused("127.0.0.16"), "the owner's closed connections went to the shared part")
            for _, writer in attack:
                writer.close()
            for _ in range(200):
                if await self.served_or_refused("127.0.0.16"):
                    break
                await asyncio.sleep(0.02)
            else:
                self.fail("the connections of the ended flood did not return their places")
            self.assertTrue(await self.served(sources[0]), "a flood address stayed blocked after the flood")
        report = log.getvalue()
        self.assertIn("netops: connection limit reached", report)
        self.assertIn("%d reserved for trusted sources" % gateway.RESERVED_CONNECTIONS, report)

    async def served_or_refused(self, source):
        try:
            return await self.served(source)
        except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError, TimeoutError, OSError):
            return False

    async def test_trusted_sources_may_also_use_the_shared_part(self):
        with patch.object(gateway, "MAX_CONNECTIONS", 6), patch.object(gateway, "RESERVED_CONNECTIONS", 2), \
                patch.object(gateway, "MAX_CLIENT_CONNECTIONS", 4), patch("sys.stderr", io.StringIO()):
            await self.open_idle(self.OWNER, 4)
            await self.open_idle("127.0.0.11", 2)
            self.assertTrue(await self.refused("127.0.0.11"), "trusted connections in the shared part were not counted")
            self.assertTrue(await self.refused(self.OWNER), "a connection over the total limit was accepted")

    async def test_an_untrusted_address_keeps_its_own_limit(self):
        with patch.object(gateway, "MAX_CLIENT_CONNECTIONS", 3), patch("sys.stderr", io.StringIO()):
            await self.open_idle("127.0.0.11", 3)
            self.assertTrue(await self.refused("127.0.0.11"))
            self.assertTrue(await self.served("127.0.0.12"))


class TrustedSourcesSetting(unittest.TestCase):
    LOOPBACK = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))

    def test_loopback_is_trusted_by_default(self):
        with patch.dict(os.environ, {"NETOPS_TRUSTED_SOURCES": "", "NETOPS_BIND_IP": "127.0.0.1"}):
            self.assertEqual(init.trusted_sources(), self.LOOPBACK)
        environment = {key: value for key, value in os.environ.items()
                       if key not in ("NETOPS_TRUSTED_SOURCES", "NETOPS_BIND_IP")}
        with patch.dict(os.environ, environment, clear=True):
            self.assertEqual(init.trusted_sources(), self.LOOPBACK)

    def test_the_bind_address_is_trusted_for_clients_on_the_docker_host(self):
        for bind, expected in (("192.0.2.5", ("192.0.2.5/32",)), ("2001:db8::5", ("2001:db8::5/128",)),
                               ("0.0.0.0", ()), ("not-an-address", ()), ("198.51.100.7", ())):
            with self.subTest(bind=bind), patch.dict(os.environ, {"NETOPS_BIND_IP": bind}):
                self.assertEqual(init.trusted_sources("198.51.100.0/24"),
                                 (ipaddress.ip_network("198.51.100.0/24"),) + self.LOOPBACK
                                 + tuple(ipaddress.ip_network(item) for item in expected))

    def test_addresses_and_networks_are_parsed(self):
        with patch.dict(os.environ, {"NETOPS_BIND_IP": "127.0.0.1"}):
            self.assertEqual(init.trusted_sources(" 192.0.2.10, 198.51.100.0/24 ,2001:db8::/64,,"),
                             (ipaddress.ip_network("192.0.2.10/32"), ipaddress.ip_network("198.51.100.0/24"),
                              ipaddress.ip_network("2001:db8::/64")) + self.LOOPBACK)

    def test_invalid_items_are_refused_with_the_format(self):
        for value in ("192.0.2.1/24", "192.0.2.0/33", "host.example.invalid", "192.0.2.10 198.51.100.1", "300.1.1.1"):
            with self.subTest(value=value), self.assertRaises(ValueError) as caught:
                init.trusted_sources(value)
            self.assertIn("NETOPS_TRUSTED_SOURCES must list IP addresses or networks", str(caught.exception))

    def test_init_refuses_an_invalid_setting_before_any_state_is_prepared(self):
        from netops import cli
        calls = []
        def prepare():
            calls.append(True)
            raise ValueError("SYNTHETIC-PREPARE-REACHED")
        environment = {"NETOPS_BIND_IP": "127.0.0.1", "NETOPS_PORT": "8443", "NETOPS_SERVER_NAME": NAME,
                       "NETOPS_TRUSTED_SOURCES": "192.0.2.1/24"}
        with tempfile.TemporaryDirectory() as raw, patch.dict(os.environ, environment), \
                patch.object(init, "STATE", Path(raw)), patch.object(init.os, "geteuid", return_value=0), \
                patch.object(init, "prepare", prepare), \
                patch.object(sys, "argv", ["netops", "init", "--audit", "local", "--accept-local-audit"]), \
                patch("sys.stdout", io.StringIO()), patch("sys.stderr", io.StringIO()) as errors:
            self.assertEqual(cli.main(), 2)
            self.assertEqual(list(Path(raw).iterdir()), [])
        self.assertEqual(calls, [])
        self.assertIn("NETOPS_TRUSTED_SOURCES must list IP addresses or networks", errors.getvalue())


class TLS12Ciphers(Served):
    def client(self, ciphers):
        context = ssl.create_default_context(cafile=self.context_cafile)
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("@SECLEVEL=0:" + ciphers)
        return context

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.context_cafile = str(Path(self.directory.name) / "cert.pem")

    async def test_tls12_offers_only_aead_ciphers(self):
        for cipher in ("ECDHE-ECDSA-AES128-SHA256", "ECDHE-ECDSA-AES256-SHA384", "ECDHE-ECDSA-AES128-SHA",
                       "ECDHE-ECDSA-AES256-SHA"):
            with self.subTest(cipher=cipher):
                with self.assertRaises((ssl.SSLError, ConnectionError)):
                    await self.connect(context=self.client(cipher))
        for cipher in ("ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305"):
            with self.subTest(cipher=cipher):
                reader, writer = await self.connect(context=self.client(cipher))
                self.assertEqual(writer.get_extra_info("cipher")[0], cipher)
                writer.write(self.head())
                await writer.drain()
                self.assertEqual((await self.response(reader))[0], 200)

    async def test_tls13_is_unchanged(self):
        reader, writer = await self.connect()
        self.assertEqual(writer.get_extra_info("ssl_object").version(), "TLSv1.3")
        writer.write(self.head())
        await writer.drain()
        self.assertEqual((await self.response(reader))[0], 200)


class Call:
    """One ASGI request into the boundary; its body can stall after an optional first part."""

    def __init__(self, boundary, scope, parts):
        self.read = asyncio.Event()
        self.status = None
        self.headers = {}
        self.body = b""
        self.parts = list(parts)
        self.stall = asyncio.get_running_loop().create_future()
        self.done = asyncio.Event()
        self.task = asyncio.create_task(boundary(scope, self.receive, self.send))

    async def receive(self):
        self.read.set()
        if self.parts:
            part = self.parts.pop(0)
            return {"type": "http.request", "body": part, "more_body": bool(self.parts) or part is not FINAL}
        if self.done.is_set():
            return {"type": "http.disconnect"}
        return await self.stall

    async def send(self, event):
        if event["type"] == "http.response.start":
            self.status = event["status"]
            for name, value in event.get("headers", []):
                self.headers.setdefault(name.decode("latin-1").lower(), []).append(value.decode("latin-1"))
        elif event["type"] == "http.response.body":
            self.body += event.get("body", b"")
            if not event.get("more_body", False):
                self.done.set()


FINAL = b'{"jsonrpc":"2.0","id":1,"method":"synthetic-call"}'


class SlotQuota(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.audit = Audit(self.directory.name, {"mode": "local"})
        async def app(scope, receive, send):
            await receive()
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b"{}"})
        self.boundary = gateway.AuditBoundary(app, self.audit)
        self.boundary.token = lambda: TOKEN_RECORD
        self.boundary.read_token = lambda: READ_RECORD
        self.calls = []

    async def asyncTearDown(self):
        for call in self.calls:
            if not call.task.done():
                call.task.cancel()
        await asyncio.gather(*(call.task for call in self.calls), return_exceptions=True)
        self.directory.cleanup()

    def start(self, token=TOKEN, length=200, parts=(), path="/mcp"):
        scope = {"type": "http", "scheme": "https", "method": "POST", "path": path, "http_version": "1.1",
                 "headers": [(b"authorization", ("Bearer " + token).encode()), (b"content-length", str(length).encode())]}
        call = Call(self.boundary, scope, parts)
        self.calls.append(call)
        return call

    async def entered(self, call, seconds=3):
        try:
            await asyncio.wait_for(asyncio.shield(call.read.wait()), seconds)
            return True
        except TimeoutError:
            return False

    async def finished(self, call, seconds=1):
        await asyncio.wait_for(asyncio.shield(call.task), seconds)
        return call.status

    def busy(self):
        return [r for r in records(self.audit) if r["direction"] == "rejection" and r["payload"].get("reason") == "server_busy"]

    async def test_the_read_token_holds_at_most_half_of_the_slots_and_the_owner_keeps_the_rest(self):
        readers = [self.start(READ_TOKEN) for _ in range(gateway.DELEGATED_REQUESTS)]
        for call in readers:
            self.assertTrue(await self.entered(call), "a read token request within its quota was not admitted")
        extra = self.start(READ_TOKEN)
        self.assertEqual(await self.finished(extra), 503, "a read token request over its quota waited instead of 503")
        self.assertFalse(extra.read.is_set(), "the refused request body was read")
        self.assertEqual(extra.headers.get("retry-after"), [str(gateway.BUSY_RETRY_SECONDS)])
        self.assertEqual(extra.headers.get("connection"), ["close"])
        self.assertEqual(json.loads(extra.body), {"error": "server_busy", "automatic_retry": True,
                                                  "operation_may_have_completed": False})
        owners = [self.start() for _ in range(gateway.MAX_CONCURRENT_REQUESTS - gateway.DELEGATED_REQUESTS)]
        for call in owners:
            self.assertTrue(await self.entered(call), "the owner was refused while read token requests held their quota")
        refused = self.busy()
        self.assertEqual(len(refused), 1)
        self.assertEqual(refused[0]["payload"], {"reason": "server_busy", "phase": "admission", "body_read": False,
                                                 "received_bytes": 0, "operation_executed": False})
        self.assertEqual((refused[0].get("caller_kind"), refused[0].get("authenticated")), ("read", True))
        self.assertNotIn(READ_TOKEN, json.dumps(records(self.audit)))

    async def test_a_full_quota_answers_503_at_once_for_the_owner_too(self):
        owners = [self.start() for _ in range(gateway.MAX_CONCURRENT_REQUESTS)]
        for call in owners:
            self.assertTrue(await self.entered(call))
        started = time.monotonic()
        extra = self.start()
        self.assertEqual(await self.finished(extra), 503)
        self.assertLess(time.monotonic() - started, 1)
        reader = self.start(READ_TOKEN)
        self.assertEqual(await self.finished(reader), 503)
        self.assertEqual(len(self.busy()), 2)
        self.assertEqual(self.boundary.waiting, 0)

    async def test_slots_return_after_the_requests_end(self):
        readers = [self.start(READ_TOKEN, parts=(FINAL,)) for _ in range(gateway.DELEGATED_REQUESTS)]
        for call in readers:
            await self.finished(call, 5)
        self.assertTrue(await capacity_available(self.boundary.slots, gateway.MAX_CONCURRENT_REQUESTS))
        self.assertTrue(await capacity_available(self.boundary.delegated_slots, gateway.DELEGATED_REQUESTS))
        self.assertEqual(await self.finished(self.start(READ_TOKEN, parts=(FINAL,)), 5), 200)

    async def test_a_read_token_large_body_does_not_block_the_owner_large_lane(self):
        holder = self.start(READ_TOKEN, length=70000)
        self.assertTrue(await self.entered(holder))
        owner = self.start(length=70000)
        self.assertTrue(await self.entered(owner), "an owner large request waited behind a read token large body")
        second = self.start(READ_TOKEN, length=70000)
        self.assertFalse(await self.entered(second, 0.3), "two read token large bodies were buffered at once")
        holder.task.cancel()
        await asyncio.gather(holder.task, return_exceptions=True)
        self.assertTrue(await self.entered(second))

    async def test_a_declared_body_over_the_message_limit_is_refused_before_admission(self):
        call = self.start(length=MAX_MESSAGE + 1)
        self.assertEqual(await self.finished(call), 413)
        self.assertFalse(call.read.is_set())
        self.assertEqual(json.loads(call.body), {"error": "message_size_limit"})
        self.assertEqual(call.headers.get("connection"), ["close"])
        self.assertTrue(await capacity_available(self.boundary.slots, gateway.MAX_CONCURRENT_REQUESTS))
        self.assertTrue(await capacity_available(self.boundary.large_requests, 1))
        rejected = [r for r in records(self.audit) if r["direction"] == "rejection"]
        self.assertEqual([r["payload"]["reason"] for r in rejected], ["message_size"])

    async def test_a_body_that_pauses_past_the_idle_deadline_is_refused_with_408(self):
        with patch.object(gateway, "BODY_IDLE_SECONDS", 0.3), patch.object(gateway, "BODY_RECEIVE_SECONDS", 30):
            started = time.monotonic()
            call = self.start(READ_TOKEN, parts=(b'{"jsonrpc":',))
            self.assertEqual(await self.finished(call, 5), 408)
        self.assertLess(time.monotonic() - started, 3)
        rejected = [r for r in records(self.audit) if r["direction"] == "rejection"]
        self.assertEqual(rejected[0]["payload"], {"reason": "body_timeout", "phase": "request_body", "complete_body": False,
                                                  "received_bytes": 11, "operation_executed": False})
        self.assertTrue(await capacity_available(self.boundary.delegated_slots, gateway.DELEGATED_REQUESTS))


class CertificateMonitor(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        install(self.enterContext(ExitStack()))
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        for patcher in (patch.object(certificates, "DIRECTORY", Path(self.directory.name)),
                        patch.object(certificates, "UIDS", {**certificates.UIDS, "gateway": os.geteuid()})):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_missing_ca_keeps_the_rotation_guidance(self):
        text, remaining = certificates.ca_notice()
        self.assertTrue(text.startswith("Instance CA is missing;"), text)
        self.assertIn("ca rotate", text)
        self.assertEqual(remaining, timedelta(0))

    def test_descriptor_exhaustion_is_not_reported_as_a_missing_ca(self):
        certificates.create_ca(NAME)
        with descriptors_exhausted():
            text, remaining = certificates.ca_notice()
        self.assertIsNone(remaining)
        self.assertIn("(EMFILE: ", text)
        self.assertIn("do not rotate the CA", text)
        self.assertNotIn("ca rotate", text)
        self.assertNotIn("missing", text)
        text, remaining = certificates.ca_notice()
        self.assertGreater(remaining, certificates.CA_WARNING)

    async def test_the_monitor_keeps_the_instance_through_descriptor_exhaustion_and_logs_it_once(self):
        certificates.create_ca(NAME)
        certificates.renew(NAME, force=True)
        server = SimpleNamespace(should_exit=False)
        log = io.StringIO()
        with patch.object(gateway, "MONITOR_SECONDS", 0.01, create=True), patch("sys.stderr", log):
            task = asyncio.create_task(gateway.monitor(server, SimpleNamespace(ssl=None), [], NAME))
            await asyncio.sleep(0.05)
            with descriptors_exhausted():
                await asyncio.sleep(0.2)
                self.assertFalse(server.should_exit, "the monitor stopped the instance on a temporary EMFILE")
            await asyncio.sleep(0.1)
            self.assertFalse(server.should_exit)
            server.should_exit = True
            await asyncio.wait_for(task, 5)
        lines = [line for line in log.getvalue().splitlines() if line]
        self.assertEqual(len(lines), 2, lines)
        self.assertIn("(EMFILE: ", lines[0])
        self.assertIn("failed checks in a row: 1)", lines[0])
        self.assertIn("succeeded again", lines[1])
        self.assertNotIn("ca rotate", log.getvalue())
        self.assertNotIn("instance is stopping", log.getvalue())

    async def test_role_poll_errors_are_reported_and_control_shutdown(self):
        class Child:
            def poll(self):
                raise next(errors)

        errors = iter([OSError(errno.EIO, "temporary"), RuntimeError("permanent")])
        server = SimpleNamespace(should_exit=False)
        log = io.StringIO()
        with patch.object(gateway, "MONITOR_SECONDS", 0.01), patch("sys.stderr", log):
            await asyncio.wait_for(gateway.monitor(server, SimpleNamespace(ssl=None), [Child()], NAME), 5)
        self.assertTrue(server.should_exit)
        self.assertIn("EIO", log.getvalue())
        self.assertIn("RuntimeError", log.getvalue())
        self.assertIn("instance is stopping", log.getvalue())

    async def test_a_permanent_failure_still_stops_the_instance(self):
        server = SimpleNamespace(should_exit=False)
        log = io.StringIO()
        with patch("netops.certificates.renew", side_effect=OSError(errno.EACCES, "Permission denied")), \
                patch("sys.stderr", log):
            await asyncio.wait_for(gateway.monitor(server, SimpleNamespace(ssl=None), [], NAME), 5)
        self.assertTrue(server.should_exit)
        self.assertIn("instance is stopping", log.getvalue())


FIXED_BATCH_MESSAGE = "Invalid JSON-RPC message: send one JSON-RPC request object; batches are not supported"


class BatchError(unittest.IsolatedAsyncioTestCase):
    """The real FastMCP Streamable HTTP application behind the AuditBoundary."""

    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.audit = Audit(self.directory.name, {"mode": "local"})

    async def asyncTearDown(self):
        self.directory.cleanup()

    async def exchange(self, bodies):
        inner = FastMCP("synthetic").http_app(path="/mcp", json_response=True, stateless_http=True)
        boundary = gateway.AuditBoundary(inner, self.audit)
        boundary.token = lambda: TOKEN_RECORD
        answers = []
        async with inner.router.lifespan_context(inner):
            for body in bodies:
                answers.append(await self.post(boundary, body))
        return answers

    async def post(self, boundary, body):
        scope = {"type": "http", "scheme": "https", "method": "POST", "path": "/mcp", "http_version": "1.1",
                 "query_string": b"", "headers": [(b"authorization", ("Bearer " + TOKEN).encode()),
                                                  (b"content-type", b"application/json"),
                                                  (b"accept", b"application/json, text/event-stream"),
                                                  (b"content-length", str(len(body)).encode())]}
        call = SimpleNamespace(status=None, headers={}, body=b"", done=asyncio.Event())
        async def send(event):
            await Call.send(call, event)
        delivered = False
        async def receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            await call.done.wait()
            return {"type": "http.disconnect"}
        before = len(records(self.audit))
        await asyncio.wait_for(boundary(scope, receive, send), 10)
        call.audited = [r for r in records(self.audit)[before:] if r["direction"] == "response"]
        return call

    async def test_a_batch_and_an_invalid_message_get_a_fixed_error_without_client_input(self):
        messages = (
            [{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"cursor": CANARY}}],
            {"jsonrpc": "2.0", "id": 2, "method": {"name": CANARY}},
        )
        answers = await self.exchange([json.dumps(message).encode() for message in messages])
        for message, call in zip(messages, answers):
            with self.subTest(kind=type(message).__name__):
                self.assertEqual(call.status, 400)
                for leaked in (CANARY, "Validation error", "validation error", "input_value", "pydantic"):
                    self.assertNotIn(leaked, call.body.decode(), "the error answer repeats client input or validator text")
                    self.assertNotIn(leaked, json.dumps(call.audited), "the audited answer repeats client input or validator text")
                self.assertEqual(json.loads(call.body), {"jsonrpc": "2.0", "id": None, "error": {
                    "code": -32602, "message": FIXED_BATCH_MESSAGE}})
                self.assertEqual(call.headers.get("content-length"), [str(len(call.body))])
                self.assertEqual(len(call.audited), 1)

    async def test_a_valid_request_is_unchanged(self):
        [call] = await self.exchange([json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}).encode()])
        self.assertEqual(call.status, 200)
        self.assertEqual(json.loads(call.body)["result"]["tools"], [])


if __name__ == "__main__":
    unittest.main()
