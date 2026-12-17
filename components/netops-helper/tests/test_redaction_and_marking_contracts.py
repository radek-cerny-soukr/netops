import json
import socket
import struct
from types import SimpleNamespace

import pytest
from netops_helper import engine, proxy, proxy_sanitize, sanitize
from netops_helper.auth import PolicyScopeError
from netops_core.secret_classes import secret_at
from test_engine_safety import auth


@pytest.mark.parametrize("key", ["app_password", "api-secret", "app_token", "snmp_community", "app_private_key", "password_app", "secret_app", "token_app", "rocommunity", "private_key_app"])
def test_structured_secrets_are_redacted_for_every_documented_key_shape(key):
    assert proxy_sanitize.sanitize_object({key: "fixture-value"}) == {key: "<REDACTED>"}


@pytest.mark.parametrize("key", ["community", "app_community", "community_app"])
def test_a_community_key_is_a_secret_only_in_an_snmp_object(key):
    # Secret classes: an SNMP community is a secret, a BGP community attribute a routing fact.
    assert proxy_sanitize.sanitize_object({"snmp": {key: "fixture-value"}}) == {"snmp": {key: "<REDACTED>"}}
    assert proxy_sanitize.sanitize_object({"type": "snmp", key: "fixture-value"}) == {"type": "snmp", key: "<REDACTED>"}
    path = {"prefix": "198.51.100.0/24", key: "65000:100 no-export"}
    assert proxy_sanitize.sanitize_object(path) == path


def test_structured_snmp_and_bgp_communities_use_protocol_fields():
    snmp = {"version": "v2c", "community": "x"}
    bgp = {"prefix": "198.51.100.0/24", "as_path": [65000], "community": "65000:100",
           "description": "snmp collector route"}
    document = {"snmp": [snmp, bgp], "route": bgp}
    expected = {"snmp": [{**snmp, "community": "<REDACTED>"}, bgp], "route": bgp}
    assert proxy_sanitize.sanitize_object(document) == expected
    assert json.loads(proxy_sanitize.sanitize_text(json.dumps(document))) == expected
    assert proxy_sanitize.sanitize_object({"description": "snmp", "community": "65000:100"}) == {
        "description": "snmp", "community": "65000:100"}


def test_proxy_keeps_records_whose_secret_keys_collide():
    source = {"synthetic-one": 1, "synthetic-two": 2, "<REDACTED> (2)": 3}
    expected = [("<REDACTED>", 1), ("<REDACTED> (3)", 2), ("<REDACTED> (2)", 3)]
    secrets = ("synthetic-one", "synthetic-two")
    assert list(proxy_sanitize.sanitize_object(source, secrets).items()) == expected
    assert list(json.loads(proxy_sanitize.sanitize_text(json.dumps(source), secrets)).items()) == expected
    for redact in (sanitize.redact, sanitize.redact_response):
        assert list(json.loads(redact(json.dumps(source), secrets)).items()) == expected


@pytest.mark.parametrize("line", [
    'snmp-server host 192.0.2.5 community "synthetic-ro" trap-level all',
    "snmp-server host 192.0.2.5 trap version v2c community synthetic-ro",
    "snmp-server host inside 192.0.2.5 community synthetic-ro",
    "snmp host 192.0.2.5 community synthetic-ro",
    "snmp-agent target-host trap address udp-domain 192.0.2.5 community synthetic-ro",
    "Community name: synthetic-ro",
    "Community SecurityName: synthetic-ro",
    "snmp community add name=synthetic-ro",
    "config snmp community create synthetic-ro",
    "snmp-agent community read synthetic-ro",
    "snmp {\n    community synthetic-ro { authorization read-only; }\n}",
    'groups { net { snmp { community "synthetic-ro" { authorization read-only; } } } }',
])
def test_contextual_snmp_masks_only_the_community(line):
    text = line + '\npolicy-options { community routing { members 65000:100; } }'
    expected = text.replace('"synthetic-ro"', '<REDACTED>').replace('synthetic-ro', '<REDACTED>')
    assert secret_at(text, text.index('synthetic-ro'))
    assert not secret_at(text, text.index('routing'))
    for redact in (sanitize.redact, sanitize.redact_response, proxy_sanitize.sanitize_text):
        assert redact(text) == expected
        assert json.loads(redact(json.dumps({"config": text}))) == {"config": expected}


def test_junos_snmp_context_ignores_braces_in_strings_and_comments():
    text = ('snmp { # }\n'
            '    description "community public { }";\n'
            '    /* } */ community synthetic-ro { authorization read-only; }\n'
            '}\n'
            'policy-options { community public { members 65000:100; } }')
    assert sanitize.redact_response(text) == text.replace("synthetic-ro", "<REDACTED>")


def test_numeric_community_is_secret_only_in_the_snmp_context():
    snmp = "config system snmp community\n    edit 1\n    set community 12345\n    next\nend"
    bgp = "\nroute-map OUT permit 10\n    set community 12345\n    set community 65000:100 additive"
    assert secret_at(snmp, snmp.index("12345"))
    assert not secret_at(bgp, bgp.index("12345"))
    for redact in (sanitize.redact, sanitize.redact_response, proxy_sanitize.sanitize_text):
        assert redact(snmp + bgp) == snmp.replace("12345", "<REDACTED>") + bgp


def test_proxy_keeps_snmp_protection_after_a_wrapped_account_label():
    text = "unset\npassword \r\nsnmp community synthetic-ro\r\n"
    assert "synthetic-ro" not in proxy_sanitize.sanitize_text(text)


def test_snmp_community_cannot_consume_the_outer_json_quote():
    source = {'config': 'set name \nsnmp-server community synthetic-ro"', 'next': 'visible'}
    cleaned = json.loads(sanitize.redact_response(json.dumps(source)))
    assert cleaned == {'config': 'set name \nsnmp-server community <REDACTED>', 'next': 'visible'}


def test_proxy_keeps_wrapped_encrypted_password_after_an_assignment():
    text = "password = synthetic-first\tEncrypted\npasswd \tsynthetic-second"
    assert "synthetic-second" not in proxy_sanitize.sanitize_text(text)


def test_proxy_keeps_a_wrapped_command_at_the_end_of_an_assignment():
    source = 'password = synthetic-first    unset\nPasswd "synthetic-second"\r\nsnmp community synthetic-third'
    actual = sanitize.redact_response(source)
    assert all(value not in actual for value in ("synthetic-first", "synthetic-second", "synthetic-third"))


def test_credential_rules_do_not_consume_adjacent_value_labels():
    encrypted = 'encrypted password\n ENC\\r\\nsynthetic-first"passphrase": "synthetic-second"'
    assert 'synthetic-second' not in sanitize.redact_response(encrypted)
    account = 'passphrase = synthetic-firstUnset\npassword\t\r\n\tsecret unset$6$s$synthetic-second Password'
    assert 'synthetic-second' not in proxy_sanitize.sanitize_text(account)


def test_proxy_keeps_wrapped_typed_password_and_inline_enable_covered():
    wrapped = 'Secret sha512 Encrypted\n\t\n\tpasswd "synthetic-password"'
    assert 'synthetic-password' not in proxy_sanitize.sanitize_text(wrapped)
    enable = "status ready\tenable secret 5 synthetic-hash mode cli"
    assert proxy_sanitize.sanitize_text(enable) == "status ready\tenable secret 5 <REDACTED> mode cli"


@pytest.mark.parametrize("secrets", [("xyz", "prefix-xyz-tail"), ("prefix-xyz-tail", "xyz")])
def test_overlapping_secrets_hide_the_whole_longer_value(secrets):
    assert proxy_sanitize.sanitize_text("prefix-xyz-tail xyz", secrets) == "<REDACTED> <REDACTED>"


def test_three_byte_secret_is_redacted():
    assert proxy_sanitize.sanitize_text("xyz", ("xyz",)) == "<REDACTED>"


def test_device_output_is_marked_in_all_response_representations():
    message = {"result": {"structuredContent": {"payload": "fixture"},
               "content": [{"type": "text", "text": json.dumps({"payload": "fixture"})}]}}
    proxy.Proxy._mark_untrusted_result(message)
    result = message["result"]
    assert result["_meta"]["netops/device-output-trust"] == "untrusted"
    assert result["structuredContent"]["device_output_trust"] == "untrusted"
    assert json.loads(result["content"][0]["text"])["device_output_trust"] == "untrusted"


def test_device_output_marking_overwrites_conflicting_markers():
    forged = {"payload": "fixture", "device_output_trust": "trusted"}
    message = {"result": {"structuredContent": dict(forged),
               "content": [{"type": "text", "text": json.dumps(forged)}],
               "_meta": {"netops/device-output-trust": "trusted"}}}
    proxy.Proxy._mark_untrusted_result(message)
    result = message["result"]
    assert result["_meta"]["netops/device-output-trust"] == "untrusted"
    assert result["structuredContent"] == {"payload": "fixture", "device_output_trust": "untrusted"}
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]


def test_peer_identity_is_uid_even_when_gid_differs(monkeypatch):
    monkeypatch.setattr(proxy.sys, "platform", "linux")
    class Peer:
        def getsockopt(self, level, option, size):
            assert (level, option) == (socket.SOL_SOCKET, socket.SO_PEERCRED)
            return struct.pack("iII", 1234, 1111, 2222)
    assert proxy._peer_uid(Peer()) == 1111


@pytest.mark.parametrize("tool,args", [("fortios_diagnostics", {"recipe": "ping", "address": "192.0.2.9", "interface": "port1"}), ("schema_read", {"path": "system global"}), ("ssh_read", {"platform": "fortinet", "query": "system_status"})])
@pytest.mark.parametrize("platform,enabled", [("extreme", ("system_status",)), ("fortinet", ())])
def test_policy_requires_both_matching_platform_and_enabled_status(tool, args, platform, enabled):
    section = SimpleNamespace(egress={}, ssh_platform=platform, enabled_queries=enabled,
              catalog_platform=lambda: platform, read_inventory={"schema_paths": ("system global",),
              "diagnostic_recipes": ("ping",), "addresses": ("192.0.2.9",), "interfaces": ("port1",)})
    with pytest.raises(proxy.PolicyScopeError):
        proxy.Proxy._authorize_tool(tool, args, None, section)


def test_ftp_listing_budget_accumulates_over_multiple_chunks(monkeypatch):
    monkeypatch.setattr(engine.transport_probe, "_FTP_LIST_MAX_BYTES", 9)
    class Peer:
        def __init__(self):
            self.chunks = iter([b"abcdef", b"ghijkl", b""])
            self.closed = False
        def recv(self, limit):
            return next(self.chunks)
        def close(self):
            self.closed = True
    peer = Peer()
    client = SimpleNamespace(encoding="utf-8", voidcmd=lambda *a: None,
                             voidresp=lambda: None, transfercmd=lambda *a: peer)
    budget = SimpleNamespace(data=None, call=lambda fn,*a: fn(*a), remaining=lambda: 1)
    with pytest.raises(ValueError, match="byte budget"):
        engine._bounded_ftp_names(client, "/fixture", budget)
    assert peer.closed and budget.data is None


def test_ssh_page_cache_evicts_the_oldest_entry_and_stays_bounded(monkeypatch):
    ticks = iter(range(100))
    monkeypatch.setattr(engine.time, "monotonic", lambda: next(ticks))
    engine._SSH_PAGE_CACHE.clear()
    try:
        for index in range(engine._SSH_CACHE_MAX_ENTRIES + 4):
            engine._store_cached_ssh_output((index,), 0, str(index))
        assert len(engine._SSH_PAGE_CACHE) == engine._SSH_CACHE_MAX_ENTRIES
        assert set(engine._SSH_PAGE_CACHE) == {(i,) for i in range(4, engine._SSH_CACHE_MAX_ENTRIES + 4)}
    finally:
        engine._SSH_PAGE_CACHE.clear()


@pytest.mark.parametrize("minimum", [engine.ssl.TLSVersion.MINIMUM_SUPPORTED, engine.ssl.TLSVersion.TLSv1, engine.ssl.TLSVersion.TLSv1_1, engine.ssl.TLSVersion.TLSv1_2, engine.ssl.TLSVersion.TLSv1_3])
def test_tls_probe_requires_tls12_and_preserves_a_stronger_minimum(monkeypatch, minimum):
    context = SimpleNamespace(minimum_version=minimum)
    monkeypatch.setattr(engine.ssl, "create_default_context", lambda: context)
    monkeypatch.setattr(engine, "record", lambda *a,**kw: None)
    def unavailable(*args):
        raise OSError("fixture unavailable")
    monkeypatch.setattr(engine, "_resolve_target_ipv4", unavailable)
    answer = engine.tls_probe(auth(), 443, None)
    assert not answer["ok"]
    assert context.minimum_version == max(minimum, engine.ssl.TLSVersion.TLSv1_2)


SERVER_WITH_A_FAKE_DEVICE = r"""
import json, sys
import netops_helper.server as server
from netops_helper import disclosure
line = json.loads(sys.argv[1])
disclosure.DEFAULT = disclosure.Input({"schema": "netops-security-modes-1", "disclosure": "standard"})
server._paged_auth = lambda target, context, redaction_context: None
server.engine_ssh_read = lambda auth, platform, query, parameters, offset, max_bytes, content_sha256=None: {
    "ok": True, "target": "sw-example", "platform": "linux", "query": "hostname",
    "untrusted_device_output": line}
server.mcp.run(show_banner=False)
"""


def _answer_of_the_mcp_server(line):
    import os
    import subprocess
    import sys
    import tempfile
    from pathlib import Path
    component = Path(__file__).resolve().parents[1]
    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.pathsep.join(
        item for item in (
            str(component / "src"), str(component.parent / "netops-core" / "src"),
            os.environ.get("PYTHONPATH", ""),
        ) if item
    )
    with tempfile.TemporaryFile() as errors:
        child = subprocess.Popen(
            [sys.executable, "-B", "-c", SERVER_WITH_A_FAKE_DEVICE, json.dumps(line)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, env=environment,
        )
        answer = b""
        try:
            def send(message):
                child.stdin.write((json.dumps(message) + "\n").encode())
                child.stdin.flush()
            send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": {"name": "contract-test", "version": "1"}}})
            child.stdout.readline()
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "ssh_read", "arguments": {
                    "target": "sw-example", "platform": "linux", "query": "hostname", "auth_context": "x"}}})
            answer = child.stdout.readline()
        except BrokenPipeError:
            pass
        finally:
            child.kill()
            child.wait()
            child.stdin.close()
            child.stdout.close()
        if not answer:
            errors.seek(0)
            pytest.fail("the MCP server gave no answer:\n" + errors.read().decode("utf-8", "replace"))
        return answer


@pytest.mark.parametrize("secret", ["Comm-0815-x", "Comm\\0815", 'Comm"0815', "Komunita-\u017elu\u0165"])
def test_a_secret_the_mcp_server_escapes_in_its_text_never_reaches_the_client(secret):
    pytest.importorskip("fastmcp")
    raw = _answer_of_the_mcp_server("auth failure for '%s' from 192.0.2.9" % secret)
    relay = proxy.Proxy()
    relay.pending[2] = "tools/call"
    relay.pending_tools[2] = "ssh_read"
    relay.pending_deadlines[2] = 1e18
    relay.response_secrets[2] = ("device-password", secret)
    relay.session_secrets.update(dict.fromkeys(("device-password", secret)))
    result = json.loads(relay.response(raw))["result"]
    texts = [json.loads(item["text"]) for item in result["content"] if item["type"] == "text"]
    assert texts and result["structuredContent"]
    for document in (*texts, result["structuredContent"]):
        assert document["untrusted_device_output"] == "auth failure for '<REDACTED>' from 192.0.2.9"
        assert secret not in json.dumps(document, ensure_ascii=False)
