"""Helper engine replay. Hashes recorded on the 1.0.23 freeze tree (dbb0bece).

The CLI examples are derived from the status and refusal examples in conftest
and test_fortios_identity_refusal. The DOM capture has its own PROVENANCE.
Only the wire, name resolution and host key lookup are replaced.
"""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from netops_helper import engine

FIXTURES = Path(__file__).parent / "fixtures"
STATUS = "Version: FortiGate-VM64-KVM v7.6.7,build3704,release\nVirtual domain configuration: disable\n"
ADC = "Version: FortiADC-KVM v7.6.7,build0676,260522 (GA.M)\n"
REFUSED = "8462: Unknown action 0\nCommand fail. Return code -1\n"


def replay(target):
    auth = target()
    for name, response, rc, refusal in (
        ("masked", "before\r\n" + auth.secret + "\r\nafter", 0, None),
        ("mixed", "progress\rnext\r\n", 0, None),
        ("denied", "", 1, "device_cli_error"),
    ):
        result = SimpleNamespace(rc=rc, stdout=response.encode(), stderr=b"", refusal=refusal)
        with patch.object(engine, "_resolve_target_ipv4", return_value=[auth.host]), \
                patch.object(engine, "host_key_line", return_value="fixture"), \
                patch.object(engine, "_exec_command", return_value=result):
            if refusal:
                with pytest.raises(engine._ProductIdentityError) as error:
                    engine._check_identity(auth, "fortinet", engine.read_from_device)
                yield name, (error.value.reason, error.value.rc, str(error.value))
            else:
                reply = engine._exec_read(auth, "fortinet", "get system arp")
                assert auth.secret not in reply[1]
                yield name, reply
    # A CRLF in the credential is normalized by the device; a lone CR can disappear.
    multiline = replace(auth, secret="first\r\nsecond\rlast")
    for name, form in (("folded", "first\nsecond\rlast"), ("stripped", "first\nsecondlast")):
        masked = engine._redact_output("before " + form + " after", multiline)
        assert "first" not in masked and "last" not in masked
        yield name, masked
    for platform in ("fortinet", "fortiadc"):
        for name, answer in (("os", STATUS), ("adc", ADC), ("refusal", REFUSED)):
            with patch.object(engine, "read_from_device", return_value=(0, answer)):
                try:
                    value = engine._verified_read(target(platform), platform, "get system status")
                except engine._ProductIdentityError as error:
                    value = error.reason, error.rc, str(error)
                yield platform + "-" + name, value
        for code in ("auth", "host_key_mismatch", "timeout"):
            device = replace(target(platform), read_inventory={"diagnostic_vdoms": ("root",)})
            yield platform + "-" + code, engine._transport_failure(code, device)
    for platform in ("fortinet", "fortiadc", "extreme_exos", "ruckus_unleashed", "cisco_ios"):
        for code in ("auth", "host_key_mismatch", "timeout"):
            device = replace(target(platform), read_inventory={})
            yield f"{platform}-plain-{code}", engine._transport_failure(code, device)
    for name, answer in (("arp", "row " + auth.secret + "\n"), ("cli", REFUSED),
                         ("identity", REFUSED), ("mismatch", ADC)):
        def read(device, platform, command, **options):
            if command == "get system status" and name in ("arp", "cli"):
                return 0, STATUS
            return 0, answer

        with patch.object(engine, "read_from_device", read), patch.object(engine, "_SSH_PAGE_CACHE", {}):
            reply = engine._ssh_read_page(target(query="arp_table"), "fortinet", "arp_table", {}, 0, 16000)
            assert auth.secret not in json.dumps(reply)
            assert reply["ok"] == (name == "arp")
            yield "page-" + name, reply
    text = (FIXTURES / "real/exos/dom_33.7.1.6_20261114/sample_a-port13.txt").read_text()
    for state in ("ok", "truncated"):
        yield "optics-" + state, engine._optics_payload(
            "extreme_exos", "interface_transceiver", text, {"interface": "13"}, state)
        for offset in (0, 3):
            def parse(body, lines):
                lines.extend((1, 3))
                return body.splitlines()[::2], True

            page = dict(offset=offset, returned_bytes=3, next_offset=None if offset else 3)
            yield f"chassis-{state}-{offset}", engine._chassis_page(parse, "Á\nx\nB", state, page)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def test_engine_replay(read_target):
    path = FIXTURES / "k_parity/engine_read.json"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == "21d3b8e6031bc472c02bae0cad308842462edec16a263282f5444afbf2cc7128"
    expected = json.loads(path.read_text())
    assert {name: digest(value) for name, value in replay(read_target)} == expected
