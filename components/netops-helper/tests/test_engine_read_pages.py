"""Replay the recorded SSH projections at the Helper page boundary.

The inputs in Core's ft_ssh_page are post-transport replies, including
already joined ADC interface rows. FortiExtender has its own expectations.
"""
from itertools import chain, count
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_helper import engine


PIN = Path(__file__).parents[2] / "netops-core/tests/fixtures/ft_ssh_page.json"
CASES = json.loads(PIN.read_text())
# Complete 1.0.23 replies (dbb0bece). The list operation first appeared in 1.0.24.
FEX_PIN = Path(__file__).parent / "fixtures/k_parity/engine_fex.json"
FEX = json.loads(FEX_PIN.read_text())


def test_page_pin():
    assert hashlib.sha256(FEX_PIN.read_bytes()).hexdigest() == "40edc5d654f31e47bc7907cf58a7b1e368e60330edfc84243f0afd9b9f9259fb"
    assert hashlib.sha256(PIN.read_bytes()).hexdigest() == "ed1e2a7c974418b1f2d95f45238011a161969948cbae52ad70391a8ee025214e"


@pytest.mark.parametrize("case", CASES, ids=[case["query"] for case in CASES])
def test_recorded_page(monkeypatch, case, read_target):
    auth = read_target(case.get("platform", "fortinet"), case["query"])
    reply = read_page(monkeypatch, case, auth)
    assert {key: reply.get(key) for key in case["expected"]} == case["expected"]
    if case["query"].startswith("extender_"):
        assert reply["pagination_source"] == "fresh"
        assert reply["untrusted_device_output"] == "" and reply["returned_bytes"] == 0
        assert not engine._SSH_PAGE_CACHE
        if case["query"] != "extender_list":
            assert reply == FEX[str(CASES.index(case))]


def read_page(monkeypatch, case, auth):
    platform = case.get("platform", "fortinet")
    query = case["query"]
    params = case.get("parameters")
    command = case.get("command", "show")
    rc = case.get("rc", 0)
    monkeypatch.setattr(engine, "_ssh_read_state", lambda *args: (platform, command, (query,)))
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    replies = iter([case["text"], *case.get("samples", [])])

    def answer(*args):
        holder = engine._READ_SCOPE.get()
        # The old role consumed this tuple, the integrated role uses the object.
        if query.startswith("extender_"):
            holder["fortios_identity"] = ("FortiGate-80F", "8.0.3", "0253")
        holder["device_identity"] = SimpleNamespace(model="FortiGate-80F", version="8.0.3", build="0253")
        holder["fortios_form_identity"] = tuple(case["form"]) if "form" in case else None
        holder["unexpected_stderr"] = case.get("stderr", False)
        return rc, next(replies)

    monkeypatch.setattr(engine, "_verified_read", answer)
    monkeypatch.setattr(engine, "_verified_fortiadc_interface_summary", lambda *args: (*answer(), None))
    if "samples" in case:
        ticks = chain((0, 2, 3, 5, 6, 10), count(11))
        monkeypatch.setattr(engine.time, "monotonic", lambda: next(ticks))
    reply = engine._ssh_read_page(auth, platform, query, params, 0, 16000)
    assert auth.secret not in json.dumps(reply)
    return reply


@pytest.mark.parametrize("rc", [0, 1])
def test_extender_input_is_clean_before_plugin_dispatch(monkeypatch, read_target, rc):
    original = engine.plugin_host.plugin_call
    seen = []

    def observe(name, platform, request, **context):
        if name == "ssh_page.page":
            seen.append(request["text"])
        return original(name, platform, request, **context)

    monkeypatch.setattr(engine.plugin_host, "plugin_call", observe)
    case = next(c for c in CASES if c["query"] == "extender_firmware" and c["expected"]["ok"])
    auth = read_target("fortinet", case["query"])
    text = case["text"].replace("hw_version: A", "hw_version: prefix-\x1b[0m" + auth.secret + "\x00")
    assert auth.secret in text
    reply = read_page(monkeypatch, dict(case, rc=rc, text=text), auth)
    assert len(seen) == 1 and "prefix-" in seen[0]
    assert not any(value in seen[0] for value in (auth.secret, "\x1b", "\x00"))
    assert reply["ok"] is (rc == 0)
    assert not engine._SSH_PAGE_CACHE


@pytest.mark.parametrize("platform,fixture", [
    ("cisco_ios", "cisco_ios/router-health/iosv-ro-version.out"),
    ("cisco_nxos", "cisco_nxos/nxos_health_9.3.12/version.txt"),
])
def test_non_fortinet_fresh_page(monkeypatch, read_target, platform, fixture):
    text = (Path(__file__).parent / "fixtures/real" / fixture).read_text()
    monkeypatch.setattr(engine, "read_from_device", lambda *args, **kwargs: (0, text))
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    reply = engine._ssh_read_page(read_target(platform, "version"), platform, "version", {}, 0, 48000)
    assert reply["ok"] and reply["pagination_source"] == "fresh"
    assert reply["platform"] == platform and reply["untrusted_device_output"].strip() == text.strip()
    assert not {"vdom", "vdom_mode", "vdom_index", "data_scope"}.intersection(reply)
