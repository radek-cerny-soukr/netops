"""Synthetic boundaries shared by the Helper, its proxy and device logs."""

from functools import cache
import json
import subprocess
import sys
from types import SimpleNamespace

import pytest

from netops_helper import device_logs, plugin_host, proxy_sanitize as proxy, sanitize


MASK = "<REDACTED>"


@pytest.mark.parametrize("registered", [True, False])
def test_proxy_boundaries_with_and_without_a_fortinet_profile(monkeypatch, registered):
    monkeypatch.setattr(sanitize, "_forti_rule", cache(sanitize._forti_rule.__wrapped__))
    if not registered:
        monkeypatch.setattr(plugin_host, "registry", lambda: SimpleNamespace(systems={"junos"}))
        monkeypatch.setattr(plugin_host, "capability", lambda *a, **kw: pytest.fail("unexpected role lookup"))

    def clean(value):
        return proxy._proxy_rules(value, (), True)

    for prefix, suffix in [("set data ENC   ", "\r\nend"), ("set key ENC\t", r"\tail"),
                           ('{"v":"set data ENC ', r'\nnext","k":1}'), ("set data ENC\n", " tail")]:
        text = prefix + "probe" + suffix
        expected = prefix + MASK + suffix
        assert clean(text) == clean(expected) == expected
        assert sanitize._hidden_ranges(text, clean) == [(len(prefix), len(prefix) + 5)]
    for text in ('set description "ENC label"', "address ENC 192.0.2.1", "set data ENC ", r"set data ENC\tprobe"):
        assert clean(text) == text
        assert sanitize._hidden_ranges(text, clean) == []


@pytest.mark.parametrize("prefix,value,tail", [
    ("create account user ops encrypted ", '"fragment', ""),
    ("create account admin ops encrypted ", "'sample text'", " next"),
    ("configure account ops encrypted ", r"example\ value", " tail"),
])
def test_account_boundaries(prefix, value, tail):
    text = prefix + value + tail
    expected = prefix + MASK + tail
    layers = sanitize._layers()
    assert layers.released(text, ()) == text
    assert layers.current(text, ()) == layers.current(expected, ()) == expected
    assert sanitize._hidden_ranges(text, lambda v: layers.current(v, ())) == [(len(prefix), len(prefix + value))]
    assert sanitize.redact_response(text) == sanitize.redact_response(expected) == expected


@pytest.mark.parametrize("prefix,value", [
    ("configure snmp add community readonly ", "probe"),
    ("configure snmp delete community readwrite ", "sample tail"),
    ("configure snmpv3 delete community ", '"part'),
    ("configure snmpv3 add community ", "sample name label user op"),
])
def test_community_positions_after_cr_and_incomplete_quotes(prefix, value):
    head = "Community: 65000:17\r\n\t" + prefix
    text = head + value + "\rnext"
    assert proxy._contains_snmp(text)
    assert sanitize._snmp_spans(text) == [(len(head), len(head + value), "community")]
    assert sanitize._snmp_spans(head + MASK) == []
    assert sanitize._snmp_spans(head) == []
    expected = prefix + MASK
    assert sanitize.redact_response(prefix + value) == sanitize.redact_response(expected) == expected


@pytest.mark.parametrize("command", [
    "config system snmp user", "config system snmp community", "config switch-controller snmp-community",
    "config wireless-controller snmp", "config snmp-community", "set community sample",
    "configure snmpv3 delete community", "configure snmp add community",
])
def test_snmp_candidates_need_a_line_start_and_a_complete_keyword(command):
    assert proxy._contains_snmp({"text": json.dumps(["line\r\x1b[0m " + command])})
    assert not proxy._contains_snmp("note " + command)


@pytest.mark.parametrize("command", ["config system snmp community", "configure snmpv3 delete community"])
def test_candidate_word_boundary_is_broader_than_a_value_match(command):
    assert proxy._contains_snmp(command + "-list")
    assert not proxy._contains_snmp(command + "List")
    assert sanitize._snmp_spans(command + "-list") == []


def test_whole_line_passphrase_and_embedded_assignment():
    layers = sanitize._layers()
    text = " passphrase = sample phrase\r\npassphrase =\r\nend"
    expected = f" passphrase = {MASK}\r\npassphrase ={MASK}\r\nend"
    for clean in (layers.released, layers.current):
        assert clean(text, ()) == clean(expected, ()) == expected
        assert sanitize._hidden_ranges(text, lambda v: clean(v, ())) == [(14, 27)]
    inline = 'note passphrase = "sample text" tail'
    assert layers.released(inline, ()) == inline
    assert layers.current(inline, ()) == f"note passphrase = {MASK} tail"


@pytest.mark.parametrize("platform", ["cisco_ios", "fabric_engine", "arista_eos"])
def test_mixed_logged_commands_keep_their_source_boundaries(platform):
    prefixes = ["event %PARSER-5-CFGLOG_LOGGEDCMD: ", "session User ran:\t", "CLI command: "]
    command = "key 7 sample"
    text = "\n".join(prefix + command for prefix in prefixes)
    matches = list(sanitize._log_command().finditer(text))
    assert [m.lastgroup for m in matches] == ["body", "voss", "explicit"]
    for prefix, match in zip(prefixes, matches, strict=True):
        start = text.index(prefix) + len(prefix)
        assert match.span(match.lastgroup) == (start, start + len(command))
    expected = text.replace("sample", MASK)
    assert sanitize.redact_device_log(text, platform=platform) == expected
    assert sanitize.redact_device_log(expected, platform=platform) == expected


@pytest.mark.parametrize("platform,queries", [
    ("exos", ("log_messages", "log_history", "log_warnings", "log_configuration")),
    ("fabric_engine", ("log_messages",)),
    ("linux", ("service_logs_recent", "service_status")),
    ("ruckus_unleashed", ("events", "events_activities", "client_detail")),
])
def test_log_query_pages_restore_order_and_only_strip_history_lines_for_history(platform, queries):
    assert device_logs._other_log_queries()[platform] == set(queries)
    assert not device_logs.is_log_query(platform, "version")
    for query in queries:
        assert device_logs.is_log_query(platform, query)
        history = {"unparsed_lines_text": ["orphan sample"], "count": 1}
        page = {"platform": platform, "query": query, "offset": 0, "untrusted_device_output": "row sample",
                "log_history": history, "next_offset": 10}
        result = {"structuredContent": page, "content": [{"type": "text", "text": json.dumps(page)}]}
        stripped, restore = device_logs.strip_log_output(result, "ssh_read", ("sample",))
        for doc in (stripped["structuredContent"], json.loads(stripped["content"][0]["text"])):
            assert "untrusted_device_output" not in doc
            assert doc["log_history"]["unparsed_lines_text"] == ([] if query == "log_history" else ["orphan sample"])
        restored = restore(stripped)
        expected = dict(page, untrusted_device_output="row " + MASK)
        if query == "log_history":
            expected["log_history"] = dict(history, unparsed_lines_text=["orphan " + MASK])
        for doc in (restored["structuredContent"], json.loads(restored["content"][0]["text"])):
            assert list(doc.items()) == list(expected.items())


def test_mixed_response_and_limit_error():
    text = "create account user ops encrypted sample\npassphrase = demo\naddress ENC 192.0.2.1"
    expected = f"create account user ops encrypted {MASK}\npassphrase = [REDACTED]\naddress ENC 192.0.2.1"
    assert sanitize.redact_response(text) == sanitize.redact_response(expected) == expected
    with pytest.raises(ValueError, match="^redacted output exceeds the explicit limit$"):
        sanitize.redact(text, limit=1)


def test_concurrent_first_log_masks_publish_one_complete_rule_sequence():
    subprocess.run([sys.executable, "-B", "-c", """
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from netops import redaction
from netops_helper import sanitize

start = Barrier(4)
def first(_):
    start.wait()
    result = sanitize.redact_device_log("secret 7 probe and snmp-server community sample RO")
    assert result == "secret 7 <REDACTED> and snmp-server community <REDACTED> RO"
    return sanitize.COMMON_SECRET_FORMS

with ThreadPoolExecutor(max_workers=4) as pool:
    tables = list(pool.map(first, range(4)))
assert all(table is tables[0] for table in tables)
assert tables[0] == redaction.COMMON_SECRET_FORMS
assert tables[0][0] is redaction.SECRET_WORD_VALUE
"""], check=True, timeout=60)
