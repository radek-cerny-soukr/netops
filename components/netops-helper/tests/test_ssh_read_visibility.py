"""Visibility classes of ssh_read in the strict disclosure mode (catalogue attribute ``visibility``).

Real read-only captures (FortiGate-60F 7.6.8, FortiGate-80F 8.0.2, IOSv 15.9(3)M12) go through the real engine,
rendering, paging and parsers; only the SSH transport is faked. The strict view is checked against the standard view
with the Core subset check (provenance of every output line).
"""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

import pytest

from conftest import IDENTITY_FIXTURES, _target
from netops_core import disclosure_channels as channels, disclosure_strict, security_modes
from netops_core.disclosure_strict import markers
from netops_core.platforms import normalize as core_platform
from netops_helper import disclosure, engine, read_visibility, server
from netops_helper.plugin_host import read_catalogue
from netops_helper.query_catalog import READ_QUERIES
from netops_helper.query_catalog.model import VISIBILITY_CLASSES, Query
from support import ssh_read_fixtures
from test_config_diff_ios_family import _call, env  # noqa: F401
from test_firewall_routing_fortigate_routing import _fake

FIXTURES = Path(__file__).parent / "fixtures"
CAPTURES = json.loads((FIXTURES / "real/fortinet/firewall_routing_20261118/captures.json").read_text())
IOS_ARP = (FIXTURES / "real/cisco_ios/iosv_15.9.3M12/arp_table.txt").read_text()
STRICT = disclosure.Input({"schema": security_modes.SCHEMA})  # no disclosure key: the default (strict)
STANDARD = disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "standard"})
REAL = (
    ("fortinet", "interface_list", CAPTURES["60f"]["interface_list"]),
    ("fortinet", "routing_table_database", CAPTURES["60f"]["routing_table_database"]),
    ("fortinet", "ipv6_routing_table", CAPTURES["80f"]["ipv6_routing_table"]),
    ("cisco_ios", "arp_table", IOS_ARP),
)


def _unclassified(catalog):
    """(profile, query, value) of every catalogue query without a valid visibility class."""
    return [(profile, name, getattr(query, "visibility", None))
            for profile, queries in sorted(catalog.items()) for name, query in sorted(queries.items())
            if getattr(query, "visibility", None) not in VISIBILITY_CLASSES]


def test_catalog_visibility_complete():
    # Counted per profile (READ_QUERIES), not per file: Cisco profiles share declarations.
    assert server.ssh_read  # every module that adds catalogue entries is imported
    assert _unclassified(READ_QUERIES) == []
    assert sum(map(len, READ_QUERIES.values())) > 900


def test_catalog_check_names_a_query_without_class_or_with_another_value():
    query = Query("show clock", {}, "Show the device clock.", visibility="opaque")
    catalog = {"cisco_ios": {"clock": query, "new": replace(query, visibility=None)},
               "linux": {"uptime": replace(query, visibility="public"), "hostname": replace(query, visibility="facts")}}
    assert _unclassified(catalog) == [("cisco_ios", "new", None), ("linux", "uptime", "public")]


def _device(monkeypatch, profile, query, body):
    """Fake SSH transport answering the identity and the query command with the capture."""
    if profile == "fortinet":
        _fake(monkeypatch, body)
        return replace(_target(profile, query), read_inventory={})
    identity = (FIXTURES / "identity" / IDENTITY_FIXTURES.get(profile, profile + ".txt")).read_text()
    replies = {"show version": identity, READ_QUERIES[profile][query].command: body}
    monkeypatch.setattr(engine, "read_from_device", lambda _auth, _profile, command, **_: (0, replies[command]))
    monkeypatch.setattr(engine, "record", lambda *args, **fields: None)
    return replace(_target(profile, query), device_types=("switch",), read_inventory={})


def _read(auth, profile, query, mode, offset=0, max_bytes=48_000, digest=None):
    with disclosure.use(mode):
        return read_visibility.ssh_read(auth, "wire-test", profile, query, None, offset, max_bytes, digest)


def _pages(auth, profile, query, mode, max_bytes):
    first = page = _read(auth, profile, query, mode, max_bytes=max_bytes)
    pages = [page]
    while page["next_offset"] is not None:
        page = _read(auth, profile, query, mode, page["next_offset"], max_bytes, first["content_sha256"])
        pages.append(page)
    return pages


def _stable(result):
    """The result without the capture time of its normalized envelope."""
    if isinstance(result.get("normalized"), dict):
        result = {**result, "normalized": {**result["normalized"], "captured_at": None}}
    return result


# The one documented exception: what a ZoneFlex AP prints about the services of management_access.
SERVICE_STATEMENTS = {"telnet": "Telnet Service is %s", "http": "HTTP access is %s"}


def assert_normalized_page(result):
    """Every scalar in normalized is supported by this page's text; the state of a ZoneFlex service by its statement."""
    text = result.get("untrusted_device_output", "")
    services = (result.get("platform"), result.get("query")) == ("ruckus_zoneflex", "management_access")

    def values(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if services and key == "enabled" and value.get("service") in SERVICE_STATEMENTS:
                    assert isinstance(item, bool)
                    yield SERVICE_STATEMENTS[value["service"]] % ("enabled" if item else "disabled")
                else:
                    yield from values(item)
        elif isinstance(value, list):
            for item in value:
                yield from values(item)
        elif value is not None and value != "":
            yield value if isinstance(value, str) else json.dumps(value)

    assert all(value in text for value in values(result.get("normalized")))


def assert_facts_page(standard, strict):
    assert (strict["strict_layer"], strict["strict_coverage"]) == (disclosure_strict.strict_layer(), "facts")
    assert {key: value for key, value in strict.items() if key != "normalized"} == {
        **{key: value for key, value in standard.items() if key != "normalized"},
        "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "facts",
    }
    assert ("normalized" in strict) == ("normalized" in standard)
    assert_normalized_page(strict)


def _classify(monkeypatch, profile, query, value):
    queries = read_catalogue().fortinet if profile == "fortinet" else READ_QUERIES[profile]
    monkeypatch.setitem(queries, query, replace(queries[query], visibility=value))


@pytest.mark.parametrize(("profile", "query", "body"), REAL, ids=[f"{p}-{q}" for p, q, _ in REAL])
def test_opaque_read_is_marker_lines_and_a_subset_of_the_standard(monkeypatch, profile, query, body):
    auth = _device(monkeypatch, profile, query, body)
    # The sample reads are facts reads in the catalogue; this test needs a read of the opaque class.
    _classify(monkeypatch, profile, query, "opaque")
    standard = _read(auth, profile, query, STANDARD)
    strict = _read(auth, profile, query, STRICT)
    text = standard["untrusted_device_output"]
    assert text and standard["next_offset"] is None
    view = read_visibility.project(profile, query, text)
    assert strict["untrusted_device_output"] == view.text
    assert set(view.text.splitlines()) == {markers.OPAQUE_LINE}
    disclosure_strict.assert_subset(text, view.text, view, platform=core_platform(profile))
    assert (strict["strict_coverage"], strict["strict_layer"]) == ("opaque", disclosure_strict.strict_layer())
    assert strict["content_sha256"] != standard["content_sha256"]
    # Only metadata stays: the structured fields of the standard result are left out.
    assert set(strict) - set(standard) == {"strict_layer", "strict_coverage"}
    left_out = set(standard) - set(strict)
    assert all(key not in read_visibility.RESULT_METADATA for key in left_out)
    if "normalized" in standard:
        assert strict["normalized"]["sources"] == [] and strict["normalized"]["identity"] is None
    assert_normalized_page(strict)
    if query == "routing_table_database":
        assert standard["route_database"] and "route_database" not in strict
    for key in ("ok", "status", "complete", "platform", "query"):
        assert strict.get(key) == standard.get(key)


def test_query_without_class_is_hidden_whole_in_strict(monkeypatch):
    profile, query, body = REAL[1]
    auth = _device(monkeypatch, profile, query, body)
    expected = _read(auth, profile, query, STANDARD)
    _classify(monkeypatch, profile, query, None)
    # The catalogue still loads and the standard view does not change.
    assert _stable(_read(auth, profile, query, STANDARD)) == _stable(expected)
    strict = _read(auth, profile, query, STRICT)
    assert strict["strict_coverage"] == "unclassified"
    assert set(strict["untrusted_device_output"].splitlines()) == {markers.OPAQUE_LINE}
    assert len(strict["untrusted_device_output"].splitlines()) == len(expected["untrusted_device_output"].splitlines())
    assert "route_database" not in strict
    assert all(key in read_visibility.RESULT_METADATA or key in read_visibility.PAGE_FIELDS
               or key in ("strict_layer", "strict_coverage", "normalized") for key in strict)
    for value in ("public", ""):
        _classify(monkeypatch, profile, query, value)
        assert _read(auth, profile, query, STRICT)["strict_coverage"] == "unclassified"


def test_facts_view_is_the_standard_view(monkeypatch):
    profile, query, body = REAL[1]
    auth = _device(monkeypatch, profile, query, body)
    _classify(monkeypatch, profile, query, "facts")
    standard = _read(auth, profile, query, STANDARD)
    strict = _read(auth, profile, query, STRICT)
    assert standard["route_database"]
    assert_facts_page(standard, strict)


@pytest.mark.parametrize("env", ["cisco_ios"], indirect=True)
def test_normalized_values_follow_the_page_delivered_by_the_bridge(env, monkeypatch):
    capture = (FIXTURES / "real/cisco_ios/iosvl2_15.2.20200924/version.txt").read_text()
    monkeypatch.setitem(env["spec"]["identity"], "show version", capture)

    def pages(mode):
        arguments = {"target": "router-b", "platform": "cisco_ios", "query": "version", "max_bytes": 1000}
        with disclosure.use(mode):
            while True:
                reply = _call(env, "ssh_read", arguments)
                assert not reply["isError"], reply
                page = reply["structuredContent"]
                assert page == json.loads(reply["content"][0]["text"])
                yield page
                if page["next_offset"] is None:
                    return
                arguments.update(offset=page["next_offset"], content_sha256=page["content_sha256"])

    standard, strict = list(pages(STANDARD)), list(pages(STRICT))
    assert len(standard) == len(strict) == 2
    identity = standard[0]["normalized"]["identity"]
    assert identity["serial_number"] not in standard[0]["untrusted_device_output"]
    assert identity["hostname"] not in standard[1]["untrusted_device_output"]
    assert strict[0]["normalized"]["identity"]["hostname"] == identity["hostname"]
    assert strict[1]["normalized"]["identity"]["serial_number"] == identity["serial_number"]
    for standard_page, strict_page in zip(standard, strict, strict=True):
        assert_facts_page(standard_page, strict_page)


def test_log_is_projected_by_the_log_grammar_of_the_platform(monkeypatch):
    profile, query, body = REAL[0]
    auth = _device(monkeypatch, profile, query, body)
    _classify(monkeypatch, profile, query, "log")
    text = _read(auth, profile, query, STANDARD)["untrusted_device_output"]
    strict = _read(auth, profile, query, STRICT)
    view = read_visibility.project(profile, query, text)
    expected = disclosure_strict.assert_projection("fortios", "log", text)
    assert (view.text, view.coverage) == (expected.text, "log")
    assert (strict["untrusted_device_output"], strict["strict_coverage"]) == (view.text, "log")
    # An interface listing holds no log record: every line is hidden.
    assert set(view.text.splitlines()) == {markers.OPAQUE_LINE}


def test_config_is_projected_as_the_config_kind_of_the_platform_grammar(monkeypatch):
    profile, query, body = REAL[0]
    auth = _device(monkeypatch, profile, query, body)
    _classify(monkeypatch, profile, query, "config")
    text = _read(auth, profile, query, STANDARD)["untrusted_device_output"]
    strict = _read(auth, profile, query, STRICT)
    # The grammar kind is config, not the name of the query.
    assert read_visibility.grammar_kind(profile, query) == "config"
    view = read_visibility.project(profile, query, text)
    expected = disclosure_strict.project("fortios", "config", text)
    assert (view.text, view.coverage) == (expected.text, expected.coverage) == (strict["untrusted_device_output"],
                                                                               "allowlist")
    assert strict["strict_coverage"] == "allowlist"
    disclosure_strict.assert_subset(text, view.text, view, platform="fortios")


def test_config_without_grammar_hides_every_line(monkeypatch):
    _classify(monkeypatch, "linux", "uptime", "config")
    text = " 10:01:02 up 3 days,  2:11,  1 user,  load average: 0.10, 0.05, 0.01\n"
    view = read_visibility.project("linux", "uptime", text)
    assert view.coverage == "none" and len(view.hidden) == len(text.splitlines())
    disclosure_strict.assert_subset(text, view.text, view, platform=core_platform("linux"))


@pytest.mark.parametrize(("profile", "query", "kind"), [
    ("cisco_ios", "ipv4_access_lists", "config"), ("cisco_xe", "snmp_statistics", "config"),
    ("juniper_junos", "radius_servers", "config"), ("juniper_junos_els", "syslog_status", "config"),
    ("exos", "accounts", "config"), ("ruckus_unleashed", "config_settings", "config_settings"),
    ("fabric_engine", "snapshot", "snapshot"), ("fabric_engine", "snapshot_vlan", "snapshot_vlan"),
    ("fabric_engine", "snmp", "config"),
])
def test_grammar_kind_of_config_queries(profile, query, kind):
    assert read_visibility.visibility(profile, query) == "config"
    assert read_visibility.grammar_kind(profile, query) == kind


def test_standard_mode_returns_the_engine_result_unchanged(monkeypatch):
    profile, query, body = REAL[1]
    auth = _device(monkeypatch, profile, query, body)
    direct = engine.ssh_read(auth, profile, query, None, 0, 48_000)
    for mode in (STANDARD, disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "strict",
                                             "devices": {"wire-test": {"disclosure": "standard", "reason": "lab"}}})):
        result = _read(auth, profile, query, mode)
        assert _stable(result) == _stable(direct) and "strict_layer" not in result


def test_strict_pages_have_their_own_snapshot(monkeypatch):
    profile, query, body = REAL[0]
    auth = _device(monkeypatch, profile, query, body)
    _classify(monkeypatch, profile, query, "opaque")
    standard = _pages(auth, profile, query, STANDARD, 1000)
    strict = _pages(auth, profile, query, STRICT, 1000)
    assert len(standard) > 1 and len(strict) > 1
    text = "".join(page["untrusted_device_output"] for page in standard)
    view = read_visibility.project(profile, query, text)
    assert "".join(page["untrusted_device_output"] for page in strict) == view.text
    assert {page["content_sha256"] for page in strict} == {strict[0]["content_sha256"]}
    assert [page["complete"] for page in strict] == [False] * (len(strict) - 1) + [standard[-1]["complete"]]
    assert [page["pagination_source"] for page in strict] == ["fresh"] + ["cached"] * (len(strict) - 1)
    assert all(page["strict_coverage"] == "opaque" for page in strict)
    # A page token belongs to its mode: the standard snapshot does not continue a strict read and the other way.
    with pytest.raises(engine.PaginationRefused):
        _read(auth, profile, query, STRICT, strict[0]["next_offset"], 1000, standard[0]["content_sha256"])
    with pytest.raises(engine.PaginationRefused):
        _read(auth, profile, query, STANDARD, standard[0]["next_offset"], 1000, strict[0]["content_sha256"])
    with pytest.raises(engine.PaginationRefused):
        _read(auth, profile, query, STRICT, strict[0]["next_offset"], 1000, None)
    # A continuation is served from the strict view without a device read while the view is fresh.
    engine._SSH_PAGE_CACHE.clear()
    monkeypatch.setattr(engine, "read_from_device", None)
    again = _read(auth, profile, query, STRICT, strict[0]["next_offset"], 1000, strict[0]["content_sha256"])
    assert again == strict[1]
    read_visibility._VIEWS.clear()
    with pytest.raises(engine.PaginationRefused):
        _read(auth, profile, query, STRICT, strict[0]["next_offset"], 1000, strict[0]["content_sha256"])


def test_a_strict_read_keeps_the_standard_snapshot_of_the_same_text(monkeypatch):
    profile, query = "cisco_ios", "route_table"
    body = (FIXTURES / "real/cisco_ios/iosv_15.9.3M12/route_table.txt").read_text()
    auth = _device(monkeypatch, profile, query, body)
    _classify(monkeypatch, profile, query, "opaque")
    alone = _pages(auth, profile, query, STANDARD, 1000)
    engine._SSH_PAGE_CACHE.clear()
    # A standard read is interleaved with a whole strict read of the same text and continues afterwards.
    first = _read(auth, profile, query, STANDARD, max_bytes=1000)
    strict = _pages(auth, profile, query, STRICT, 1000)
    assert len(alone) > 1 and first["content_sha256"] == alone[0]["content_sha256"]
    assert strict[0]["strict_coverage"] == "opaque"
    pages = [first]
    while pages[-1]["next_offset"] is not None:
        pages.append(_read(auth, profile, query, STANDARD, pages[-1]["next_offset"], 1000, first["content_sha256"]))
    assert [_stable(page) for page in pages] == [_stable(page) for page in alone]


def test_a_view_expires_when_a_session_value_learned_later_occurs_in_it():
    view = read_visibility._View(float("inf"), "interface uplink-7f3a\n", {}, {}, True, frozenset({"known"}))
    read_visibility._store(("key",), view)
    assert read_visibility._load(("key",), ("known", "other")) is view
    assert read_visibility._load(("key",), ("known", "uplink-7f3a")) is None


def test_server_tool_applies_the_mode_of_the_target(monkeypatch):
    profile, query, body = REAL[1]
    auth = _device(monkeypatch, profile, query, body)
    _classify(monkeypatch, profile, query, "opaque")
    monkeypatch.setattr(server, "_paged_auth", lambda *args: auth)
    standard = server.ssh_read("wire-test", profile, query)
    assert "strict_coverage" not in standard and standard["route_database"]
    with disclosure.use(STRICT):
        strict = server.ssh_read("wire-test", profile, query)
    assert strict["strict_coverage"] == "opaque" and "route_database" not in strict
    # Without the gateway input (the worker passes it with every call) the default strict mode applies.
    monkeypatch.setattr(disclosure, "DEFAULT", disclosure.Input(error="missing"))
    assert disclosure.mode("wire-test") == "strict"
    assert server.ssh_read("wire-test", profile, query)["strict_coverage"] == "opaque"


def test_mode_input_is_resolved_for_the_target_and_only_tightened():
    document = {"schema": security_modes.SCHEMA, "disclosure": "standard",
                "devices": {"core-sw-1": {"disclosure": "strict", "reason": "production"}}}
    with disclosure.use(disclosure.parse({"document": document, "error": None, "header": {}})):
        assert (disclosure.mode("lab-fw-1"), disclosure.mode("core-sw-1"), disclosure.mode(None)) == (
            "standard", "strict", "standard")
    with disclosure.use(disclosure.parse({"document": document, "error": None, "header": {"disclosure": "strict"}})):
        assert disclosure.mode("lab-fw-1") == "strict"
    for value in ({"document": document, "header": {"disclosure": "standard"}}, {"document": {"disclosure": "x"}},
                  {"document": document, "other": 1}, "standard", {"document": document, "error": 3}):
        parsed = disclosure.parse(value)
        assert parsed.document is None and parsed.error
        with disclosure.use(parsed):
            assert disclosure.mode("lab-fw-1") == "strict"


# ---- Cisco IOS, IOS XE, NX-OS and Arista EOS: the classes of the catalogue -----------------------------------------

CLASSIFIED = tuple(ssh_read_fixtures.PROFILE_DIRS)


def _of_class(profile, value):
    return sorted(name for name, query in READ_QUERIES[profile].items() if query.visibility == value)


def _usable(profile, query):
    """(path, text) of every capture of the query that holds output of the command."""
    paths = ssh_read_fixtures.captures(profile, READ_QUERIES[profile]).get(query, [])
    texts = [(path, path.read_text(encoding="utf-8", errors="replace")) for path in paths]
    return [(path, text) for path, text in texts if ssh_read_fixtures.usable(text)]


@pytest.mark.parametrize("profile", CLASSIFIED)
def test_cisco_and_arista_queries_have_the_four_classes(profile):
    classes = {value: _of_class(profile, value) for value in VISIBILITY_CLASSES}
    assert sum(map(len, classes.values())) == len(READ_QUERIES[profile])
    assert all(classes[value] for value in ("facts", "config", "log", "opaque"))
    # Only log reads are logs and no probe, listing of sessions or crypto read is shown in strict.
    assert all(name.startswith(("log_", "logging_")) for name in classes["log"])
    for name in ("ping", "traceroute", "users"):
        assert READ_QUERIES[profile].get(name) is None or name in classes["opaque"]
    assert {"hsrp_detail", "vrrp_detail", "ikev1_sa", "ikev2_sa", "ipsec_sa"}.isdisjoint(classes["facts"])
    # The VTP status carries the MD5 digest derived from the VTP password; route maps carry free-text descriptions.
    for name in ("vtp_status", "route_maps", "route_map_counters"):
        assert READ_QUERIES[profile].get(name) is None or name in classes["opaque"]


@pytest.mark.parametrize("profile", CLASSIFIED)
def test_facts_queries_have_a_capture_and_the_standard_hides_nothing_of_it(profile):
    facts = _of_class(profile, "facts")
    assert len(facts) > 40
    without = [name for name in facts if not _usable(profile, name)]
    assert without == []
    # No value of a secret class: the standard read leaves the output of every capture as it is.
    hidden = [path.name for name in facts for path, text in _usable(profile, name)
              if ssh_read_fixtures.hides(profile, name, text)]
    assert hidden == []


@pytest.mark.parametrize("profile", CLASSIFIED)
def test_facts_read_of_a_capture_is_the_standard_read(monkeypatch, profile):
    """The strict read keeps facts output and limits the normalized fields to the page."""
    checked = 0
    for name in _of_class(profile, "facts"):
        if READ_QUERIES[profile][name].slots:
            continue
        for path, text in _usable(profile, name):
            auth = _device(monkeypatch, profile, name, text)
            group = READ_QUERIES[profile][name].group
            auth = replace(auth, device_types=(group,) if group else auth.device_types)
            standard = _read(auth, profile, name, STANDARD)
            strict = _read(auth, profile, name, STRICT)
            engine._SSH_PAGE_CACHE.clear()
            read_visibility._VIEWS.clear()
            assert_facts_page(standard, strict)
            checked += 1
    assert checked > 30


@pytest.mark.parametrize("profile", CLASSIFIED)
def test_config_queries_are_projected_by_the_grammar_of_the_platform(profile):
    platform = core_platform(profile)
    assert platform in disclosure_strict.default_layer().grammars
    queries = _of_class(profile, "config")
    assert queries
    for name in queries:
        text = "\n".join(text for _, text in _usable(profile, name)) or "Name: sample\n"
        view = read_visibility.project(profile, name, text)
        assert view.coverage == "allowlist", name
        disclosure_strict.assert_subset(text, view.text, view, platform=platform)


def _config_captures(profile, name):
    """(label, text) of the real captures of a config query, also those stored under another file name."""
    found = [(path.name, text) for path, text in _usable(profile, name)]
    if profile == "cisco_ios" and name in ("ipv4_access_lists", "ipv6_access_lists"):
        path = FIXTURES / "real/cisco_ios/router-security" / f"iosvl2-acl{name[3]}.out"
        found.append((path.name, path.read_text()))
    if profile == "arista_eos":
        index = json.loads((FIXTURES / "real/arista_eos/eos_management_ceos_4.36.1F/index.json").read_text())
        found += [(label, row["text"]) for label, row in sorted(index.items())
                  if row["query"] == name and row["rc"] == 0 and row["text"].strip()]
    return found


@pytest.mark.parametrize("profile", CLASSIFIED)
def test_config_read_of_a_capture_is_projected_by_the_allowlist(monkeypatch, profile):
    """The real strict read of every capture of a config query without a parameter."""
    platform = core_platform(profile)
    checked = 0
    for name in _of_class(profile, "config"):
        if READ_QUERIES[profile][name].slots:
            continue
        for label, text in _config_captures(profile, name):
            auth = _device(monkeypatch, profile, name, text)
            group = READ_QUERIES[profile][name].group
            auth = replace(auth, device_types=(group,) if group else auth.device_types)
            standard = _read(auth, profile, name, STANDARD)
            strict = _read(auth, profile, name, STRICT)
            engine._SSH_PAGE_CACHE.clear()
            read_visibility._VIEWS.clear()
            assert standard["next_offset"] is None, (name, label)
            text = standard["untrusted_device_output"]
            view = disclosure_strict.assert_projection(platform, "config", text)
            assert (strict["strict_coverage"], strict["untrusted_device_output"]) == ("allowlist", view.text), \
                (name, label)
            checked += 1
    assert checked


# The log reads of the Cisco and Arista profiles; the configuration summaries of logging are opaque.
LOG_QUERIES = {
    "cisco_ios": {"log_messages", "log_warnings", "log_history"},
    "cisco_xe": {"log_messages", "log_warnings", "log_history"},
    "cisco_nxos": {"log_messages", "log_history"},
    "arista_eos": {"log_messages", "log_messages_last", "log_messages_range"},
}


@pytest.mark.parametrize("profile", CLASSIFIED)
def test_log_queries_are_the_log_reads(profile):
    assert set(_of_class(profile, "log")) == LOG_QUERIES[profile]
    for name in ("logging_info", "logging_status"):
        assert READ_QUERIES[profile].get(name) is None or name in _of_class(profile, "opaque")


@pytest.mark.parametrize("profile", CLASSIFIED)
def test_log_queries_are_projected_by_the_log_grammar(profile):
    platform = core_platform(profile)
    assert disclosure_strict.default_layer().grammar(platform, "log") is not None
    text = "Syslog logging: enabled\n%LINK-3-UPDOWN: Interface Ethernet1, changed state to down\n"
    for name in _of_class(profile, "log"):
        view = read_visibility.project(profile, name, text)
        expected = disclosure_strict.project(platform, "log", text)
        assert (view.text, view.coverage) == (expected.text, "log"), name
        assert "Syslog logging" not in view.text
        disclosure_strict.assert_subset(text, view.text, view, platform=platform)


@pytest.mark.parametrize("profile", CLASSIFIED)
def test_log_read_of_a_capture_is_projected_by_the_log_grammar(monkeypatch, profile):
    """The real strict read of every capture of a log query without a parameter."""
    platform = core_platform(profile)
    checked = 0
    for name in _of_class(profile, "log"):
        if READ_QUERIES[profile][name].slots:
            continue
        for path, text in _usable(profile, name):
            auth = _device(monkeypatch, profile, name, text)
            group = READ_QUERIES[profile][name].group
            auth = replace(auth, device_types=(group,) if group else auth.device_types)
            standard = _read(auth, profile, name, STANDARD)
            strict = _read(auth, profile, name, STRICT)
            engine._SSH_PAGE_CACHE.clear()
            read_visibility._VIEWS.clear()
            if standard["ok"] is not True:
                # A capture of an account without the privilege: the device refused the command.
                assert (strict["ok"], strict["status"]) == (False, standard["status"]), (name, path.name)
                refusal = standard.get("untrusted_device_output")
                if isinstance(refusal, str):
                    assert strict["untrusted_device_output"] == disclosure_strict.project(platform, "log", refusal).text
                else:
                    assert "untrusted_device_output" not in strict
                continue
            assert standard["next_offset"] is None, (name, path.name)
            view = disclosure_strict.assert_projection(platform, "log", standard["untrusted_device_output"])
            assert (strict["strict_coverage"], strict["untrusted_device_output"]) == ("log", view.text), \
                (name, path.name)
            assert strict["strict_layer"] == disclosure_strict.strict_layer()
            assert all(key in read_visibility.RESULT_METADATA or key in read_visibility.PAGE_FIELDS
                       or key in ("strict_layer", "strict_coverage", "normalized") for key in strict)
            # Record headers stay: a strict line is a source line or a masked form of it, never only markers.
            assert any(line and line != markers.LOG_BODY for line in view.text.splitlines()), (name, path.name)
            checked += 1
    assert checked


@pytest.mark.parametrize(("profile", "name"), [
    ("linux", "service_logs_recent"), ("fortiadc", "log_files"), ("ruckus_unleashed", "events"),
])
def test_log_of_a_platform_without_log_grammar_is_hidden_like_opaque(profile, name):
    platform = core_platform(profile)
    assert disclosure_strict.default_layer().grammar(platform, "log") is None
    assert READ_QUERIES[profile][name].visibility == "log"
    text = "Dec 10 04:00:01 host sshd[42]: Failed password for netops-check\nDec 10 04:00:02 host kernel: eth0 up\n"
    view = read_visibility.project(profile, name, text)
    assert view.coverage == "opaque"
    assert view.text == (markers.OPAQUE_LINE + "\n") * 2
    disclosure_strict.assert_subset(text, view.text, view, platform=platform)


PAGE = "get telnet\nTelnet Service is disabled\n"


@pytest.mark.parametrize(("record", "page", "kept"), [
    ({"service": "telnet", "enabled": False}, PAGE, {"service": "telnet", "enabled": False}),
    # the page states the opposite
    ({"service": "telnet", "enabled": True}, PAGE, {"service": "telnet"}),
    # the page names the service but not its state, or the state of another service
    ({"service": "telnet", "enabled": False}, "get telnet\n", {"service": "telnet"}),
    ({"service": "http", "enabled": False}, PAGE + "get http\n", {"service": "http"}),
    ({"service": "telnet", "enabled": False}, "get telnet\nHTTP access is disabled\n", {"service": "telnet"}),
    ({"service": "elsewhere", "enabled": False}, PAGE, None),
    ({"enabled": False}, PAGE, None),
    # every other value needs its own text on the page
    ({"service": "telnet", "enabled": False, "user": "SYNTHETIC", "port": 2323, "up": True, "detail": {"up": True}},
     PAGE, {"service": "telnet", "enabled": False, "detail": {}}),
])
def test_a_zoneflex_service_state_needs_its_statement_on_the_page(record, page, kept):
    rule = read_visibility.stated_flags("ruckus_zoneflex", "management_access")
    normalized = {"records": [record], "coverage": {"complete": True}, "ready": False}
    assert read_visibility._normalized_page(normalized, page, rule) == {
        "records": [] if kept is None else [kept], "coverage": {}}
    assert channels.normalized_page(normalized, page, rule) == read_visibility._normalized_page(normalized, page, rule)


def test_only_zoneflex_management_access_has_a_rule_for_its_flags():
    assert [(profile, query) for profile, queries in READ_QUERIES.items() for query in queries
            if read_visibility.stated_flags(profile, query)] == [("ruckus_zoneflex", "management_access")]


def test_a_page_of_the_stp_detail_carries_no_flag_of_another_page(monkeypatch):
    body = (FIXTURES / "real/cisco_ios/iosvl2_15.2.20200924_router_ports/stp_detail.out").read_text()
    auth = _device(monkeypatch, "cisco_ios", "stp_detail", body)

    def flags(result):
        return [(row.get("instance"), key, value) for row in result["normalized"]["records"]
                for key, value in row.items() if isinstance(value, bool)]
    pages = _pages(auth, "cisco_ios", "stp_detail", STRICT, 1_000)
    assert len(pages) > 1
    for page in pages:
        assert_normalized_page(page)
    # the standard page carries root_bridge of all four VLANs; the device prints none of them as true or false
    assert len(flags(_read(auth, "cisco_ios", "stp_detail", STANDARD, max_bytes=1_000))) == 4
    assert [row["instance"] for row in pages[0]["normalized"]["records"] if "instance" in row] == ["VLAN0001"]
    assert [flags(page) for page in pages] == [[]] * len(pages)
