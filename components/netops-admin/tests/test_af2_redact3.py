"""Regression tests for FortiOS Admin redaction."""
from __future__ import annotations

import json
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

from approved_apply import approved_apply
from conftest import request_bytes
from netops_admin import plugin_host
from netops_admin import cli, config, engine
from netops_core.plugins.ft.plan import fortios
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_admin.fortinet_execution import exec_fortios, exec_schema_fortios
from netops_admin.errors import Rejected
from netops_admin.request import parse_request
from test_af2_fortios_context import CANARY, assert_hidden
from test_af2_fortios_redaction import KEY, RedactingFortiOS, _access, _keyed_runtime
from test_af2_integration import readers  # noqa: F401 (simulated SSH transport fixture)


@pytest.mark.parametrize(("attribute", "authority"), [
    ("resource", CANARY),
    ("url", CANARY + ":"),
    ("uri", CANARY + "%40fragment"),
    ("resource", "feeduser:raw space " + CANARY),
])
def test_url_with_userinfo_in_authority(attribute, authority):
    url = f"https://{authority}@example.test/"
    snapshot = f'config system external-resource\nedit item\nset {attribute} "{url}"\nnext\nend\n'
    assert_hidden(snapshot, attribute)
    assert fortios_redact.plan_refusal(None, None, {attribute: url}, configuration=plugin_host.host().configuration) == [attribute]


@pytest.mark.parametrize(("attribute", "delimiter"), [
    ("resource", "#"),
    ("url", "/"),
    ("uri", "?"),
])
def test_url_userinfo_with_unescaped_delimiter(attribute, delimiter):
    url = f"https://feeduser:Pa{delimiter}{CANARY}@example.test/feed"
    snapshot = f'config system external-resource\nedit item\nset {attribute} "{url}"\nnext\nend\n'
    assert_hidden(snapshot, attribute)
    assert fortios_redact.plan_refusal(None, None, {attribute: url}, configuration=plugin_host.host().configuration) == [attribute]


@pytest.mark.parametrize("url", [
    "https://@example.test/",
    "https://example.test/path@other.test/",
    "https://example.test/?contact=a@other.test",
    "https://example.test/#a@other.test",
    "https://example.test:8443?to=ops@other.test",
    "http://[2001:db8::7]:8080/feed?to=ops@other.test",
])
def test_url_with_at_sign_outside_the_userinfo_stays_public(url):
    """A structured URL field follows the RFC 3986 rule of uri: an "@" in the path, query or
    fragment, or an empty userinfo, hides nothing; before, any "@" after the scheme hid the whole value."""
    snapshot = f'config system external-resource\nedit item\nset resource "{url}"\nnext\nend\n'
    assert fortios_redact.public_text(snapshot, configuration=plugin_host.host().configuration) == snapshot
    assert fortios_redact.plan_refusal(None, None, {"resource": url},
               configuration=plugin_host.host().configuration) == []


@pytest.mark.parametrize("url", [
    "https://example.test/",
    "https://example.test/feed?format=json#public",
    "https://example.test/feed note@example.test",
])
def test_url_without_at_sign_before_whitespace_stays_public(url):
    snapshot = f'config system external-resource\nedit item\nset resource "{url}"\nnext\nend\n'
    assert fortios_redact.public_text(snapshot, configuration=plugin_host.host().configuration) == snapshot
    assert fortios_redact.plan_refusal(None, None, {"resource": url},
               configuration=plugin_host.host().configuration) == []


@pytest.mark.parametrize("url", [
    f"https://example.test/feed?access_token={CANARY}",
    f"https://example.test/feed?api_key={CANARY}",
    f"https://example.test/feed?apikey={CANARY}",
    f"https://example.test/feed?version=1&X-Amz-Signature={CANARY}",
    f"https://example.test/feed?session_sig={CANARY}",
    f"https://example.test/feed?token[]={CANARY}",
    f"https://example.test/feed?version=1;client_SECRET={CANARY}",
    f"https://example.test/feed?%50ASSWORD_hint={CANARY}",
    f"https://example.test/feed?user_passwd={CANARY}",
    f"https://example.test/feed?pass={CANARY}",
    f"https://example.test/feed;db_pwd={CANARY}/last",
    f"https://example.test/feed?%41uthentication={CANARY}",
    f"https://example.test/feed?session_JWT={CANARY}",
    f"https://example.test/feed?monkey={CANARY}",
    f"https://example.test/feed?keyword={CANARY}",
    f"https://example.test/feed;token={CANARY}/last?version=1#fragment",
    f"/feed;api%5Fkey={CANARY}",
])
def test_credential_parameter_names_in_query_or_path(url):
    snapshot = f'config system external-resource\nedit item\nset resource "{url}"\nnext\nend\n'
    assert_hidden(snapshot, "resource")
    assert fortios_redact.plan_refusal(None, None, {"resource": url},
               configuration=plugin_host.host().configuration) == ["resource"]


@pytest.mark.parametrize("url", [
    "https://example.test/feed;language=en;revision=1?format=json#api_key=fragment",
    "https://example.test/feed?%2574oken=single-decode",
    "https://example.test/feed?hint=access_token",
])
def test_noncredential_url_parameters_stay_public(url):
    snapshot = f'config system external-resource\nedit item\nset resource "{url}"\nnext\nend\n'
    assert fortios_redact.public_text(snapshot, configuration=plugin_host.host().configuration) == snapshot
    assert fortios_redact.plan_refusal(None, None, {"resource": url},
               configuration=plugin_host.host().configuration) == []


@pytest.mark.parametrize("line", [
    f"config system example-table {CANARY}",
    f"lab # config system example-table {CANARY}",
    f"config system example-table \"{CANARY}\"",
    f"config system global\nconfig example-child {CANARY}",
    f"config example-table {CANARY}",
])
def test_unknown_table_does_not_log_unverified_words(line, caplog):
    with caplog.at_level(logging.DEBUG, logger="netops_core.plugins.ft.disclosure.fortios_redact"):
        with pytest.raises(fortios_redact.UnknownTable):
            fortios_redact.public_text(line + "\nend\n", configuration=plugin_host.host().configuration)
    assert not [record for record in caplog.records if record.name == "netops_core.plugins.ft.disclosure.fortios_redact"]


@pytest.mark.parametrize("prefix", ["", "config system global\n"])
def test_unknown_table_diagnostic_logs_only_namespace(prefix, caplog):
    table = "system 8c1f0e9a7b2d" if not prefix else "8c1f0e9a7b2d"
    with caplog.at_level(logging.DEBUG, logger="netops_core.plugins.ft.disclosure.fortios_redact"):
        with pytest.raises(fortios_redact.UnknownTable) as caught:
            fortios_redact.public_text(f"{prefix}config {table}\nend\n",
                configuration=plugin_host.host().configuration)
    assert caught.value.reason_codes == ["fortios_unknown_table"]
    assert [record.getMessage() for record in caplog.records if record.name == "netops_core.plugins.ft.disclosure.fortios_redact"] == ["system"]


@pytest.mark.parametrize("surface", ["cli", "mcp"])
def test_unknown_table_debug_reaches_stderr_only(surface, tmp_path, monkeypatch, capsys):
    device = RedactingFortiOS()
    runtime = _keyed_runtime(tmp_path, device)
    previous = parse_request(request_bytes(request_id="req-diagnostic-baseline", key="unrelated"))
    assert approved_apply(runtime, "lab", previous)["result"] == "confirmed"
    device.snapshot_extra += ["config system example-table", f"set password {CANARY}", "end"]

    logger = logging.getLogger("netops_core.plugins.ft.disclosure.fortios_redact")
    handler = logging.StreamHandler()
    previous_level = logger.level
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    try:
        if surface == "cli":
            monkeypatch.setattr(config, "load_config", lambda path: runtime.config)
            monkeypatch.setattr(cli, "build_runtime", lambda conf: runtime)
            request = tmp_path / "request.json"
            request.write_bytes(request_bytes())
            assert cli.main(["preview", "--config", "unused", "--device", "lab",
                             "--request", str(request)]) == cli.EXIT_REJECTED
            output = capsys.readouterr()
            answer = json.loads(output.out)
        else:
            pytest.importorskip("fastmcp")
            from netops_admin import mcp_server
            from test_mcp_server import arguments, call

            monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
            monkeypatch.setattr(mcp_server, "build_runtime", lambda conf: runtime)
            answer = call("admin_preview", arguments())
            output = capsys.readouterr()
            assert output.out == ""
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous_level)

    assert answer["result"] == "rejected" and answer["reason_codes"] == ["fortios_unknown_table"]
    assert output.err.splitlines() == ["system"]
    audit = (tmp_path / "audit" / "audit.jsonl").read_text()
    assert "req-diagnostic-baseline" in audit
    assert "example-table" not in json.dumps(answer) + audit
    assert CANARY not in json.dumps(answer) + audit + output.err


@pytest.mark.parametrize("line", [
    f"config system global {CANARY}",
    f'config system global "{CANARY}"',
    f"lab # config system global ENC {CANARY}",
    f"config system example-table ENC {CANARY}",
    f"config system example-table \"ENC {CANARY}\"",
    f"config global before-{CANARY}",
    f"config system global\nconfig http-headers {CANARY}",
])
def test_malformed_config_line_keeps_secret_unredacted_code(line):
    with pytest.raises(fortios_redact.SecretUnredacted) as caught:
        fortios_redact.public_text(line + "\nend\n", configuration=plugin_host.host().configuration)
    assert caught.value.reason_codes == ["snapshot_secret_unredacted"]
    assert CANARY not in str(caught.value)


def test_unknown_table_never_falls_back_to_raw(readers):
    snapshot = f"config system example-table\nset password {CANARY}\nend\n"
    base, scoped, set_answers = readers
    set_answers(snapshot.encode())
    for collect, args in [
        (base.snapshot, ()),
        (scoped.snapshot, ()),
        (base.query, ("show",)),
        (base.check_query, ("show",)),
        (scoped.query, ("show",)),
        (scoped._body, (snapshot, False)),
    ]:
        with pytest.raises(type(plugin_host.to_role(fortios_redact.UnknownTable()))) as caught:
            collect(*args)
        assert caught.value.reason_codes == ["fortios_unknown_table"]
        assert CANARY not in str(caught.value)
    guard_access = SimpleNamespace(query=lambda command: scoped.query("show"))
    assert not exec_schema_fortios.safeguard_absent(guard_access, {"change_id": "a" * 32})
    assert fortios_redact.scrub(f"failed near {CANARY}", snapshot, configuration=plugin_host.host().configuration) == "a FortiOS check failed (details withheld)"


def test_unknown_table_in_keyed_account_read_is_refused():
    snapshot = f"config system example-table\nset password {CANARY}\nend\n"
    access = _access({"show system admin": snapshot})
    with pytest.raises(type(plugin_host.to_role(fortios_redact.UnknownTable()))) as caught:
        exec_fortios.account_table(access, KEY)
    assert CANARY not in str(caught.value)


@pytest.mark.parametrize(("section", "level", "attribute"), [
    ("videofilter profile", "filters", "keyword"),
    ("webfilter profile", "web", "keyword-match"),
    ("vpn ssl web user-bookmark", "bookmarks", "keyboard-layout"),
    ("vpn ssl web user-bookmark", "bookmarks", "vnc-keyboard-layout"),
])
def test_measured_keyword_and_keyboard_fields_stay_public_unless_enc(section, level, attribute):
    helper = Path(__file__).resolve().parents[2] / "netops-helper" / "src" / "netops_helper"
    for version in ("7.6.8", "8.0.2"):
        inventory = json.loads((helper / f"config-fortios-{version}.json").read_text())
        assert [[section, level], attribute] in inventory["fields"]
    snapshot = f"config {section}\nedit sample\nconfig {level}\nset {attribute} visible\nend\nnext\nend\n"
    assert fortios_redact.public_text(snapshot, configuration=plugin_host.host().configuration) == snapshot
    assert fortios_redact.plan_refusal(None, None, {attribute: "visible"}, section, levels=(level,),
               configuration=plugin_host.host().configuration) == []
    encrypted = snapshot.replace("visible", "ENC " + CANARY)
    public = fortios_redact.public_text(encrypted, configuration=plugin_host.host().configuration)
    assert f"set {attribute} {fortios_redact.PLACEHOLDER}" in public and CANARY not in public


@pytest.mark.parametrize(("table", "attribute"), [
    ("switch-controller managed-switch/snmp-community", "name"),
    ("wireless-controller snmp/community", "name"),
    ("wireless-controller snmp/community", "community"),
])
def test_profile_rule_7_refuses_nested_snmp_fields_on_create(table, attribute):
    profile = SimpleNamespace(table=table, attributes={})
    snapshot = SimpleNamespace(entries=lambda name: {})
    request = SimpleNamespace(key="1", op="create", changes={attribute: CANARY})
    with pytest.raises(Rejected) as caught:
        plugin_host.family_layer("fortios", "plan.state_fortinet")._fortios_rule_7(profile, snapshot, request)
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"]
    assert CANARY not in str(caught.value)


def test_profile_rule_7_checks_nested_target_in_its_parent_context():
    profile = SimpleNamespace(table="switch-controller managed-switch/snmp-community", attributes={})
    node = fortios.parse_snapshot(f"config snmp-community\nedit 1\nset name {CANARY}\nnext\nend\n")
    snapshot = SimpleNamespace(entries=lambda name: node.section("snmp-community").entries)
    request = SimpleNamespace(key="1", op="update", changes={"status": "enable"})
    with pytest.raises(Rejected) as caught:
        plugin_host.family_layer("fortios", "plan.state_fortinet")._fortios_rule_7(profile, snapshot, request)
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"]
    assert CANARY not in str(caught.value)


def test_nested_profile_keeps_its_path_before_and_after_planning(monkeypatch):
    from test_fortios_dhcp_dns import ADDRESS, DHCP, INTERFACE, MAC, FortiOSG20, ask

    calls = []
    redaction = engine.plugin_host.capability("plan.secrets", "fortios").fortios_redact
    original = redaction.plan_refusal

    def observe(before, after, changes, section, references=(), secret_table=False, levels=(), *, configuration):
        calls.append((section, tuple(levels), after is not None))
        return original(before, after, changes, section, references, secret_table, levels, configuration=configuration)

    monkeypatch.setattr(redaction, "plan_refusal", observe)
    request = ask(DHCP, f"{INTERFACE}@{MAC}", "create", {"ip": ADDRESS})
    plan = engine.build_plan("fortios", FortiOSG20().snapshot().encode(), request)
    assert plan["key"] == "3:1"
    assert calls == [("system dhcp server", ("reserved-address",), False),
                     ("system dhcp server", ("reserved-address",), True)]
