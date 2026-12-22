"""Synthetic regression tests for the FortiOS configuration boundary."""
from __future__ import annotations

import json

import pytest

from netops_admin import plugin_host
from netops_admin import slots
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_admin.errors import Rejected
from test_af2_fortios_redaction import KEY, RedactingFortiOS, _access, _keyed_runtime

CANARY = "synthetic-boundary-marker"


def assert_hidden(snapshot, expected):
    public, marks, tags = fortios_redact.redact(snapshot, KEY, configuration=plugin_host.host().configuration)
    assert CANARY not in public
    assert "set " + expected + " " + fortios_redact.PLACEHOLDER in public
    changed = fortios_redact.public_text(snapshot.replace(CANARY, "synthetic-replacement"), KEY,
                  configuration=plugin_host.host().configuration)
    assert public == changed and public.secret_digest != changed.secret_digest
    assert len(marks) == len(tags) == 1 and next(iter(marks.values())) == "plain"


@pytest.mark.parametrize(("section", "levels", "attribute"), [
    ("switch-controller snmp-community", (), "name"),
    ("switch-controller managed-switch", ("snmp-community",), "name"),
    ("wireless-controller snmp", ("community",), "name"),
    ("wireless-controller snmp", ("community",), "community"),
])
def test_snmp_context(section, levels, attribute):
    tables = (section, *levels)
    snapshot = 'config vdom\nedit "root"\n'
    snapshot += "".join(f'config {table}\nedit "object"\n' for table in tables)
    snapshot += f'set {attribute} "{CANARY}"\n' + "next\nend\n" * (len(tables) + 1)
    assert_hidden(snapshot, attribute)
    assert fortios_redact.plan_refusal(None, None, {attribute: CANARY}, section, levels=levels,
               configuration=plugin_host.host().configuration) == [attribute]


def test_snmp_context_keeps_unrelated_names_and_edit_names():
    snapshot = ('config switch-controller managed-switch\n edit "snmp-community"\n'
                '  set name "switch label"\n next\nend\n'
                'config wireless-controller snmp\n set name "radio label"\nend\n'
                'config firewall address\n edit "office"\n  config community\n'
                '   set name "office label"\n  end\n next\nend\n')
    assert fortios_redact.public_text(snapshot, configuration=plugin_host.host().configuration) == snapshot


@pytest.mark.parametrize(("opening", "closing", "attribute", "value"), [
    ("config system auto-script\nedit job\n", "next\nend\n", "script",
     'set password ' + CANARY + '\nset psk ENC synthetic-opaque'),
    ("config switch-controller custom-command\nedit command\n", "next\nend\n", "command",
     "set passwd " + CANARY),
    ("config wireless-controller apcfg-profile\nedit profile\nconfig command-list\nedit 1\n",
     "next\nend\nnext\nend\n", "value", "set psk " + CANARY),
])
def test_command_context_masks_only_the_secret(opening, closing, attribute, value):
    body = "config vdom\nedit root\nconfig user tacacs+\nedit server\nset key " + CANARY
    body += "\nset server 192.0.2.50\nnext\nend\nnext\nend\n" + value
    snapshot = opening + f'set {attribute} "{body}"\n' + closing
    public = fortios_redact.public_text(snapshot, KEY, configuration=plugin_host.host().configuration)
    assert CANARY not in public and "synthetic-opaque" not in public
    assert "set key <redacted-secret>" in public and "set server 192.0.2.50" in public
    changed = fortios_redact.public_text(snapshot.replace(CANARY, "replacement-value"), KEY,
                  configuration=plugin_host.host().configuration)
    assert changed == public and changed.secret_digest != public.secret_digest


def test_command_context_keeps_unrelated_values():
    snapshot = ("config wireless-controller apcfg-profile\nedit profile\n"
                "set value keep-visible\nnext\nend\n"
                "config system global\nset command keep-visible\nend\n")
    assert fortios_redact.public_text(snapshot, configuration=plugin_host.host().configuration) == snapshot


@pytest.mark.parametrize(("opening", "closing", "attribute"), [
    ("config vpn ipsec manualkey\nedit tunnel\n", "next\nend\n", "authkey"),
    ("config vpn ipsec manualkey\nedit tunnel\n", "next\nend\n", "enckey"),
    ("config vpn ipsec manualkey-interface\nedit tunnel\n", "next\nend\n", "auth-key"),
    ("config vpn ipsec manualkey-interface\nedit tunnel\n", "next\nend\n", "enc-key"),
    ("config system acme\nconfig accounts\nedit account\n", "next\nend\nend\n", "privatekey"),
    ("config user krb-keytab\nedit identity\n", "next\nend\n", "keytab"),
])
def test_key_names_without_enc(opening, closing, attribute):
    assert_hidden(opening + f'set {attribute} "{CANARY}"\n' + closing, attribute)


@pytest.mark.parametrize("attribute", [
    "keepalive", "key-id", "key-type", "keylife", "keylife-type", "keylifekbs", "keylifeseconds",
    "fortitoken-cloud-region",
])
def test_key_name_exceptions_still_hide_enc(attribute):
    snapshot = f"config system global\nset {attribute} visible\nend\n"
    assert fortios_redact.public_text(snapshot, configuration=plugin_host.host().configuration) == snapshot
    encrypted = fortios_redact.public_text(snapshot.replace("visible", "ENC " + CANARY),
                    configuration=plugin_host.host().configuration)
    assert f"set {attribute} {fortios_redact.PLACEHOLDER}" in encrypted and CANARY not in encrypted


@pytest.mark.parametrize(("table", "attribute", "url"), [
    ("system external-resource", "resource", "https://user:" + CANARY + "@example.test/data"),
    ("system external-resource", "resource", "https://example.test/data?token=" + CANARY),
    ("system global", "uri", "//user:" + CANARY + "@example.test/data"),
    ("system global", "url", "https://example.test/data?a=1&KEY=" + CANARY),
    ("system global", "resource", "/data?%73ig=" + CANARY + "#fragment"),
])
def test_credential_urls(table, attribute, url):
    snapshot = f'config {table}\nedit item\nset {attribute} "{url}"\nnext\nend\n'
    assert_hidden(snapshot, attribute)
    assert fortios_redact.plan_refusal(None, None, {attribute: url}, table,
               configuration=plugin_host.host().configuration) == [attribute]


def test_public_url_is_preserved():
    snapshot = ('config system external-resource\nedit item\n'
                'set resource "https://example.test/path/feed?mode=1#sig=metadata"\nnext\nend\n')
    assert fortios_redact.public_text(snapshot, configuration=plugin_host.host().configuration) == snapshot


@pytest.mark.parametrize(("line", "diagnostic", "reason"), [
    ("lab # config system example-table", "system", "fortios_unknown_table"),
    ("config system example-table", "system", "fortios_unknown_table"),
    ('config system example-table "' + CANARY + '"', None, "fortios_unknown_table"),
    ("config system example-" + "x" * 65, None, "fortios_unknown_table"),
    ("config system global " + CANARY, None, "snapshot_secret_unredacted"),
    ("config system password-" + CANARY, None, "fortios_unknown_table"),
])
def test_unknown_table_code_and_local_diagnostic(line, diagnostic, reason, caplog):
    snapshot = line + f"\nset password {CANARY}\nend\n"
    with caplog.at_level("DEBUG", logger="netops_core.plugins.ft.disclosure.fortios_redact"):
        with pytest.raises(Rejected) as caught:
            _access({"get system console": "output              : standard\n", "show": snapshot}).snapshot()
    error = caught.value
    assert error.reason_codes == [reason]
    assert slots.REASON_CODES["fortios_unknown_table"] == "AF2"
    assert "example-table" not in str(error) and CANARY not in str(error)
    records = [record.getMessage() for record in caplog.records if record.name == "netops_core.plugins.ft.disclosure.fortios_redact"]
    assert records == ([diagnostic] if diagnostic else [])
    assert fortios_redact.scrub(f"failed near {CANARY}", snapshot, configuration=plugin_host.host().configuration) == "a FortiOS check failed (details withheld)"


def test_unknown_table_name_stays_out_of_mcp_preview(tmp_path, monkeypatch):
    pytest.importorskip("fastmcp")
    from netops_admin import mcp_server
    from test_mcp_server import arguments, call

    device = RedactingFortiOS()
    runtime = _keyed_runtime(tmp_path, device)
    device.snapshot_extra += ["config system example-table", f"set password {CANARY}", "end"]
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    preview = call("admin_preview", arguments())
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["fortios_unknown_table"]
    serialized = json.dumps(preview)
    assert "example-table" not in serialized and CANARY not in serialized


@pytest.mark.parametrize(("firmware", "volatile"), [
    ("FGT60F 7.6.8 build3744", True),
    ("FGT60F 7.6.9 build3752", True),
    ("FGT80F 8.0.2 build0251", False),
    ("FGT80F 8.0.3 build0253", False),
])
def test_sae_volatile_scope(firmware, volatile):
    template = "config wireless-controller vap\nedit sample\nset sae-password ENC {}\nnext\nend\n"
    first, second = (fortios_redact.public_text(template.format(value), KEY, firmware=firmware,
                         configuration=plugin_host.host().configuration)
                     for value in ("synthetic-first", "synthetic-second"))
    assert first == second and "synthetic-" not in first
    assert (first.secret_digest == second.secret_digest) is volatile
    assert fortios_redact.VOLATILE == {("FGT60F", "7.6.8 build3744", "wireless-controller vap", "sae-password"),
                                       ("FGT60F", "7.6.9 build3752", "wireless-controller vap", "sae-password")}
