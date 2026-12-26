"""FortiOS secret redaction and state regressions through the Admin read and planning entry points."""
from netops_core import api as plugin_api
import hashlib
import json
import sys
from dataclasses import replace
from types import SimpleNamespace

import pytest

from conftest import request_bytes
from fortinet_ssh_fixture import BLOB, PUBLIC_KEY
from netops_admin import plugin_host
from netops_admin import engine
from netops_core.plugins.ft.identity import dialog
from netops_core.plugins.ft.plan import fortios, schema_policy, schema_runtime
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_admin.fortinet_execution import exec_fortios
from netops_admin.access import DeviceAccess, SchemaAccess
from netops_admin.errors import SNAPSHOT_UNREADABLE, Rejected, SnapshotRejected
from netops_admin.request import parse_request
from netops_core import hostkey, schema
from test_af2_fortios_redaction import HEADER, KEY
from test_af2_r2_review import _device_access, _secret_library
from test_af2_r4 import ADDRESS, SERVER_TEXT

SNMP = b'config system snmp community\n    edit 1\n        set name "fixture-secret-1"\n    next\nend\n'
GLOBAL = b'config system global\n    set hostname "fixture"\nend\n'
VDOM = b'config firewall address\n    edit "fixture-vdom"\n        set description "token=fixture-secret-2"\n    next\nend\n'


@pytest.fixture
def readers(tmp_path, monkeypatch, request):
    """Run the actual interactive session against a local, socket-free SSH client."""
    client = tmp_path / "ssh"
    client.write_text(f"#!{sys.executable}\n" + r"""
from pathlib import Path
import os
import sys
import tty

tty.setraw(0)
directory = Path(__file__).parent
scope = None
hostname = (directory / "hostname").read_bytes()

def marker():
    return hostname + (b" (" + scope + b")" if scope else b"") + b" # "

os.write(1, marker())
for line in sys.stdin.buffer:
    command = line.rstrip(b"\n")
    if not command:
        os.write(1, b"\r\n" + marker())
        continue
    output = marker() + command + b"\r\n"
    if command == b"get system status":
        output += (b"Version: FortiGate-VM64-KVM v8.0.0,build0167,260420\r\n"
                   b"Hostname: " + hostname + b"\r\n")
    elif command == b"get system console":
        output += b"output : standard\r\n"
    elif command.startswith(b"config "):
        scope = command.split()[1]
    elif command == b'edit "root"':
        scope = b"root"
    elif command == b"end":
        scope = None
    elif command == b"show full-configuration system vdom-property":
        output += b'config system vdom-property\r\n    edit "root"\r\n    next\r\nend\r\n'
    elif command == b"show":
        output += (directory / ("vdom" if scope == b"root" else "global")).read_bytes()
    else:
        sys.exit(2)
    os.write(1, output + marker())
""")
    client.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    (tmp_path / "hostname").write_text(getattr(request, "param", "fixture"))
    original, grants = _secret_library()
    library_file = tmp_path / "library.json"
    library_file.write_text(json.dumps(original._document))
    library = schema.load(library_file)
    calibration = tmp_path / "calibration.json"
    calibration.write_text(json.dumps({"format": schema_policy.FORMAT, "schema_sha256": library.sha256,
                                       "identity": list(library.identity), "objects": grants.objects}))
    binding = {"library": str(library_file), "schema_sha256": library.sha256, "vdoms": ["root"],
               "calibration": str(calibration), "calibration_sha256": hashlib.sha256(calibration.read_bytes()).hexdigest()}
    device = SimpleNamespace(name="fixture", platform="fortios", address="192.0.2.1",
                             check_address=None, port=22, legacy_ssh=None, host_key=PUBLIC_KEY,
                             host_key_fingerprint=hostkey.fingerprint_of(BLOB), schema=binding,
                             firmware="8.0.0 build0167", protected={})
    base = DeviceAccess.__new__(DeviceAccess)
    base.device = device
    base.credential = SimpleNamespace(login="write", kind="password", use=lambda: "fixture-password")
    base.check_credential = SimpleNamespace(login="check", kind="password", use=lambda: "fixture-password")
    base.secret_tag_key = KEY

    def set_answers(global_answer, vdom_answer=VDOM):
        (tmp_path / "global").write_bytes(global_answer)
        (tmp_path / "vdom").write_bytes(vdom_answer)

    return base, SchemaAccess(base, device), set_answers


def test_transport_removes_prompt_and_echo_from_device_and_schema_reads(readers):
    base, scoped, set_answers = readers
    set_answers(SNMP)
    for reader in (base.query, scoped.query):
        public = reader("show")
        assert public.startswith("config system snmp community\n")
        assert "fixture #" not in public and "fixture-secret-1" not in public
        assert "set name ENC <redacted-secret>" in public


def test_audit_snapshot_uses_the_schema_composition(readers, monkeypatch):
    base, scoped, set_answers = readers
    set_answers(SNMP + GLOBAL)

    def unexpected_base_read():
        pytest.fail("the schema audit must read the declared scopes")

    monkeypatch.setattr(base, "snapshot_for_audit", unexpected_base_read)
    public, raw = exec_fortios.snapshot_for_audit(scoped)
    assert public.startswith("config global\n")
    assert 'config vdom\nedit "root"\n' in public
    assert "fixture-vdom" in public
    assert all(marker not in public and marker in raw for marker in ("fixture-secret-1", "fixture-secret-2"))
    assert exec_fortios.audit_source(scoped, public, raw) == raw


@pytest.mark.parametrize("scope", [None, "root"])
def test_prompted_configuration_survives_schema_composition_and_binds_the_plan(readers, scope):
    _, scoped, set_answers = readers
    request = SimpleNamespace(
        operations=[{"path": "system global", "owners": [], "op": "update", "scope": None,
                     "changes": {"hostname": "new-host"}}],
        request_id="fixture", fingerprint=lambda: "f" * 64, reason="fixture", user_request="fixture",
    )
    snapshots, plans = [], []
    for value in (b"first", b"second"):
        if scope is None:
            section = b"fixture (global) # " + SNMP.replace(b"fixture-secret-1", value)
            set_answers(section + GLOBAL)
            assert scoped.query("show").startswith("config system snmp community\n")
        else:
            section = b"fixture (root) # " + VDOM.replace(b"fixture-secret-2", value)
            set_answers(GLOBAL, section)
        snapshot = scoped.snapshot()
        assert value.decode() in exec_fortios.audit_source(scoped, snapshot)
        assert value.decode() not in snapshot
        snapshots.append(snapshot)
        plans.append(schema_runtime.build(scoped.device, request, snapshot, host=plugin_host.host()))
    assert snapshots[0] == snapshots[1]
    assert snapshots[0].secret_digest != snapshots[1].secret_digest
    assert plans[0]["plan_sha256"] != plans[1]["plan_sha256"]
    assert engine.verify(plans[0], snapshots[1].encode(), "before")["secrets"] == "changed"



def test_schema_preview_and_readbacks_agree_when_a_vault_value_is_in_the_text(readers):
    base, scoped, set_answers = readers
    base.fortios_redaction_values = ("fixture-vault-value-77",)
    vdom = VDOM.replace(b"token=fixture-secret-2", b"uplink fixture-vault-value-77")
    set_answers(SNMP + GLOBAL, vdom)
    assert scoped.fortios_redaction_values == base.fortios_redaction_values
    request = SimpleNamespace(
        operations=[{"path": "system global", "owners": [], "op": "update", "scope": None,
                     "changes": {"hostname": "new-host"}}],
        request_id="fixture", fingerprint=lambda: "f" * 64, reason="fixture", user_request="fixture",
    )
    preview = scoped.snapshot()
    assert "fixture-vault-value-77" not in preview and "uplink <redacted-secret>" in preview
    plan = schema_runtime.build(scoped.device, request, preview, host=plugin_host.host())
    assert plan["secret_digest"] == preview.secret_digest is not None
    # the readbacks: the audit gate input of the schema session and the before check of the engine
    raw = exec_fortios.audit_source(scoped, preview)
    assert "fixture-vault-value-77" in raw
    again = scoped.snapshot()
    assert again == preview and again.secret_digest == preview.secret_digest
    assert engine.verify(plan, again.encode(), "before")["secrets"] == "unchanged"
    # the same read without the known value would differ: the values are passed, not silently left out
    assert fortios_redact.public_text(raw, KEY, preview.firmware, configuration=plugin_host.host().configuration) != preview


@pytest.mark.parametrize("readers", ["community"], indirect=True)
def test_schema_accepts_the_verified_hostname_with_a_secret_word(readers):
    _, scoped, set_answers = readers
    set_answers(b"community (global) # " + GLOBAL)
    assert scoped.query("show") == GLOBAL.decode()
    set_answers(b"other-community (global) # " + GLOBAL)
    with pytest.raises(type(plugin_host.to_role(fortios_redact.SecretUnredacted()))):
        scoped.query("show")


@pytest.mark.parametrize("invalid", [b"\xff", b"\xfe"])
def test_invalid_utf8_from_transport_is_refused(readers, invalid):
    base, scoped, set_answers = readers
    set_answers(SNMP.replace(b"fixture-secret-1", invalid))
    for reader in (scoped.query, base.query):
        with pytest.raises(Rejected, match="UTF-8"):
            reader("show")
    for snapshot in (base.snapshot, scoped.snapshot):
        with pytest.raises(SnapshotRejected, match="UTF-8") as caught:
            snapshot()
        assert caught.value.category == SNAPSHOT_UNREADABLE


def test_invalid_utf8_cannot_pass_the_file_boundary():
    with pytest.raises(plugin_api.Rejected, match="UTF-8"):
        fortios_redact.public_bytes(b"config system global\n    set password \xff\nend\n",
            configuration=plugin_host.host().configuration)


@pytest.mark.parametrize(("answer", "reason"), [
    ("config system global\n", "snapshot_secret_unredacted"),
    ("config system example-table\nend\n", "fortios_unknown_table"),
    ("config system global fixture-value\nend\n", "snapshot_secret_unredacted"),
    ("config firewall address fixture-value\nend\n", "snapshot_secret_unredacted"),
    ("fixture # config system interface fixture-value\nend\n", "snapshot_secret_unredacted"),
    ("config system admin\n    edit fixture\nend\n", "snapshot_secret_unredacted"),
    ("next\n", "snapshot_secret_unredacted"),
    ("end\n", "snapshot_secret_unredacted"),
    ("config system global\nnext\nend\n", "snapshot_secret_unredacted"),
    ("set ENC fixture-value\n", "snapshot_secret_unredacted"),
    ("config system global\n    set ENC fixture-value\nend\n", "snapshot_secret_unredacted"),
])
def test_incomplete_or_unreadable_structure_is_refused_by_fortios_query(answer, reason):
    with pytest.raises(SnapshotRejected) as caught:
        _device_access({"show": answer}).query("show")
    assert caught.value.reason_codes == [reason]
    assert "fixture-value" not in str(caught.value)


def test_enc_can_be_a_single_object_name():
    answer = 'config firewall address6\n    edit "ENC"\n    next\nend\n'
    assert _device_access({"show": answer}).query("show") == answer


@pytest.mark.parametrize("header", [
    "#buildno=3744 ENC fixture-value",
    "#conf_file_ver=1 extra",
    "#global_vdom=1 extra",
    HEADER.partition(":user=")[0] + " ENC fixture-value",
])
def test_malformed_headers_do_not_reach_public_output(header):
    public = _device_access({"show": HEADER + "#buildno=3744\n" + header + "\n"
                             + GLOBAL.decode()}).query("show")
    assert public == HEADER + "#buildno=3744\n" + GLOBAL.decode()


@pytest.mark.parametrize("username", ["netops-test-rw", "Správce sítě", 'Správce "sítě', "fixture ENC fixture-value"])
def test_version_header_preserves_firmware_identity_with_a_literal_username(username):
    identity_header = HEADER.partition(":user=")[0]
    header = f"{identity_header}:user={username}\n"
    public = _device_access({"show": header + GLOBAL.decode()}).query("show")
    expected = HEADER if username == "netops-test-rw" else identity_header + "\n"
    assert public == expected + GLOBAL.decode()
    assert public.firmware == "FGT60F 7.6.8 build3744"


def test_vap_exception_does_not_cover_subtables():
    text = ('config wireless-controller vap\n    edit "fixture"\n'
            '        set sae-password ENC direct\n'
            '        config vlan-pool\n            set sae-password ENC nested\n'
            '        end\n    next\nend\n')
    first, direct, nested = [
        _device_access({"show": HEADER + answer}).query("show")
        for answer in (text, text.replace("ENC direct", "ENC changed"), text.replace("ENC nested", "ENC changed"))
    ]
    assert first == direct == nested
    assert first.secret_digest == direct.secret_digest
    assert first.secret_digest != nested.secret_digest


@pytest.mark.parametrize("wrap", [False, True])
def test_guard_exception_does_not_cover_a_slash_in_a_peer_name(wrap):
    template = ('config system automation-action\n    edit "%s"\n'
                '        set headers "Cookie: %s"\n    next\nend\n')
    guard = "netops-sg-0123456789ab-a"
    digest = []
    for own, peer in (("first", "first"), ("second", "first"), ("first", "second")):
        answer = template % (guard, own) + template % (guard + "/other", peer)
        if wrap:
            answer = "config global\n" + answer + "end\n"
        public = _device_access({"show": answer}).query("show")
        digest.append(fortios_redact.observed_digest(public, "0123456789ab" + "0" * 20))
    assert digest[0] == digest[1]
    assert digest[0] != digest[2]


@pytest.mark.parametrize("key", [None, 123, ["fixture-key"]])
def test_plan_refuses_non_string_keys(key):
    valid = parse_request(request_bytes(table=fortios.DHCP_TABLE, key="quarantine@00:00:5e:00:53:01",
                                        changes={"ip": "192.0.2.220"}))
    snapshot = _device_access({"show": HEADER + SERVER_TEXT % ""}).query("show")
    with pytest.raises(Rejected, match="key must be a string"):
        engine.build_plan("fortios", snapshot.encode(), replace(valid, key=key))


def test_plan_creates_a_reservation_for_an_unused_interface_and_mac():
    key = "quarantine@00:00:5e:00:53:01"
    request = parse_request(request_bytes(table=fortios.DHCP_TABLE, key=key, endpoint_impact=key,
                                          changes={"ip": "192.0.2.220"}))
    snapshot = _device_access({"show": HEADER + SERVER_TEXT % ""}).query("show")
    plan = engine.build_plan("fortios", snapshot.encode(), request)
    assert plan["key"] == "3:1"
    assert plan["predicted"]["before"] is None
    assert plan["predicted"]["after"]["mac"] == "00:00:5e:00:53:01"


@pytest.mark.parametrize("key,code", [
    pytest.param("l3-host", "object_exists", id="l3-host"), pytest.param("L3-HOST", "object_exists", id="L3-HOST"),
])
def test_create_collision_prefers_secret_target_refusal(key, code):
    create = parse_request(request_bytes(table="firewall address", op="create", key=key,
                                         changes={"subnet": "192.0.2.51/32"}))
    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", (HEADER + ADDRESS).encode(), create)
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"]
    assert "CANARY" not in str(caught.value)

    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", (HEADER + ADDRESS.replace("        set psksecret CANARY_42\n", "")).encode(),
                          create)
    assert caught.value.reason_codes == [code]


def test_own_query_preserves_unknown_action_messages():
    command = 'show system admin "fixture"'
    access = _device_access({command: "Unknown action 0\nUnknown action 0 fixture-value\n"})
    assert access.own_query(command) == "Unknown action 0\nUnknown action 0 fixture-value\n"
