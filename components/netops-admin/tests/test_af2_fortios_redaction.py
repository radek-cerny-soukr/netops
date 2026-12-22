"""one input boundary for FortiOS reads, hashes over the public text, secret tags, plans of 1.0.13.

The canary file of the Auditor holds every secret form the design names (ENC values of many sections, the SNMP
community name, a multi-line private key, free texts with a secret word). No canary may reach a snapshot, a query
answer, a plan, the CLI, a schema plan, the audit log, the journal, MCP or an error.
"""
from __future__ import annotations

from netops_core import api as plugin_api
import contextlib
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import request_bytes
from fake_fortios import FakeFortiOS

from netops_admin import plugin_host
from netops_admin import audit_gate, engine, execute
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_admin.fortinet_execution import exec_fortios
from netops_admin.access import AccessError, DeviceAccess
from netops_admin.errors import Rejected, StateUnreadable
from netops_admin.request import parse_request
from netops_admin.state import Store
from netops_core import vault
from approved_apply import approved_apply, plan_hash
from test_execute import make_runtime

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'

CANARY_FILE = Path(__file__).resolve().parents[2] / "netops-auditor" / "tests" / "fixtures" / "secret_canary.conf"
CANARY = re.compile(r"CANARY-SECRET-\d+")
KEY = b"k" * 32
HEADER = "#config-version=FGT60F-7.6.8-FW-build3744-260929:opmode=1:vdom=0:user=netops-test-rw\n"
# the sections of the canary file that the simulated device does not render itself
CANARY_SECTIONS = ("system api-user", "system snmp community", "system snmp user", "user radius", "user ldap",
                   "vpn ipsec phase1-interface", "wireless-controller vap", "vpn certificate local", "system ha",
                   "system email-server", "router bgp", "system sdn-connector")


def canary_text() -> str:
    return CANARY_FILE.read_text()


def canary_blocks() -> list:
    """The lines of the canary sections a simulated device appends to its show."""
    lines, keep = [], False
    for line in canary_text().splitlines():
        if line.startswith("config "):
            keep = line[len("config "):] in CANARY_SECTIONS
        if keep:
            lines.append(line)
    return lines


def leaks(text: str) -> list:
    return CANARY.findall(text)


# --- the boundary itself ---------------------------------------------------------------

def test_the_canary_file_has_no_secret_left_in_the_public_text():
    public, marks, tags = fortios_redact.redact(canary_text(), KEY, configuration=plugin_host.host().configuration)
    assert leaks(public) == []
    assert "ENC <redacted-secret>" in public and '"original password=<redacted-secret>"' in public
    # rule 1 and 2: the encrypted values are marked enc, the plain SNMP community name and private key plain
    assert marks[("system snmp community/=1", "name")] == "plain"
    assert marks[("system admin/=auditor", "password")] == "enc"
    assert marks[("vpn certificate local/=audit-cert", "private-key")] == "plain"
    assert set(marks.values()) <= {"enc", "plain", "malformed"}
    assert '"shared secret=<redacted-secret>"' in public
    assert '"api token=<redacted-secret>"' in public
    assert len(tags) == len(marks) + 3 and all(re.fullmatch(r"[0-9a-f]{64}", tag) for tag in tags.values())
    assert public.secret_digest and public.marks == marks


def test_two_snapshots_that_differ_only_in_a_secret_have_one_public_text_and_two_secret_digests():
    first = fortios_redact.public_text(canary_text(), KEY, configuration=plugin_host.host().configuration)
    second = fortios_redact.public_text(canary_text().replace("CANARY-SECRET-04", "CANARY-SECRET-99"), KEY,
                 configuration=plugin_host.host().configuration)
    assert str(first) == str(second)
    assert hashlib.sha256(first.encode()).hexdigest() == hashlib.sha256(second.encode()).hexdigest()
    assert first.secret_digest != second.secret_digest
    # the plain SNMP community name is a secret of rule 3 too
    third = fortios_redact.public_text(canary_text().replace("CANARY-SECRET-05", "CANARY-SECRET-55"), KEY,
                configuration=plugin_host.host().configuration)
    assert str(third) == str(first) and third.secret_digest != first.secret_digest


def test_another_key_gives_other_tags_and_no_key_gives_no_digest():
    assert fortios_redact.public_text(canary_text(), KEY, configuration=plugin_host.host().configuration).secret_digest != fortios_redact.public_text(
        canary_text(), b"o" * 32, configuration=plugin_host.host().configuration).secret_digest
    assert fortios_redact.public_text(canary_text(), configuration=plugin_host.host().configuration).secret_digest is None


def test_measured_volatile_values_and_the_own_safeguard_stay_out_of_the_secret_digest():
    # FG-60F 7.6.8 build3744: the VAP sae-password differs between two show of one configuration; only a
    # read of that firmware (its header) leaves it out
    base = fortios_redact.public_text(HEADER + canary_text(), KEY, configuration=plugin_host.host().configuration)
    volatile = fortios_redact.public_text(HEADER + canary_text().replace("CANARY-SECRET-12", "CANARY-SECRET-77"), KEY,
                   configuration=plugin_host.host().configuration)
    assert volatile.secret_digest == base.secret_digest
    guard = ('config system automation-action\n    edit "netops-sg-0123456789ab-a"\n'
             '        set action-type cli-script\n        set script "config firewall address\nset password CANARY-SECRET-94\nend"\n    next\nend\n')
    with_guard = fortios_redact.public_text(HEADER + canary_text() + guard, KEY,
                     configuration=plugin_host.host().configuration)
    # only the objects of the running safeguard (its change id) stay out of the digest
    assert with_guard.secret_digest != base.secret_digest and "set password <redacted-secret>" in with_guard
    assert fortios_redact.observed_digest(with_guard, "0123456789ab" + "0" * 20) == base.secret_digest


@pytest.mark.parametrize("text", [
    'config system admin\n    edit "a"\n        set password "unterminated\n',
    'config system admin\n    edit "a"\n        set comments x \\\n',
    'config system admin\n    edit "a"\n        not a configuration line\n    next\nend\n',
])
def test_unreadable_forms_fail_closed_without_any_part_of_the_text(text):
    with pytest.raises(fortios_redact.SecretUnredacted) as caught:
        fortios_redact.redact(text, KEY, configuration=plugin_host.host().configuration)
    assert caught.value.reason_codes == ["snapshot_secret_unredacted"]
    assert "unterminated" not in str(caught.value) and '"a"' not in str(caught.value)


def test_fortios_80_named_signatures_keep_sections_and_redact_secret_values():
    # FortiOS 8.0.2 show emits empty named signature blocks. Add synthetic values to those headers to verify redaction.
    excerpt = (Path(__file__).parent / "fixtures" / "fortios_80_named_signatures.conf").read_text(encoding="utf-8")
    body = (
        '    set id 42\n'
        '    set password "CANARY-SECRET-80"\n'
        '    set vendor ENC CANARY-SECRET-81\n'
        '    config parameters\n'
        '        edit "example"\n'
        '            set default "CANARY-SECRET-82"\n'
        '        next\n'
        '    end\n'
    )
    public, marks, tags = fortios_redact.redact(excerpt.replace("\nend\n", "\n" + body + "end\n"), KEY,
                              configuration=plugin_host.host().configuration)

    assert leaks(public) == []
    assert public.count("set id 42") == 2
    for family, signature in (("iotd", "Catalog.Č.Example"), ("otdt", "Catalog.Example")):
        table = f"rule {family} {signature}"
        assert f'config rule {family} "{signature}"' in public
        assert marks[(table, "password")] == "plain"
        assert marks[(table, "vendor")] == "enc"
        assert marks[(f"{table}/parameters/=example", "default")] == "plain"
    assert len(tags) == public.count(fortios_redact.PLACEHOLDER) == 6


@pytest.mark.parametrize(("text", "reason"), [
    ('config rule unknown-example "Catalog.Example"\n    set key CANARY-SECRET-83\nend\n', "fortios_unknown_table"),
    ('config rule iotd "Catalog.ENC.Example"\nend\n', "snapshot_secret_unredacted"),
    ('config rule otdt "Catalog.Example" extra\nend\n', "snapshot_secret_unredacted"),
    ('config system global\n    config rule otdt "Catalog.Example"\n    end\nend\n', "snapshot_secret_unredacted"),
])
def test_fortios_80_unknown_or_invalid_signature_sections_fail_closed(text, reason):
    with pytest.raises(plugin_api.SnapshotRejected) as caught:
        fortios_redact.redact(text, KEY, configuration=plugin_host.host().configuration)
    assert caught.value.reason_codes == [reason]
    assert "Catalog" not in str(caught.value) and leaks(str(caught.value)) == []


def test_only_the_four_known_headers_pass():
    text = HEADER + "#conf_file_ver=1\n#buildno=3744\n#global_vdom=1\n#private=CANARY-SECRET-90\nconfig system global\nend\n"
    public = fortios_redact.public_text(text, configuration=plugin_host.host().configuration)
    assert public.splitlines()[:4] == [HEADER.strip(), "#conf_file_ver=1", "#buildno=3744", "#global_vdom=1"]
    assert leaks(public) == []


def test_measured_non_secret_names_and_vault_references_stay_readable():
    text = ("config vpn ipsec phase2-interface\n    edit \"p2\"\n        set keylifeseconds 43200\n"
            "        set keylife 3600\n        set key-id 7\n        set psksecret-ref \"vault-entry\"\n"
            "        set psksecret \"CANARY-SECRET-91\"\n    next\nend\nconfig system global\n"
            "    set fortitoken-cloud-region \"europe\"\n    set reuse-token enable\nend\n")
    public = fortios_redact.public_text(text, configuration=plugin_host.host().configuration)
    for kept in ("keylifeseconds 43200", "keylife 3600", "key-id 7", 'fortitoken-cloud-region "europe"'):
        assert kept in public
    assert 'set psksecret-ref "vault-entry"' in public
    assert "set reuse-token enable" in public
    assert leaks(public) == []


@pytest.mark.parametrize("header", [
    "",
    HEADER,
    "#config-version=FGT80F-8.0.3-FW-build0253-260929:opmode=1:vdom=0:user=netops-test-rw\n",
])
def test_fortios_field_policy_preserves_network_settings_and_public_keys(header):
    text = (
        'config wireless-controller vap\nedit office\n'
        'set gtk-rekey enable\nset ptk-rekey disable\nset mpsk-profile "office-clients"\n'
        'next\nend\n'
        'config system admin\nedit operator\n'
        'set ssh-public-key1 "ssh-ed25519 synthetic-public-key"\n'
        'set ssh-public-key2 "ssh-rsa synthetic-public-key"\nset password-expire disable\n'
        'next\nend\n'
        'config firewall ssh setting\n'
        'set hostkey-ed25519 "public-ssh-host-key"\nset hostkey-rsa2048 "public-rsa-host-key"\nend\n'
        'config user oidc\nedit identity\n'
        'set token-url "https://id.example.test/oauth/token"\nnext\nend\n'
    )
    assert fortios_redact.public_text(header + text, configuration=plugin_host.host().configuration) == header + text


def test_automation_action_keeps_headers_body_and_webhook_while_masking_values():
    text = (
        'config system automation-action\n'
        'edit hook\n'
        'set uri "https://operator:CANARY-SECRET-95@hooks.example.test/notify?token=CANARY-SECRET-96&page=2"\n'
        'set http-body "{\\"site\\": \\"office\\", \\"password\\": \\"CANARY-SECRET-97\\"}"\n'
        'set headers "Cookie: session=CANARY-SECRET-98\nX-Trace: network-check"\n'
        'config http-headers\n'
        'edit 1\nset value "Bearer CANARY-SECRET-93"\nset key "Authorization"\nnext\n'
        'edit 2\nset key "Content-Type"\nset value "application/json"\nnext\n'
        'end\nnext\nend\n'
    )
    public, marks, tags = fortios_redact.redact(text, KEY, configuration=plugin_host.host().configuration)
    assert leaks(public) == [] and not marks
    assert "https://<redacted-secret>@hooks.example.test/notify?token=<redacted-secret>&page=2" in public
    assert "office" in public and "Cookie: <redacted-secret>\nX-Trace: network-check" in public
    assert 'set key "Authorization"' in public and 'set value "Bearer <redacted-secret>"' in public
    assert 'set key "Content-Type"' in public and 'set value "application/json"' in public
    assert {name for _, name in tags} == {"uri", "http-body", "headers", "value"}
    assert fortios_redact.scrub("found CANARY-SECRET-93 and CANARY-SECRET-96", text,
               configuration=plugin_host.host().configuration).count(
        fortios_redact.SECRET) == 2


def test_scrub_removes_every_hidden_value_from_a_message():
    message = "check failed near CANARY-SECRET-04 and CANARY-SECRET-13 (CANARY-SECRET-18) for office-net"
    scrubbed = fortios_redact.scrub(message, canary_text(), configuration=plugin_host.host().configuration)
    assert leaks(scrubbed) == [] and "office-net" in scrubbed


# --- DeviceAccess: the snapshot and every show query ------------------------------------------------

def _access(answers, key=KEY, access=None):
    if access is None:
        access = DeviceAccess.__new__(DeviceAccess)
        access.device = SimpleNamespace(name="fixture", platform="fortios", address="192.0.2.1", port=22, check_address=None)
        access.credential = SimpleNamespace(login="netops-rw")
        access.check_credential = SimpleNamespace(login="netops-check")
    access.read_seconds = None
    access.last_stderr = ""
    access.secret_tag_key = key

    @contextlib.contextmanager
    def session(credential, address=None):
        yield SimpleNamespace(context=None)

    def read(shell, command, seconds, **options):
        return SimpleNamespace(rc=0, stdout=answers[command].encode(), stderr=b"", continuation=False, context=None)

    access._fortinet = session
    access._fortinet_read = read
    return access


def test_the_device_snapshot_and_every_show_answer_are_public():
    snapshot = HEADER + canary_text()
    access = _access({"get system console": "output              : standard\n", "show": snapshot,
                      "show system admin": canary_text(), "get system status": "Hostname: CANARY-SECRET-00\n"})
    public = access.snapshot()
    assert leaks(public) == [] and isinstance(public, fortios_redact.Public)
    assert public.secret_digest == fortios_redact.public_text(snapshot, KEY,
                                       configuration=plugin_host.host().configuration).secret_digest
    assert not hasattr(public, "legacy_match")
    assert leaks(access.query("show system admin")) == []
    assert leaks(access.check_query("show system admin")) == []
    # only show answers are configuration; the internal raw read is for the checks of exec_fortios alone
    assert "CANARY-SECRET-00" in access.query("get system status")
    assert "CANARY-SECRET-01" in access.raw_query("show system admin")
    audited, raw = access.snapshot_for_audit()
    assert audited == public and "CANARY-SECRET-01" in raw


def test_fortios_access_masks_vault_values_in_free_text(monkeypatch):
    device = SimpleNamespace(name="fixture", platform="fortios", address="192.0.2.1", port=22, check_address=None,
                             vault="fixture-vault.json", credential="writer", check_credential="reader")
    store = vault.Vault(device.vault, (
        vault.Credential("writer", "password", "CANARY-SECRET-91", login="netops-rw"),
        vault.Credential("reader", "password", "CANARY-SECRET-92", login="netops-check"),
    ))
    monkeypatch.setattr(vault, "load", lambda path, *, names: store)
    text = ('config system interface\nedit port1\n'
            'set description "uplink 192.0.2.1 CANARY-SECRET-91"\nnext\nend\n'
            'Warning for peer 192.0.2.2: CANARY-SECRET-92\n')
    access = _access({"get system console": "output : standard\n", "show": HEADER + text,
                      "show system interface": text}, access=DeviceAccess(device))

    for public in (access.snapshot(), access.query("show system interface"), access.check_query("show system interface")):
        assert leaks(public) == []
        assert 'set description "uplink 192.0.2.1 <redacted-secret>"' in public
        assert "Warning for peer 192.0.2.2: <redacted-secret>" in public
        assert public.secret_digest != fortios_redact.public_text(text, KEY,
                                           configuration=plugin_host.host().configuration).secret_digest
    assert fortios_redact.scrub("192.0.2.2 CANARY-SECRET-92", "", forbidden=access.fortios_redaction_values,
               configuration=plugin_host.host().configuration) == (
        "192.0.2.2 <redacted-secret>")


PRIVATE_KEY = (f"{_PEM_BEGIN} OPENSSH PRIVATE KEY-----\nCANARY-SECRET-94-key-body\n"
               "-----END OPENSSH PRIVATE KEY-----\n")


@pytest.mark.parametrize(("writer", "reader"), [
    (("password", "CANARY-SECRET-91"), ("password", "CANARY-SECRET-92")),
    (("ssh-key", PRIVATE_KEY), ("api-token", "CANARY-SECRET-93")),
], ids=["passwords", "key-and-token"])
def test_fortios_known_values_agree_between_the_read_and_every_readback(monkeypatch, writer, reader):
    device = SimpleNamespace(name="fixture", platform="fortios", address="192.0.2.1", port=22, check_address=None,
                             vault="fixture-vault.json", credential="writer", check_credential="reader")
    store = vault.Vault(device.vault, (
        vault.Credential("writer", writer[0], writer[1], login="netops-rw"),
        vault.Credential("reader", reader[0], reader[1], login="netops-check" if reader[0] == "password" else None),
    ))
    monkeypatch.setattr(vault, "load", lambda path, *, names: store)
    known = reader[1]
    table = ('config system admin\n    edit "netops-rw"\n        set comments "rotated from %s"\n'
             '        set password ENC SH2-CANARY-SECRET-01\n    next\nend\n' % known)
    text = 'config system interface\nedit port1\nset description "uplink 192.0.2.1 %s"\nnext\nend\n' % known
    access = _access({"get system console": "output : standard\n", "show": HEADER + table + text,
                      "show system admin": table}, access=DeviceAccess(device))
    assert all(isinstance(value, str) and value for value in access.fortios_redaction_values)

    public = access.snapshot()
    assert leaks(public) == [] and known not in public
    assert 'set description "uplink 192.0.2.1 <redacted-secret>"' in public
    # the readbacks of exec_fortios: the administrator table and the audit gate input
    queried = access.query("show system admin")
    read, raw = exec_fortios.account_table(access, KEY)
    assert read == queried and read.secret_digest == queried.secret_digest and known in raw
    assert exec_fortios.audit_source(access, public, HEADER + table + text) == HEADER + table + text
    assert fortios_redact.scrub("peer 192.0.2.2 " + known, HEADER + table, forbidden=access.fortios_redaction_values,
               configuration=plugin_host.host().configuration) == (
        "peer 192.0.2.2 <redacted-secret>")


def test_fortios_scrub_and_redact_ignore_empty_known_values():
    text = HEADER + 'config system interface\nedit port1\nset description "uplink 192.0.2.1"\nnext\nend\n'
    forbidden = (None, "", b"CANARY-SECRET-95", "CANARY-SECRET-96")
    public = fortios_redact.public_text(text, KEY, forbidden=forbidden,
                 configuration=plugin_host.host().configuration)
    assert public == fortios_redact.public_text(text, KEY, configuration=plugin_host.host().configuration)
    assert public.secret_digest == fortios_redact.public_text(text, KEY,
                                       configuration=plugin_host.host().configuration).secret_digest
    assert fortios_redact.scrub("uplink 192.0.2.1 CANARY-SECRET-96", text, forbidden=forbidden,
               configuration=plugin_host.host().configuration) == (
        "uplink 192.0.2.1 <redacted-secret>")


def test_fortios_known_values_decode_bytes_and_refuse_other_types(monkeypatch):
    text = HEADER + 'config system interface\nedit port1\nset description "uplink 192.0.2.1 CANARY-SECRET-97"\nnext\nend\n'
    assert fortios_redact.known_values((None, "", b"", b"CANARY-SECRET-97", bytearray(b"CANARY-SECRET-98"))) == (
        "CANARY-SECRET-97", "CANARY-SECRET-98")
    public = fortios_redact.public_text(text, KEY, forbidden=(b"CANARY-SECRET-97",),
                 configuration=plugin_host.host().configuration)
    assert "CANARY-SECRET-97" not in public and 'set description "uplink 192.0.2.1 <redacted-secret>"' in public
    assert public.secret_digest == fortios_redact.public_text(text, KEY, forbidden=("CANARY-SECRET-97",),
                                       configuration=plugin_host.host().configuration).secret_digest
    assert fortios_redact.scrub("peer CANARY-SECRET-97", text, forbidden=(b"CANARY-SECRET-97",),
               configuration=plugin_host.host().configuration) == (
        "peer <redacted-secret>")
    for unusable in ((b"\xff\xfe",), (97,), (object(),)):
        with pytest.raises((TypeError, UnicodeDecodeError)):
            fortios_redact.public_text(text, KEY, forbidden=unusable,
                configuration=plugin_host.host().configuration)

    # a vault returning bytes: DeviceAccess keeps the decoded text, so the value is still masked
    device = SimpleNamespace(name="fixture", platform="fortios", address="192.0.2.1", port=22, check_address=None,
                             vault="fixture-vault.json", credential="writer", check_credential="reader")

    class BytesCredential:
        def __init__(self, login, value):
            self.login, self.value = login, value

        def use(self):
            return self.value

    credentials = {"writer": BytesCredential("netops-rw", b"CANARY-SECRET-97"),
                   "reader": BytesCredential("netops-check", b"CANARY-SECRET-98")}
    monkeypatch.setattr(vault, "load", lambda path, *, names: SimpleNamespace(credential=credentials.__getitem__))
    access = DeviceAccess(device)
    assert access.fortios_redaction_values == ("CANARY-SECRET-97", "CANARY-SECRET-98")
    credentials["reader"] = BytesCredential("netops-check", b"\xff\xfe")
    with pytest.raises(AccessError):
        DeviceAccess(device)


def test_an_unreadable_snapshot_is_refused_without_its_text():
    access = _access({"get system console": "output              : standard\n",
                      "show": HEADER + 'config system admin\n    edit "a"\n        set password "CANARY-SECRET-01\n'})
    with pytest.raises(Rejected) as caught:
        access.snapshot()
    assert caught.value.reason_codes == ["snapshot_secret_unredacted"] and leaks(str(caught.value)) == []


# --- the state key ------------------------------------------------------------------------------

def test_the_secret_tag_key_is_founded_once_private_and_never_replaced(tmp_path):
    key = Store(tmp_path).secret_tag_key()
    path = tmp_path / "secret-tag.key"
    assert len(key) == 32 and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert Store(tmp_path).secret_tag_key() == key
    # the key is opened on use, so Store itself stays usable for the other adapters
    os.chmod(path, 0o644)
    with pytest.raises(StateUnreadable):
        Store(tmp_path).secret_tag_key()
    os.chmod(path, 0o600)
    path.write_bytes(b"short")
    with pytest.raises(StateUnreadable):
        Store(tmp_path).secret_tag_key()


# --- plans: hashes over public, snapshot_input, secret_digest ----------------------------------------

def _request(**fields):
    return parse_request(request_bytes(**fields))


def _snapshot(text=None, key=KEY):
    return fortios_redact.public_text(HEADER + (text if text is not None else canary_text()), key,
               configuration=plugin_host.host().configuration).encode()


def test_a_fortios_plan_binds_the_input_form_and_the_secret_digest():
    snapshot = _snapshot()
    plan = engine.build_plan("fortios", snapshot, _request())
    assert plan["snapshot_input"] == "redacted-v2" and plan["secret_digest"] == snapshot.secret_digest
    assert plan["snapshot_sha256"] == hashlib.sha256(bytes(snapshot)).hexdigest()
    assert leaks(json.dumps(plan)) == []
    changed = _snapshot(canary_text().replace("CANARY-SECRET-16", "CANARY-SECRET-61"))
    other = engine.build_plan("fortios", changed, _request())
    assert other["snapshot_sha256"] == plan["snapshot_sha256"] and other["rest_sha256"] == plan["rest_sha256"]
    assert other["plan_sha256"] != plan["plan_sha256"]
    assert engine.plan_digest(dict(plan, secret_digest=other["secret_digest"])) == other["plan_sha256"]


def test_verify_compares_the_secrets_of_a_live_read_and_reports_a_file_as_not_compared():
    plan = engine.build_plan("fortios", _snapshot(), _request())
    assert engine.verify(plan, _snapshot(), "before")["secrets"] == "unchanged"
    changed = engine.verify(plan, _snapshot(canary_text().replace("CANARY-SECRET-09", "x")), "before")
    assert changed["result"] == "mismatch" and changed["secrets"] == "changed"
    offline = engine.verify(plan, (HEADER + canary_text()).encode(), "before", offline=True)
    assert offline["result"] == "match" and offline["secrets"] == "not-compared"
    # a live caller without the digest of its read is never a match
    assert engine.verify(plan, (HEADER + canary_text()).encode(), "before")["result"] == "mismatch"


def test_a_batch_and_its_steps_bind_the_secret_digest():
    snapshot = _snapshot()
    batch = parse_request(request_bytes(table="batch", op="update", key="batch", changes=[
        {"table": "firewall address", "op": "create", "key": "batch-a", "changes": {"subnet": "192.0.2.40/32"}},
        {"table": "firewall address", "op": "create", "key": "batch-b", "changes": {"subnet": "192.0.2.41/32"}}]))
    plan, _text = engine.build_batch("fortios", snapshot, batch, device="lab")
    # The released digest belongs to steps recorded before model binding.
    legacy_steps = []
    for step in plan["batch_steps"]:
        legacy = dict(step)
        assert legacy.pop("target_model") == "FortiGate-60F"
        legacy_steps.append(_signed(legacy))
    legacy_batch = _signed(plan, batch_steps=legacy_steps)
    # Keep the plan digest distinct from the synthetic PEM fixture above.
    assert legacy_batch["plan_sha256"] == (
        "69b9396d309abf0293a62155318f3bdd"
        "cc206cc93b9b89510e48f48209d35535"
    )
    assert plan["plan_sha256"] != legacy_batch["plan_sha256"]
    engine._read_plan(legacy_batch)
    assert plan["snapshot_input"] == "redacted-v2" and plan["secret_digest"] == snapshot.secret_digest
    assert all(step["secret_digest"] == snapshot.secret_digest for step in plan["batch_steps"])
    assert engine.plan_digest(dict(plan, secret_digest="0" * 64)) != plan["plan_sha256"]
    engine._read_plan(plan)
    assert engine.verify(plan, snapshot, "before")["result"] == "match"


def _signed(plan, **fields):
    plan = dict(plan, **fields)
    plan["plan_sha256"] = engine.plan_digest(plan)
    return plan


def test_a_plan_with_another_input_form_or_a_new_plan_without_one_is_unreadable():
    plan = engine.build_plan("fortios", _snapshot(), _request())
    # a changed field without its hash is refused by the hash; a consistent plan of an unknown form is unreadable
    with pytest.raises(Rejected):
        engine._read_plan(dict(plan, snapshot_input="raw"))
    for bad in (_signed(plan, snapshot_input="raw"), _signed(plan, secret_digest="xyz")):
        with pytest.raises(StateUnreadable):
            engine._read_plan(bad)
    unmarked = {name: value for name, value in plan.items() if name not in ("snapshot_input", "secret_digest")}
    for old in (_signed(unmarked), _signed(plan, snapshot_input="redacted-v1")):
        with pytest.raises(Rejected, match="new preview") as caught:
            engine._read_plan(old)
        assert caught.value.reason_codes == ["redaction_version_changed"]
        assert old["plan_sha256"] != plan["plan_sha256"]
    for version in ("1.0.13", "1.0.14"):
        with pytest.raises(Rejected, match="new preview") as caught:
            engine._read_plan(_signed(unmarked, admin_version=version))
        assert caught.value.reason_codes == ["plan_changed"]


@pytest.mark.parametrize(("op", "table"), [("clear", "firewall session"), ("save", "startup-config"),
                                         ("update", "runtime"), ("create", "firewall address")])
def test_every_fortios_plan_of_redaction_version_1_needs_a_new_preview(op, table):
    from netops_admin.profiles import RUNTIME_TABLES

    if table == "runtime":
        table = sorted(RUNTIME_TABLES["fortios"])[0]
    marked = {"platform": "fortios", "op": op, "table": table, "admin_version": "1.0.17",
              "snapshot_input": "redacted-v1", "secret_digest": None}
    with pytest.raises(Rejected) as caught:
        engine._read_snapshot_input(marked)
    assert caught.value.reason_codes == ["redaction_version_changed"]
    # Snapshot input checks apply only to operations that use configuration snapshots.
    unmarked = {name: value for name, value in marked.items() if name not in ("snapshot_input", "secret_digest")}
    if op == "create":
        with pytest.raises(Rejected) as caught:
            engine._read_snapshot_input(unmarked)
        assert caught.value.reason_codes == ["redaction_version_changed"]
    else:
        engine._read_snapshot_input(unmarked)


def test_a_change_of_a_secret_text_is_refused():
    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", _snapshot(), _request(changes={"subnet": "192.0.2.30/32",
                                                                    "comment": "the vpn password=CANARY-SECRET-94"}))
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"]


def test_rule_7_names_secret_attributes_but_not_vault_references_or_plain_texts():
    assert fortios_redact.plan_refusal(None, None, {"psksecret": "x", "passwd": "y"},
               configuration=plugin_host.host().configuration) == ["passwd", "psksecret"]
    # only a reference the profile declares (type secret-ref) is no secret
    assert fortios_redact.plan_refusal(None, None, {"psksecret-ref": "vault", "comment": "C:\\temp\\"},
                                       references=("psksecret-ref",),
               configuration=plugin_host.host().configuration) == []
    assert fortios_redact.plan_refusal(None, None, {"psksecret-ref": "vault"},
               configuration=plugin_host.host().configuration) == []
    assert fortios_redact.plan_refusal({"comment": "<redacted-text>"}, None, {},
               configuration=plugin_host.host().configuration) == ["comment"]


def test_a_target_that_holds_a_redacted_value_is_refused():
    text = ('config firewall address\n    edit "secret-host"\n        set comment "api token=CANARY-SECRET-94"\n'
            '        set subnet 192.0.2.50 255.255.255.255\n    next\nend\n')
    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", _snapshot(text), _request(op="update", key="secret-host",
                                                               changes={"subnet": "192.0.2.51/32"}))
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"] and leaks(str(caught.value)) == []


# --- refusal of records of 1.0.13 ---------------------------------------

SNMP = ('config system snmp community\n    edit 1\n        set name "CANARY-SECRET-05"\n    next\nend\n'
        'config firewall address\n    edit "all"\n    next\nend\n')


def _legacy_plan(text, monkeypatch, **fields):
    """A FortiOS plan as Admin 1.0.13 wrote it: hashes over the raw text and no snapshot_input."""
    with monkeypatch.context() as patch:
        patch.setattr(fortios_redact, "public_bytes", lambda raw, **kwargs: raw)
        plan = engine.build_plan("fortios", (HEADER + text).encode(), _request(**fields))
    plan = {name: value for name, value in plan.items() if name not in ("snapshot_input", "secret_digest")}
    plan["admin_version"] = "1.0.13"
    plan["plan_sha256"] = engine.plan_digest(plan)
    return plan


@pytest.mark.parametrize("offline", [True, False])
def test_a_1_0_13_record_is_refused_before_comparison(monkeypatch, offline):
    plan = _legacy_plan(SNMP, monkeypatch)
    raw = HEADER + SNMP
    snapshot = raw.encode() if offline else fortios_redact.public_text(raw, KEY,
                                                configuration=plugin_host.host().configuration).encode()
    with pytest.raises(Rejected, match="new preview") as caught:
        engine.verify(plan, snapshot, "before", offline=offline)
    assert caught.value.reason_codes == ["plan_changed"]
    assert not leaks(str(caught.value))


def test_the_cli_compares_a_file_offline_and_refuses_a_1_0_13_plan(tmp_path, capsys, monkeypatch):
    from netops_admin.cli import EXIT_REJECTED, main

    snapshot = tmp_path / "snapshot.conf"
    snapshot.write_text(HEADER + canary_text())
    request = tmp_path / "request.json"
    request.write_bytes(request_bytes())
    assert main(["plan", "--platform", "fortios", "--snapshot", str(snapshot), "--request", str(request)]) == 0
    output = capsys.readouterr().out
    plan = json.loads(output)
    assert leaks(output) == [] and plan["snapshot_input"] == "redacted-v2" and plan["secret_digest"] is None
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(plan))
    assert main(["verify", "--plan", str(plan_file), "--snapshot", str(snapshot), "--expect", "before"]) == 0
    output = capsys.readouterr().out
    assert json.loads(output)["secrets"] == "not-compared" and leaks(output) == []
    plan_file.write_text(json.dumps(_legacy_plan(SNMP, monkeypatch)))
    assert main(["verify", "--plan", str(plan_file), "--snapshot", str(snapshot), "--expect", "before"]) == EXIT_REJECTED
    output = capsys.readouterr().out
    assert json.loads(output)["reason_codes"] == ["plan_changed"] and leaks(output) == []


# --- schema plans --------------------------------------------------------------------------------------

def test_a_schema_plan_is_built_over_the_public_text_and_a_1_0_13_schema_plan_is_refused_offline():
    from netops_core.plugins.ft.plan import schema_plan
    from test_schema_plan import TEXT, fixture, op

    lib, policy = fixture()
    secret = TEXT.replace('   set as 64512\n', '   set as 64512\n   set password ENC CANARY-SECRET-95\n')
    plan = schema_plan.build(lib, policy, secret, [op()], host=plugin_host.host())
    assert plan["snapshot_input"] == "redacted-v2" and leaks(json.dumps(plan)) == []
    assert schema_plan.verify(lib, plan, secret, "before", host=plugin_host.host())["result"] == "match"
    old = {name: value for name, value in plan.items() if name not in ("snapshot_input", "plan_sha256")}
    old["plan_sha256"] = schema_plan._digest(old)
    with pytest.raises(plugin_api.Rejected) as caught:
        schema_plan.verify(lib, old, secret, "before", host=plugin_host.host())
    assert caught.value.reason_codes == ["redaction_version_changed"]
    with pytest.raises(plugin_api.Rejected) as caught:
        schema_plan.build(lib, policy, secret, [op(changes={"comment": "token=CANARY-SECRET-96"})],
            host=plugin_host.host())
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"] and leaks(str(caught.value)) == []


# --- the whole operation: snapshot, query, audit, journal, MCP, errors ---------------------------------------------

class RedactingFortiOS(FakeFortiOS):
    """The simulated FortiGate behind the input boundary of DeviceAccess: show answers are public, the raw text is
    only reachable through raw_snapshot/raw_query (the internal checks)."""

    secret_tag_key = None

    def __init__(self):
        super().__init__()
        self.snapshot_extra = canary_blocks()
        self.admin_comments = {"netops-rw": "original password=CANARY-SECRET-03"}

    def raw_snapshot(self):
        return FakeFortiOS.snapshot(self)

    def raw_query(self, command):
        return FakeFortiOS.query(self, command)

    def snapshot(self):
        public = fortios_redact.public_text(FakeFortiOS.snapshot(self), self.secret_tag_key,
                     configuration=plugin_host.host().configuration)
        return public

    def query(self, command):
        answer = FakeFortiOS.query(self, command)
        return fortios_redact.public_text(answer, self.secret_tag_key,
                   configuration=plugin_host.host().configuration) if command.startswith("show") else answer

    def check_query(self, command):
        answer = FakeFortiOS.check_query(self, command)
        return fortios_redact.public_text(answer, self.secret_tag_key,
                   configuration=plugin_host.host().configuration) if command.startswith("show") else answer


def _keyed_runtime(tmp_path, device):
    """make_runtime, then the key of the state on the simulated device before its enrollment (execute keys every
    access it opens; the enrollment certificate binds the account fingerprint of a keyed read)."""
    from enrollment_helpers import certify

    runtime = make_runtime(tmp_path, device)
    device.secret_tag_key = runtime.store.secret_tag_key()
    return certify(runtime, device, "lab")


def _everything(tmp_path, *extra):
    texts = [path.read_text(errors="replace") for path in tmp_path.rglob("*") if path.is_file()
             and path.name != "secret-tag.key"]
    return "\n".join([*texts, *(json.dumps(item) for item in extra)])


def test_an_operation_with_canaries_on_the_device_leaks_none_and_the_audit_gate_reads_raw(tmp_path, monkeypatch):
    device = RedactingFortiOS()
    runtime = _keyed_runtime(tmp_path, device)
    assert device.secret_tag_key == runtime.store.secret_tag_key()
    seen = []
    baseline = audit_gate.baseline

    def recording(platform, text, *args, **kwargs):
        seen.append(bool(leaks(text)))
        return baseline(platform, text, *args, **kwargs)

    monkeypatch.setattr(audit_gate, "baseline", recording)
    preview = execute.preview(runtime, "lab", _request())
    assert preview["result"] == "ready", preview
    record = approved_apply(runtime, "lab", _request())
    assert record["result"] == "confirmed", record
    assert seen and all(seen)  # the gate evaluated the unredacted text in memory
    start = [json.loads(line) for line in (tmp_path / "audit" / "audit.jsonl").read_text().splitlines()][0]
    assert start["snapshot_sha256"] == record["plan"]["snapshot_sha256"]
    assert record["plan"]["secret_digest"] == device.snapshot().secret_digest
    assert leaks(_everything(tmp_path, preview, record)) == []


def test_a_secret_that_changes_after_the_preview_is_plan_changed_before_any_write(tmp_path):
    device = RedactingFortiOS()
    runtime = _keyed_runtime(tmp_path, device)
    approved = plan_hash(runtime, "lab", _request())[0]
    device.snapshot_extra = [line.replace("CANARY-SECRET-10", "CANARY-SECRET-81") for line in device.snapshot_extra]
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", _request(), expected_plan_sha256=approved)
    assert caught.value.reason_codes == ["plan_changed"] and leaks(str(caught.value)) == []
    assert "new-host" not in device.addresses


def test_a_baseline_of_1_0_13_is_upgraded_when_the_raw_table_matches(tmp_path):
    from netops_core.plugins.ft.plan import fortios

    device = RedactingFortiOS()
    runtime = _keyed_runtime(tmp_path, device)
    snapshot = device.snapshot()
    legacy = fortios.admin_fingerprint(device.raw_query("show system admin"), snapshot,
                                       immutable_profiles=("super_admin",))
    runtime.store.save_baseline("lab", legacy)
    record = approved_apply(runtime, "lab", _request())
    assert record["result"] == "confirmed" and runtime.store.blocked("lab") is None
    assert runtime.store.baseline("lab") not in (None, legacy)
    runtime.store.save_baseline("lab", "0" * 64)
    with pytest.raises(Rejected):
        approved_apply(runtime, "lab", _request(request_id="req-0002-example", key="other-host"))
    assert runtime.store.blocked("lab") is not None


def test_mcp_preview_and_apply_answers_hold_no_canary(tmp_path, monkeypatch):
    fastmcp = pytest.importorskip("fastmcp")
    from netops_admin import mcp_server
    from test_mcp_server import approved_call, arguments, call

    device = RedactingFortiOS()
    runtime = _keyed_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    preview = call("admin_preview", arguments())
    applied = approved_call(arguments())
    refused = call("admin_preview", arguments(changes={"subnet": "192.0.2.30/32", "comment": "password=CANARY-SECRET-97"},
                                              request_id="req-mcp-0002", key="other-host"))
    assert applied["result"] == "confirmed", applied
    assert refused["result"] == "rejected" and "fortios_redacted_in_plan" in refused["reason_codes"]
    assert fastmcp and leaks(json.dumps([preview, applied, refused])) == []
    assert leaks(_everything(tmp_path)) == []
