"""one input boundary for FortiOS reads, hashes over the public text, secret tags, plans of 1.0.13.

The canary file of the Auditor holds every secret form the design names (ENC values of many sections, the SNMP
community name, a multi-line private key, free texts with a secret word). No canary may reach a snapshot, a query
answer, a plan, the CLI, a schema plan, the audit log, the journal, MCP or an error.
"""
from __future__ import annotations

import contextlib
import dataclasses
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

from netops_admin import audit_gate, engine, exec_fortios, execute, fortios_redact
from netops_admin.access import DeviceAccess
from netops_admin.errors import Rejected, SnapshotRejected, StateUnreadable
from netops_admin.request import parse_request
from netops_admin.state import Store
from approved_apply import approved_apply, plan_hash
from test_execute import make_runtime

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
    public, marks, tags = fortios_redact.redact(canary_text(), KEY)
    assert leaks(public) == []
    assert "ENC <redacted-secret>" in public and '"<redacted-text>"' in public
    # rule 1 and 2: the encrypted values are marked enc, the plain SNMP community name and private key plain
    assert marks[("system snmp community/=1", "name")] == "plain"
    assert marks[("system admin/=auditor", "password")] == "enc"
    assert marks[("vpn certificate local/=audit-cert", "private-key")] == "plain"
    assert set(marks.values()) <= {"enc", "plain", "malformed"}
    # rule 4: the three free texts with a secret word (canaries 03, 18, 19) are redacted as text
    assert public.count('"<redacted-text>"') == 3
    assert len(tags) == len(marks) + 3 and all(re.fullmatch(r"[0-9a-f]{64}", tag) for tag in tags.values())
    assert public.secret_digest and public.marks == marks


def test_two_snapshots_that_differ_only_in_a_secret_have_one_public_text_and_two_secret_digests():
    first = fortios_redact.public_text(canary_text(), KEY)
    second = fortios_redact.public_text(canary_text().replace("CANARY-SECRET-04", "CANARY-SECRET-99"), KEY)
    assert str(first) == str(second)
    assert hashlib.sha256(first.encode()).hexdigest() == hashlib.sha256(second.encode()).hexdigest()
    assert first.secret_digest != second.secret_digest
    # the plain SNMP community name is a secret of rule 3 too
    third = fortios_redact.public_text(canary_text().replace("CANARY-SECRET-05", "CANARY-SECRET-55"), KEY)
    assert str(third) == str(first) and third.secret_digest != first.secret_digest


def test_another_key_gives_other_tags_and_no_key_gives_no_digest():
    assert fortios_redact.public_text(canary_text(), KEY).secret_digest != fortios_redact.public_text(
        canary_text(), b"o" * 32).secret_digest
    assert fortios_redact.public_text(canary_text()).secret_digest is None


def test_measured_volatile_values_and_the_own_safeguard_stay_out_of_the_secret_digest():
    # FG-60F 7.6.8 build3744: the VAP sae-password differs between two show of one configuration; AF2-r4 (L4): only a
    # read of that firmware (its header) leaves it out
    base = fortios_redact.public_text(HEADER + canary_text(), KEY)
    volatile = fortios_redact.public_text(HEADER + canary_text().replace("CANARY-SECRET-12", "CANARY-SECRET-77"), KEY)
    assert volatile.secret_digest == base.secret_digest
    guard = ('config system automation-action\n    edit "netops-sg-0123456789ab-a"\n'
             '        set action-type cli-script\n        set script "config firewall address"\n    next\nend\n')
    with_guard = fortios_redact.public_text(HEADER + canary_text() + guard, KEY)
    # only the objects of the running safeguard (its change id) stay out of the digest
    assert with_guard.secret_digest != base.secret_digest and "set script ENC <redacted-secret>" in with_guard
    assert fortios_redact.observed_digest(with_guard, "0123456789ab" + "0" * 20) == base.secret_digest


@pytest.mark.parametrize("text", [
    'config system admin\n    edit "a"\n        set password "unterminated\n',
    'config system admin\n    edit "a"\n        set comments x \\\n',
    'config system admin\n    edit "a"\n        not a configuration line\n    next\nend\n',
])
def test_unreadable_forms_fail_closed_without_any_part_of_the_text(text):
    with pytest.raises(fortios_redact.SecretUnredacted) as caught:
        fortios_redact.redact(text, KEY)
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
    public, marks, tags = fortios_redact.redact(excerpt.replace("\nend\n", "\n" + body + "end\n"), KEY)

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
    with pytest.raises(SnapshotRejected) as caught:
        fortios_redact.redact(text, KEY)
    assert caught.value.reason_codes == [reason]
    assert "Catalog" not in str(caught.value) and leaks(str(caught.value)) == []


def test_only_the_four_known_headers_pass():
    text = HEADER + "#conf_file_ver=1\n#buildno=3744\n#global_vdom=1\n#private=CANARY-SECRET-90\nconfig system global\nend\n"
    public = fortios_redact.public_text(text)
    assert public.splitlines()[:4] == [HEADER.strip(), "#conf_file_ver=1", "#buildno=3744", "#global_vdom=1"]
    assert leaks(public) == []


def test_measured_non_secret_names_and_vault_references_stay_readable():
    text = ("config vpn ipsec phase2-interface\n    edit \"p2\"\n        set keylifeseconds 43200\n"
            "        set keylife 3600\n        set key-id 7\n        set psksecret-ref \"vault-entry\"\n"
            "        set key \"CANARY-SECRET-91\"\n    next\nend\nconfig system global\n"
            "    set fortitoken-cloud-region \"europe\"\n    set reuse-token CANARY-SECRET-92\nend\n")
    public = fortios_redact.public_text(text)
    for kept in ("keylifeseconds 43200", "keylife 3600", "key-id 7", 'fortitoken-cloud-region "europe"'):
        assert kept in public
    # a *-ref on the device is judged by its name; only rule 7 knows declared references
    assert "set psksecret-ref ENC <redacted-secret>" in public
    assert leaks(public) == []


def test_automation_action_headers_body_and_script_are_secrets_of_their_section():
    text = ('config system automation-action\n    edit "hook"\n        set http-body "{\\"a\\": 1}"\n'
            '        config http-headers\n            edit 1\n                set key "Authorization"\n'
            '                set value "Bearer CANARY-SECRET-93"\n            next\n        end\n    next\nend\n')
    public, marks, _tags = fortios_redact.redact(text, KEY)
    assert leaks(public) == [] and "Authorization" not in public
    assert ("system automation-action/=hook", "http-body") in marks


def test_scrub_removes_every_hidden_value_from_a_message():
    message = "check failed near CANARY-SECRET-04 and CANARY-SECRET-13 (CANARY-SECRET-18) for office-net"
    scrubbed = fortios_redact.scrub(message, canary_text())
    assert leaks(scrubbed) == [] and "office-net" in scrubbed


# --- DeviceAccess: the snapshot and every show query ------------------------------------------------

def _access(answers, key=KEY):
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
    assert public.secret_digest == fortios_redact.public_text(snapshot, KEY).secret_digest
    assert callable(public.legacy_match)
    assert leaks(access.query("show system admin")) == []
    assert leaks(access.check_query("show system admin")) == []
    # only show answers are configuration; the internal raw read is for the checks of exec_fortios alone
    assert "CANARY-SECRET-00" in access.query("get system status")
    assert "CANARY-SECRET-01" in access.raw_query("show system admin")
    assert "CANARY-SECRET-01" in access.raw_snapshot()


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
    return fortios_redact.public_text(HEADER + (text if text is not None else canary_text()), key).encode()


def test_a_fortios_plan_binds_the_input_form_and_the_secret_digest():
    snapshot = _snapshot()
    plan = engine.build_plan("fortios", snapshot, _request())
    assert plan["snapshot_input"] == "redacted-v1" and plan["secret_digest"] == snapshot.secret_digest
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
    assert plan["snapshot_input"] == "redacted-v1" and plan["secret_digest"] == snapshot.secret_digest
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
    with pytest.raises(StateUnreadable):
        engine._read_plan(_signed(unmarked, admin_version="1.0.14"))
    assert engine._read_plan(_signed(unmarked, admin_version="1.0.13"))


def test_a_change_of_a_secret_text_is_refused():
    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", _snapshot(), _request(changes={"subnet": "192.0.2.30/32",
                                                                    "comment": "the vpn password is here"}))
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"]


def test_rule_7_names_secret_attributes_but_not_vault_references_or_plain_texts():
    assert fortios_redact.plan_refusal(None, None, {"psksecret": "x", "passwd": "y"}) == ["passwd", "psksecret"]
    # only a reference the profile declares (type secret-ref) is no secret
    assert fortios_redact.plan_refusal(None, None, {"psksecret-ref": "vault", "comment": "C:\\temp\\"},
                                       references=("psksecret-ref",)) == []
    assert fortios_redact.plan_refusal(None, None, {"psksecret-ref": "vault"}) == ["psksecret-ref"]
    assert fortios_redact.plan_refusal({"comment": "<redacted-text>"}, None, {}) == ["comment"]


def test_a_target_that_holds_a_redacted_value_is_refused():
    text = ('config firewall address\n    edit "secret-host"\n        set comment "api token CANARY-SECRET-94"\n'
            '        set subnet 192.0.2.50 255.255.255.255\n    next\nend\n')
    with pytest.raises(Rejected) as caught:
        engine.build_plan("fortios", _snapshot(text), _request(op="update", key="secret-host",
                                                               changes={"subnet": "192.0.2.51/32"}))
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"] and leaks(str(caught.value)) == []


# --- records of 1.0.13: legacy_match only in a live session ---------------------------------------

SNMP = ('config system snmp community\n    edit 1\n        set name "CANARY-SECRET-05"\n    next\nend\n'
        'config firewall address\n    edit "all"\n    next\nend\n')


def _legacy_plan(text, monkeypatch, **fields):
    """A FortiOS plan as Admin 1.0.13 wrote it: hashes over the raw text and no snapshot_input."""
    with monkeypatch.context() as patch:
        patch.setattr(fortios_redact, "public_bytes", lambda raw: raw)
        plan = engine.build_plan("fortios", (HEADER + text).encode(), _request(**fields))
    plan = {name: value for name, value in plan.items() if name not in ("snapshot_input", "secret_digest")}
    plan["admin_version"] = "1.0.13"
    plan["plan_sha256"] = engine.plan_digest(plan)
    return plan


class RawReader:
    def __init__(self, text):
        self.text = text
        self.secret_tag_key = KEY

    def raw_snapshot(self):
        if self.text is None:
            raise OSError("the session was lost")
        return self.text


def _live(reader):
    public = fortios_redact.public_text(reader.text if reader.text is not None else HEADER, KEY)
    public.legacy_match = lambda plan, expect: exec_fortios.legacy_match(reader, plan, expect)
    return public.encode()


def test_a_1_0_13_record_is_refused_offline_and_compared_by_legacy_match_live(monkeypatch):
    plan = _legacy_plan(SNMP, monkeypatch)
    with pytest.raises(Rejected) as caught:
        engine.verify(plan, (HEADER + SNMP).encode(), "before", offline=True)
    assert caught.value.reason_codes == ["fortios_legacy_plan_offline"]
    reader = RawReader(HEADER + SNMP)
    verdict = engine.verify(plan, _live(reader), "before")
    assert verdict["result"] == "match" and verdict["legacy"] == "match"
    assert "snapshot_sha256" not in verdict and leaks(json.dumps(verdict)) == []
    # the community name (a secret of rule 3) changed: the raw comparison sees it, the result names nothing of it
    reader.text = HEADER + SNMP.replace("CANARY-SECRET-05", "CANARY-SECRET-50")
    verdict = engine.verify(plan, _live(reader), "before")
    assert verdict["result"] == "mismatch" and verdict["legacy"] == "mismatch" and leaks(json.dumps(verdict)) == []
    reader.text = None
    verdict = engine.verify(plan, _live(reader), "before")
    assert verdict["legacy"] == "unreadable" and verdict["result"] == "mismatch"
    assert exec_fortios.legacy_match(SimpleNamespace(), plan, "before") == {"result": "unreadable"}


def test_the_cli_compares_a_file_offline_and_refuses_a_1_0_13_plan(tmp_path, capsys, monkeypatch):
    from netops_admin.cli import EXIT_REJECTED, main

    snapshot = tmp_path / "snapshot.conf"
    snapshot.write_text(HEADER + canary_text())
    request = tmp_path / "request.json"
    request.write_bytes(request_bytes())
    assert main(["plan", "--platform", "fortios", "--snapshot", str(snapshot), "--request", str(request)]) == 0
    output = capsys.readouterr().out
    plan = json.loads(output)
    assert leaks(output) == [] and plan["snapshot_input"] == "redacted-v1" and plan["secret_digest"] is None
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(plan))
    assert main(["verify", "--plan", str(plan_file), "--snapshot", str(snapshot), "--expect", "before"]) == 0
    output = capsys.readouterr().out
    assert json.loads(output)["secrets"] == "not-compared" and leaks(output) == []
    plan_file.write_text(json.dumps(_legacy_plan(SNMP, monkeypatch)))
    assert main(["verify", "--plan", str(plan_file), "--snapshot", str(snapshot), "--expect", "before"]) == EXIT_REJECTED
    output = capsys.readouterr().out
    assert json.loads(output)["reason_codes"] == ["fortios_legacy_plan_offline"] and leaks(output) == []


# --- schema plans (N2, N3, N15) --------------------------------------------------------------------------------------

def test_a_schema_plan_is_built_over_the_public_text_and_a_1_0_13_schema_plan_is_refused_offline():
    from netops_admin import schema_plan
    from test_schema_plan import TEXT, fixture, op

    lib, policy = fixture()
    secret = TEXT.replace('   set as 64512\n', '   set as 64512\n   set password ENC CANARY-SECRET-95\n')
    plan = schema_plan.build(lib, policy, secret, [op()])
    assert plan["snapshot_input"] == "redacted-v1" and leaks(json.dumps(plan)) == []
    assert schema_plan.verify(lib, plan, secret, "before")["result"] == "match"
    old = {name: value for name, value in plan.items() if name not in ("snapshot_input", "plan_sha256")}
    old["plan_sha256"] = schema_plan._digest(old)
    with pytest.raises(Rejected) as caught:
        schema_plan.verify(lib, old, secret, "before")
    assert caught.value.reason_codes == ["fortios_legacy_plan_offline"]
    with pytest.raises(Rejected) as caught:
        schema_plan.build(lib, policy, secret, [op(changes={"comment": "token CANARY-SECRET-96"})])
    assert caught.value.reason_codes == ["fortios_redacted_in_plan"] and leaks(str(caught.value)) == []


# --- the whole operation: snapshot, query, audit, journal, MCP, errors ---------------------------------------------

class RedactingFortiOS(FakeFortiOS):
    """The simulated FortiGate behind the input boundary of DeviceAccess: show answers are public, the raw text is
    only reachable through raw_snapshot/raw_query (the internal checks)."""

    secret_tag_key = None

    def __init__(self):
        super().__init__()
        self.snapshot_extra = canary_blocks()
        self.admin_comments = {"netops-rw": "original password CANARY-SECRET-03"}

    def raw_snapshot(self):
        return FakeFortiOS.snapshot(self)

    def raw_query(self, command):
        return FakeFortiOS.query(self, command)

    def snapshot(self):
        public = fortios_redact.public_text(FakeFortiOS.snapshot(self), self.secret_tag_key)
        public.legacy_match = lambda plan, expect: exec_fortios.legacy_match(self, plan, expect)
        return public

    def query(self, command):
        answer = FakeFortiOS.query(self, command)
        return fortios_redact.public_text(answer, self.secret_tag_key) if command.startswith("show") else answer

    def check_query(self, command):
        answer = FakeFortiOS.check_query(self, command)
        return fortios_redact.public_text(answer, self.secret_tag_key) if command.startswith("show") else answer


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
    from netops_admin import fortios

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
    refused = call("admin_preview", arguments(changes={"subnet": "192.0.2.30/32", "comment": "password CANARY-SECRET-97"},
                                              request_id="req-mcp-0002", key="other-host"))
    assert applied["result"] == "confirmed", applied
    assert refused["result"] == "rejected" and "fortios_redacted_in_plan" in refused["reason_codes"]
    assert fastmcp and leaks(json.dumps([preview, applied, refused])) == []
    assert leaks(_everything(tmp_path)) == []
