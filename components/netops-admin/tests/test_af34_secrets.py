"""FortiOS objects with a vault secret and their undo.

Every operation runs the real path: execute (preview, apply, undo, recover) or the MCP tools -> engine and
secret_object -> the production access.DeviceAccess (one OpenSSH session held per account, the Fortinet dialog) ->
the OpenSSH test client (fortinet_ssh_fixture, which echoes every typed line as the device terminal does) -> the
simulated device (fake_fortios_af34, on fake_fortios_tables and the captured Phase 2 layout of the lab). The vault
returns its entries through access.vault.load as in production; the value is resolved only in the transport.

A canary is a vault value; it must appear nowhere but on the simulated device: not in a preview, a plan, a hash, the
journal, the audit, an answer kept by the access, an error or an MCP answer.
"""
from __future__ import annotations

import itertools
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from fake_fortios_af34 import GROUP, LOCAL, PHASE1, SNMP, VAP, FakeFortiOSAF34, FakeFortiOSAF34Webhook
from fake_fortios_e15 import FakeFortiOSE15
from test_execute import request
from test_fortios_tables_registry import runtime_for  # noqa: F401 (fixture)

from netops_admin import plugin_host
from netops_admin import access, engine, execute, mcp_server, profiles, secret_object
from netops_core.plugins.ft.plan import fortios, fortios_secrets, fortios_tables
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_core.plugins.ft.plan import fortios_tab_wifi
from netops_admin.config import E15_TABLES
from netops_admin.errors import Rejected

REQUESTS = itertools.count(1)
GATEWAY = "af34-gw"
PSK = "Af34-CANARY-psk-7Qm2Zr9Wd4Lb8Nc"
WRAPPED = ("AF34-WRAP-CANARY-" + "k7Qm2Zr9Wd4Lb8Nc" * 8)[:128]
READBACK = Path(__file__).parent / "fixtures" / "fortios_7_6_8_secret_readback"
PHASE1_CHANGES = {"interface": "port2", "ike-version": "2", "remote-gw": "203.0.113.10",
                  "proposal": "aes256-sha256", "dhgrp": "20", "peertype": "any", "net-device": "disable",
                  "authmethod": "psk", "comments": "AF3 test gateway", "psksecret-ref": "VPN_PSK_AF34"}
VAULT = {"VPN_PSK_AF34": PSK, "WIFI_PSK_AF34": "Af34-CANARY-wifi-9xLm", "WIFI_SAE_AF34": "Af34-CANARY-sae-2bQm",
         "USER_PW_AF34": "Af34-CANARY-user-3vTq",
         "SNMP_AUTH_AF34": "Af34-CANARY-auth-5pWz", "SNMP_PRIV_AF34": "Af34-CANARY-priv-8hRk",
         "WRAP_AF34": WRAPPED}


class Crash(BaseException):
    """An interruption of the process (not an Exception: nothing of Admin catches it)."""


def ask(table, key, op, changes, **extra):
    return request(table=table, key=key, op=op, changes=changes, request_id="af34-req-%04d" % next(REQUESTS),
                   reason="AF3/AF4 test", user_request="the operator asked for it", **extra)


def vault_for(monkeypatch, device, entries):
    """access.vault.load as in production: the account credentials and the api-token entries of the secrets."""
    accounts = {alias: SimpleNamespace(login=credential.login, kind="password", use=lambda: "fixture-password")
                for alias, credential in (("rw", device.credential), ("ro", device.check_credential))}

    def credential(name, where=None):
        if name in entries:
            kind = "password" if name.startswith("WRONG_KIND") else "api-token"
            return SimpleNamespace(login=None, kind=kind, use=lambda value=entries[name]: value)
        if name in accounts:
            return accounts[name]
        raise KeyError(name)

    monkeypatch.setattr(access.vault, "load", lambda *_args, **_kw: SimpleNamespace(credential=credential))


def keyed_enrollment(runtime, name="lab"):
    """The enrollment as admin enroll leaves it with the production access: the administrator fingerprint binds the
    tags of the administrator table, which a read without the tag key does not have."""
    from netops_admin import admin_accounts, enrollment
    device = runtime.config.devices[name]
    with access.operation(runtime.access_factory(device)) as held:
        text = held.snapshot()
        accounts = admin_accounts.observe(runtime, execute._adapter("fortios"), held, device, text)
        firmware = engine.adapter_for("fortios").load(text, device.firmware).firmware
    runtime.store.save_enrollment(name, {"protocol": enrollment.PROTOCOL,
                                         "binding": enrollment.binding(device, accounts, firmware, runtime.config),
                                         "firmware": firmware, "change_id": "0" * 32})
    runtime.accesses.clear()


@pytest.fixture
def lab(runtime_for, tmp_path, monkeypatch):  # noqa: F811
    def make(device=None, entries=None, path=None):
        device = device or FakeFortiOSAF34()
        runtime = runtime_for(path or tmp_path, device)
        # the opt-in tables of E15 (1.0.16) are enabled for the tests that build on this lab
        current = runtime.config.devices["lab"]
        runtime.config = replace(runtime.config, devices={"lab": replace(current, opt_in=(*current.opt_in, *E15_TABLES))})
        runtime.vault = dict(VAULT if entries is None else entries)
        vault_for(monkeypatch, device, runtime.vault)
        runtime.simulate_unmeasured_profiles = True  # the live acceptance measures them
        made = []

        def factory(configured):
            item = access.DeviceAccess(configured)
            made.append(item)
            return item

        runtime.access_factory = execute._keyed(factory, runtime.store)  # the tag key, as Runtime gives it
        runtime.accesses = made
        keyed_enrollment(runtime)
        return runtime
    return make


def everything(runtime, tmp_path, *extra):
    """Every text Admin kept or returned: journal, audit, the answers the accesses kept, the given results."""
    texts = [path.read_text(errors="replace") for path in (tmp_path / "state").rglob("*") if path.is_file()
             and path.name != "secret-tag.key"]
    audit = tmp_path / "audit" / "audit.jsonl"
    if audit.exists():
        texts.append(audit.read_text())
    texts.extend(repr(item.last_answers) for item in runtime.accesses)
    texts.extend(json.dumps(item, default=repr) if not isinstance(item, str) else item for item in extra)
    return "\n".join(texts)


def no_canary(runtime, tmp_path, *extra):
    text = everything(runtime, tmp_path, *extra)
    for value in runtime.vault.values():
        assert value not in text
    assert "CANARY" not in text


def created(runtime, table=PHASE1, key=GATEWAY, changes=None):
    changes = dict(PHASE1_CHANGES if changes is None else changes)
    preview = execute.preview(runtime, "lab", ask(table, key, "create", changes))
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "lab", ask(table, key, "create", changes),
                           expected_plan_sha256=preview["plan_sha256"])
    return preview, record


def removal(runtime, record, reason="remove the AF3/AF4 test object"):
    preview = execute.preview_undo(runtime, record["change_id"], reason, issue=True)
    return preview


def steps(record):
    return [step["step"] for step in record["steps"]]


# ------------------------------------------------------------------------------------------- registry and profiles

def test_the_af34_tables_are_registered_with_the_expected_measurements(lab):
    fortios_tables.reset()
    loaded = profiles.load_profiles()
    expected = {PHASE1: ("psksecret",), VAP: ("passphrase", "sae-password"), LOCAL: ("passwd",), SNMP: ("auth-pwd", "priv-pwd"),
                GROUP: ()}
    for table, secret in expected.items():
        item = fortios_tables.hooks(table)
        assert item is not None and item.changeset_step is False and item.secret_attrs == secret
        # 8.0.1+: safeguard_no_rest_inverse, except the Phase 1 update (REST PUT, 1.0.21)
        assert item.rest_verified == (frozenset({"update"}) if table == PHASE1 else frozenset())
        profile = loaded[("fortios", table)]
        assert profile.measured is (table != VAP)
        assert tuple(record.operations for record in profile.measured_evidence) == (
            (("apply",), ("undo",)) if profile.measured else ())
        assert all(record.lab for record in profile.measured_evidence)
    from netops_core.plugins.ft.plan import fortios
    assert fortios.PHASE1_TABLE not in fortios_tables._fortios_tables()  # the only owner is fortios_tab_vpn
    runtime = lab()
    runtime.simulate_unmeasured_profiles = False
    # Admin 1.0.14: the unmeasured VAP profile is not refused for its missing measurement; a wrong hash is.
    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, "lab", ask(VAP, "af34-vap", "create", {
            "ssid": "AF34 lab", "security": "wpa2-only-personal", "passphrase-ref": "WIFI_PSK_AF34",
        }), expected_plan_sha256="0" * 64)
    assert refused.value.reason_codes == ["plan_changed"]
    assert not runtime.lab.device.applied_blocks


# ---- Create objects with vault-backed values ----

def test_a_gateway_is_created_with_the_vault_secret_resolved_only_in_the_transport(lab, tmp_path):
    runtime = lab()
    preview, record = created(runtime)
    assert record["result"] == "confirmed", steps(record)
    assert record["kind"] == "secret-create" and record["secret_confirmed"] == "encrypted-value-set"
    plan = record["plan"]
    assert plan["inverse"] == [] and plan["safeguard_id"] is None and "safeguard" not in record
    assert 'set psksecret "<vault-secret:VPN_PSK_AF34>"' in "\n".join(plan["commands"])
    assert set(plan["secret_tags"]) == {"psksecret"} and plan["secret_refs"] == {"psksecret": "VPN_PSK_AF34"}
    assert preview["commands"] == plan["commands"] and "secret_tags" not in preview
    assert "psksecret" not in plan["predicted"]["after"] and "psksecret-ref" not in plan["predicted"]["after"]
    device = runtime.lab.device
    stored = device.tables[PHASE1].objects[GATEWAY]["attrs"]
    assert stored["psksecret"].startswith("ENC ") and device.plain[(PHASE1, GATEWAY, "psksecret")] == PSK
    assert device.derived[GATEWAY] == {"type": "tunnel", "interface": "port2"}
    # no safeguard: the only block written is the create of the gateway
    assert [block[0] for block in device.applied_blocks] == ["config " + PHASE1]
    assert not device.stitches and not device.actions and not device.triggers
    assert set(record["identity"]) == {"secret", "interface", "versions"}
    assert steps(record)[-2:] == ["change_applied", "identity_journaled"]
    assert engine._read_plan(plan)["plan_sha256"] == plan["plan_sha256"]
    no_canary(runtime, tmp_path, preview, record)


def test_a_wrapped_echo_of_a_128_character_secret_is_hidden_from_every_answer_and_error(lab, tmp_path):
    """The terminal wraps the echo of the line with the value; every answer is cleaned before it is kept, and the
    error of a refused line names no part of the value."""
    runtime = lab()
    assert len(WRAPPED) == 128
    (runtime.lab.directory / "echo-wrap").write_text("60")
    changes = dict(PHASE1_CHANGES, **{"psksecret-ref": "WRAP_AF34"})
    preview, record = created(runtime, changes=changes)
    assert record["result"] == "confirmed", steps(record)
    answers = "\n".join(answer for item in runtime.accesses for answer in item.last_answers)
    assert fortios_redact.SECRET in answers  # the wrapped echo reached the answers and was cleaned
    for size in (16, 24, 40):
        assert not any(WRAPPED[index:index + size] in answers for index in range(0, 128 - size))
    no_canary(runtime, tmp_path, preview, record)
    # a refused line: the device names the line in its error; nothing of the value is in the error or the record
    second = tmp_path / "refused"
    other = lab(entries=VAULT, path=second)
    (other.lab.directory / "echo-wrap").write_text("60")
    (other.lab.directory / "refuse-line").write_text("set psksecret")
    preview2, failed = created(other, key="af34-gw2", changes=changes)
    assert failed["result"] == "unknown" and other.store.blocked("lab")["change_id"] == failed["change_id"]
    assert "change_failed" in steps(failed)
    no_canary(other, second, preview2, failed)


@pytest.mark.parametrize(("value", "code"), [
    ('Af34"quote', "secret_value_unsupported"), ("Af34\\back", "secret_value_unsupported"),
    ("Af34?mark", "secret_value_unsupported"), ("Af34 space", "secret_value_unsupported"),
    ("short", "secret_value_unsupported"), ("x" * 129, "secret_value_unsupported"),
])
def test_a_vault_value_outside_the_profile_alphabet_or_length_is_refused(lab, tmp_path, value, code):
    runtime = lab(entries=dict(VAULT, VPN_PSK_AF34=value))
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES))
    assert preview["result"] == "rejected" and preview["reason_codes"] == [code], preview
    assert value not in json.dumps(preview) and not runtime.lab.device.applied_blocks


@pytest.mark.parametrize("entry", ["VPN_PSK_MISSING", "WRONG_KIND_AF34", "not-a-vault-name"])
def test_an_unusable_vault_reference_is_secret_ref_unusable(lab, entry):
    runtime = lab(entries=dict(VAULT, WRONG_KIND_AF34="Af34-CANARY-wrongkind"))
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "create", dict(PHASE1_CHANGES, **{
        "psksecret-ref": entry})))
    assert preview["result"] == "rejected", preview
    if entry != "not-a-vault-name":
        assert preview["reason_codes"] == ["secret_ref_unusable"]
    assert "CANARY" not in json.dumps(preview) and not runtime.lab.device.applied_blocks


def test_a_vault_change_between_preview_and_apply_is_plan_changed(lab, tmp_path):
    runtime = lab()
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES))
    assert preview["result"] == "ready"
    runtime.vault["VPN_PSK_AF34"] = "Af34-CANARY-rotated-2kJ"
    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, "lab", ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES),
                      expected_plan_sha256=preview["plan_sha256"])
    assert refused.value.reason_codes == ["plan_changed"] and not runtime.lab.device.applied_blocks
    no_canary(runtime, tmp_path, preview, str(refused.value))


def test_a_resolved_line_that_fails_the_profile_is_never_sent(lab, tmp_path, monkeypatch):
    """The transport checks every resolved line before the first one is sent (here a value that bypassed the
    check of the vault read): secret_ref_unusable, nothing sent."""
    # The registry binds load at startup. Corrupt only the values it has already validated.
    init = fortios_secrets.SecretBundle.__init__

    def corrupt(self, refs, values, *, profiles):
        init(self, refs, {entry: "bad" for entry in values}, profiles=profiles)

    monkeypatch.setattr(fortios_secrets.SecretBundle, "__init__", corrupt)
    runtime = lab()
    preview, record = created(runtime)
    assert record["result"] == "rejected" and record["reason_codes"] == ["secret_ref_unusable"], steps(record)
    assert "change_start" in steps(record) and not runtime.lab.device.applied_blocks
    no_canary(runtime, tmp_path, preview, record)


def test_a_target_created_after_the_preview_is_a_conflict_without_a_write(lab, monkeypatch):
    runtime = lab()
    real = secret_object.execute_create

    def concurrent(runtime_, adapter, access_, record, plan, device):
        current = runtime_.lab.device
        current.interfaces.append(GATEWAY)  # another administrator created the interface of that name meanwhile
        runtime_.lab.store(current)
        return real(runtime_, adapter, access_, record, plan, device)

    monkeypatch.setattr(secret_object, "execute_create", concurrent)
    _preview, record = created(runtime)
    assert record["result"] == "rejected" and record["reason_codes"] == ["fortios_derived_object_conflict"]
    assert "change_start" in steps(record) and not runtime.lab.device.applied_blocks


def test_a_plain_readback_is_secret_readback_unverified(lab):
    device = FakeFortiOSAF34()
    device.store_plain = True
    runtime = lab(device)
    _preview, record = created(runtime)
    assert record["result"] == "unknown" and record["reason_codes"] == ["secret_readback_unverified"]
    assert runtime.store.blocked("lab")["change_id"] == record["change_id"]


class FG60FReadback(FakeFortiOSAF34):
    unexpected_transport = False

    def _settle(self):
        super()._settle()
        for table, key, name in ((PHASE1, GATEWAY, "phase1.out"), (LOCAL, "af34-user", "local-user.out")):
            item = self.tables[table].objects.get(key)
            if item is not None:
                attrs = fortios.shown_registered((READBACK / name).read_text(), table, key,
                            requests=plugin_host.host().request)
                if table == PHASE1:
                    item["attrs"]["transport"] = "tcp" if self.unexpected_transport else attrs["transport"]
                else:
                    # Simulate the generated timestamp using the fixture's original public metadata.
                    item["attrs"]["passwd-time"] = attrs["passwd-time"]

    def _derived_lines(self, name):
        if name == GATEWAY and name in self.derived:
            return (READBACK / "derived-interface.out").read_text().splitlines()[1:-1]
        return super()._derived_lines(name)


@pytest.mark.parametrize(("table", "key", "changes"), [
    (PHASE1, GATEWAY, dict(PHASE1_CHANGES, dhgrp="14", comments=None)),
    (LOCAL, "af34-user", {"type": "password", "status": "disable", "passwd-ref": "USER_PW_AF34"}),
])
def test_fortios_768_secret_readback_and_undo(lab, tmp_path, table, key, changes):
    runtime = lab(FG60FReadback())
    _preview, record = created(runtime, table, key, {name: value for name, value in changes.items() if value is not None})
    assert record["result"] == "confirmed", record["reason"]
    assert record["secret_confirmed"] == "encrypted-value-set"
    ready = removal(runtime, record)
    assert ready["commands"] == [f"config {table}", f'    delete "{key}"', "end"]
    assert execute.undo(runtime, record["change_id"], "remove", ready["plan_sha256"])["result"] == "removed"
    no_canary(runtime, tmp_path, record, ready)


SECRET_DELETE_CASES = {
    PHASE1: (GATEWAY, {**PHASE1_CHANGES, "dhgrp": "14"}, f'"{GATEWAY}"'),
    LOCAL: ("undo-user", {"type": "password", "status": "disable", "passwd-ref": "USER_PW_AF34"}, '"undo-user"'),
    SNMP: ("undo-snmp", {"status": "disable", "security-level": "auth-priv", "auth-proto": "sha256",
                          "priv-proto": "aes256", "auth-pwd-ref": "SNMP_AUTH_AF34", "priv-pwd-ref": "SNMP_PRIV_AF34"},
           '"undo-snmp"'),
    VAP: ("undo-vap", {"ssid": "AF3-TEST", "security": "wpa2-only-personal", "passphrase-ref": "WIFI_PSK_AF34"},
          '"undo-vap"'),
    fortios_redact.SNMP_COMMUNITY: ("927", {"name-ref": "SNMP_COMMUNITY", "status": "disable"}, "927"),
}


@pytest.mark.parametrize("table", [name for name, hooks in fortios_tables.registry().items() if hooks.secret_attrs])
def test_secret_table_undo_renders_the_correct_delete_key(lab, tmp_path, monkeypatch, table):
    key, changes, rendered_key = SECRET_DELETE_CASES[table]
    device = FakeFortiOSE15() if table == fortios_redact.SNMP_COMMUNITY else FG60FReadback()
    runtime = lab(device, entries={**VAULT, "SNMP_COMMUNITY": "v2c-CANARY-2D8Qph65jz"})
    runtime.config = replace(runtime.config, mcp_undo=True)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    request = dict(device="lab", table=table, key=key, op="create", changes=changes, request_id="secret-table-undo",
                   reason="Create a test object", user_request="Create an object with a vault reference")
    preview = mcp_server.admin_preview(**request)
    assert preview["result"] == "ready", preview
    result = mcp_server.admin_apply(**request, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed", result
    reason = "Remove the test object"
    back = mcp_server.admin_undo_preview(result["change_id"], reason)
    assert back["result"] == "ready", back
    assert back["commands"] == [f"config {table}", f"    delete {rendered_key}", "end"]
    returned = mcp_server.admin_undo(result["change_id"], reason, back["plan_sha256"])
    assert returned["result"] == "removed", returned
    assert key not in runtime.lab.device.tables[table].objects
    no_canary(runtime, tmp_path, preview, result, back, returned)


def test_secret_readback_reports_the_attribute_without_either_value(lab):
    device = FG60FReadback()
    device.unexpected_transport = True
    _preview, record = created(lab(device))
    assert record["result"] == "unknown"
    assert record["reason"] == "readback after the write: write account differs in transport; check account differs in transport"


def _crash_on_apply(monkeypatch, *, before_write):
    real = access.DeviceAccess.apply

    def apply(self, steps_, spec):
        if before_write:
            raise Crash()
        done = real(self, steps_, spec)
        raise Crash()
        return done  # noqa

    monkeypatch.setattr(access.DeviceAccess, "apply", apply)
    return real


def test_an_interrupted_create_is_unknown_and_recover_only_reads(lab, monkeypatch):
    runtime = lab()
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES))
    real = _crash_on_apply(monkeypatch, before_write=False)
    with pytest.raises(Crash):
        execute.apply(runtime, "lab", ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES),
                      expected_plan_sha256=preview["plan_sha256"])
    monkeypatch.setattr(access.DeviceAccess, "apply", real)
    written = list(runtime.lab.device.applied_blocks)
    settled = execute.recover(runtime, "lab")
    assert [item["result"] for item in settled] == ["unknown"] and runtime.store.blocked("lab") is not None
    assert runtime.lab.device.applied_blocks == written  # recover wrote nothing
    assert GATEWAY in runtime.lab.device.tables[PHASE1].objects  # nothing removed


def test_a_create_whose_first_read_fails_names_the_unreadable_target(lab, monkeypatch):
    runtime = lab()
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES))
    real = secret_object.execute_create

    def unreadable(_self):
        raise access.AccessError("snapshot collection failed: synthetic")

    def meanwhile(*arguments):
        with monkeypatch.context() as patch:
            patch.setattr(access.DeviceAccess, "snapshot", unreadable)
            return real(*arguments)

    monkeypatch.setattr(secret_object, "execute_create", meanwhile)
    record = execute.apply(runtime, "lab", ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES),
                           expected_plan_sha256=preview["plan_sha256"])
    assert (record["result"], record["reason"]) == ("rejected", "the target could not be read before the write")
    assert "target_read_failed" in steps(record) and not runtime.lab.device.applied_blocks
    assert record["reason_codes"] == ["secret_target_read_unreadable"]


def test_a_create_interrupted_before_its_write_recovers_as_rejected(lab, monkeypatch):
    runtime = lab()
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES))
    real = _crash_on_apply(monkeypatch, before_write=True)
    with pytest.raises(Crash):
        execute.apply(runtime, "lab", ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES),
                      expected_plan_sha256=preview["plan_sha256"])
    monkeypatch.setattr(access.DeviceAccess, "apply", real)
    settled = execute.recover(runtime, "lab")
    assert [(item["result"], item["reason_codes"]) for item in settled] == [
        ("rejected", ["interrupted_before_mutation"])]
    assert not runtime.lab.device.applied_blocks and runtime.store.blocked("lab") is None


def test_a_direct_delete_a_rotation_and_a_secret_value_are_refused(lab):
    runtime = lab()
    _preview, record = created(runtime)
    assert record["result"] == "confirmed"
    delete = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "delete", {}))
    assert delete["reason_codes"] == ["secret_object_delete_refused"]
    rotate = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "update", {"psksecret-ref": "VPN_PSK_AF34"}))
    assert rotate["reason_codes"] == ["secret_change_unsupported"]
    value = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "update", {"psksecret": "Af34-CANARY-direct"}))
    assert value["reason_codes"] == ["fortios_redacted_in_plan"] and "CANARY" not in json.dumps(value)


def test_on_8_0_2_every_operation_of_the_gateway_is_refused_before_any_write(lab):
    runtime = lab(FakeFortiOSAF34Webhook())
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES))
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["safeguard_no_rest_inverse"]
    assert not runtime.lab.device.applied_blocks


# ---- Restore an omitted secret or a removed object ----

def test_an_update_of_the_dh_groups_and_its_undo_never_carry_the_secret_and_renew_the_identity(lab, tmp_path):
    # 1.0.21: a gateway update changes only proposal and dhgrp (comments are refused, test_fortios_ipsec_update)
    runtime = lab()
    _preview, record = created(runtime)
    device = runtime.lab.device
    cipher = device.tables[PHASE1].objects[GATEWAY]["attrs"]["psksecret"]
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "update", {"dhgrp": "21"}))
    assert preview["result"] == "ready", preview
    updated = execute.apply(runtime, "lab", ask(PHASE1, GATEWAY, "update", {"dhgrp": "21"}),
                            expected_plan_sha256=preview["plan_sha256"])
    assert updated["result"] == "confirmed", steps(updated)
    plan = updated["plan"]
    text = json.dumps([plan["commands"], plan["inverse"], plan["predicted"]])
    assert "psksecret" not in text and "<redacted-" not in text
    assert runtime.lab.device.tables[PHASE1].objects[GATEWAY]["attrs"]["psksecret"] == cipher
    versions = runtime.store.operation(record["change_id"])["identity"]["versions"]
    assert [item["change_id"] for item in versions] == [record["change_id"], updated["change_id"]]
    assert versions[-1]["state"]["dhgrp"] == "21"
    back = execute.preview_undo(runtime, updated["change_id"], "return the DH groups", issue=True)
    assert back["result"] == "ready", back
    returned = execute.undo(runtime, updated["change_id"], "return the DH groups", back["plan_sha256"])
    assert returned["result"] == "confirmed", steps(returned)
    for ordinary in (updated, returned):
        assert ordinary["plan"]["safeguard_id"] == ordinary["change_id"]
    assert "psksecret" not in json.dumps([returned["plan"]["commands"], returned["plan"]["inverse"]])
    assert runtime.lab.device.tables[PHASE1].objects[GATEWAY]["attrs"]["psksecret"] == cipher
    versions = runtime.store.operation(record["change_id"])["identity"]["versions"]
    assert len(versions) == 3 and versions[-1]["state"] == record["plan"]["predicted"]["after"]
    ready = removal(runtime, record)
    assert ready["result"] == "ready", ready
    no_canary(runtime, tmp_path, preview, updated, back, returned, ready)


def test_a_secret_written_again_outside_netops_is_secret_object_changed(lab):
    runtime = lab()
    _preview, record = created(runtime)
    device = runtime.lab.device
    device.reencrypt(PHASE1, GATEWAY, "psksecret")
    runtime.lab.store(device)
    refused = removal(runtime, record)
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["secret_object_changed"]
    assert "by hand outside NetOps" in refused["reasons"][0]
    assert len(runtime.lab.device.applied_blocks) == 1
    with pytest.raises(Rejected) as again:
        execute.undo(runtime, record["change_id"], "remove", "0" * 64)
    assert again.value.reason_codes == ["secret_object_changed"]
    assert runtime.store.operation(record["change_id"])["result"] == "confirmed"  # the record stays


# ---- Object references ----

@pytest.mark.parametrize("reference", ["zone", "phase2"])
def test_a_gateway_or_its_interface_named_elsewhere_is_in_use(lab, reference):
    runtime = lab()
    _preview, record = created(runtime)
    device = runtime.lab.device
    if reference == "zone":
        device.zones["af34-zone"] = ["port1", GATEWAY]  # the tunnel interface as a member of a system zone
    else:
        device.add_phase2("af34-p2", GATEWAY)  # the captured selector of the lab on the new gateway
    runtime.lab.store(device)
    refused = removal(runtime, record)
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["fortios_derived_object_in_use"], refused
    assert len(runtime.lab.device.applied_blocks) == 1


def test_a_reference_that_appears_after_the_preview_stops_the_delete(lab, monkeypatch):
    runtime = lab()
    _preview, record = created(runtime)
    ready = removal(runtime, record)
    real = secret_object._execute_remove

    def meanwhile(ex, runtime_, access_, record_, plan, original, stored, reason):
        current = runtime_.lab.device
        current.zones["af34-zone"] = [GATEWAY]
        runtime_.lab.store(current)
        return real(ex, runtime_, access_, record_, plan, original, stored, reason)

    monkeypatch.setattr(secret_object, "_execute_remove", meanwhile)
    attempt = execute.undo(runtime, record["change_id"], "remove", ready["plan_sha256"])
    assert attempt["result"] == "rejected" and attempt["reason_codes"] == ["fortios_derived_object_in_use"]
    assert GATEWAY in runtime.lab.device.tables[PHASE1].objects and len(runtime.lab.device.applied_blocks) == 1


# ---- Remove objects with vault-backed secrets ----

def test_the_undo_removes_the_gateway_and_its_interface_then_is_done(lab, tmp_path):
    runtime = lab()
    runtime.simulate_unmeasured_profiles = False
    _preview, record = created(runtime)
    ready = removal(runtime, record)
    assert ready["result"] == "ready" and ready["kind"] == "secret-remove", ready
    assert ready["return_mechanism"] == "irreversible" and ready["safeguard_seconds"] is None
    assert ready["request_id"] == "undo-%s" % record["change_id"] and ready["commands"] == [
        "config " + PHASE1, '    delete "%s"' % GATEWAY, "end"]
    removed = execute.undo(runtime, record["change_id"], "remove the gateway", ready["plan_sha256"])
    assert removed["result"] == "removed", steps(removed)
    assert removed["kind"] == "secret-remove" and removed["plan"]["inverse"] == []
    assert removed["plan"]["safeguard_id"] is None and "safeguard" not in removed
    assert steps(removed)[:3] == ["removal_boundary", "change_start", "change_applied"]
    device = runtime.lab.device
    assert GATEWAY not in device.tables[PHASE1].objects and GATEWAY not in device.derived
    # the same approved hash again: the result of that attempt; a new preview: undo_already_done
    assert execute.undo(runtime, record["change_id"], "again", ready["plan_sha256"])["change_id"] == removed["change_id"]
    with pytest.raises(Rejected) as done:
        removal(runtime, record)
    assert done.value.reason_codes == ["undo_already_done"]
    with pytest.raises(Rejected) as twice:
        execute.undo(runtime, removed["change_id"], "undo of the removal", "0" * 64)
    assert twice.value.reason_codes == ["undo_not_applicable"]
    assert runtime.store.blocked("lab") is None
    no_canary(runtime, tmp_path, ready, removed)


def test_the_undo_without_the_hash_is_refused_also_for_the_cli(lab):
    runtime = lab()
    _preview, record = created(runtime)
    with pytest.raises(Rejected) as refused:
        execute.undo(runtime, record["change_id"], "remove the gateway")  # admin undo without --expect-plan-sha256
    assert refused.value.reason_codes == ["secret_undo_hash_required"] and len(runtime.lab.device.applied_blocks) == 1


def test_a_refused_delete_is_not_removed_and_the_next_attempt_has_its_number(lab):
    runtime = lab()
    _preview, record = created(runtime)
    # the device refuses the delete line (Command fail) without a visible reference
    (runtime.lab.directory / "refuse-line").write_text('delete "%s"' % GATEWAY)
    ready = removal(runtime, record)
    first = execute.undo(runtime, record["change_id"], "remove", ready["plan_sha256"])
    assert first["result"] == "not_removed", steps(first)
    assert runtime.store.blocked("lab") is None and GATEWAY in runtime.lab.device.tables[PHASE1].objects
    (runtime.lab.directory / "refuse-line").unlink()
    second = removal(runtime, record)
    assert second["request_id"] == "undo-%s-2" % record["change_id"] and second["plan_sha256"] != ready["plan_sha256"]
    done = execute.undo(runtime, record["change_id"], "remove", second["plan_sha256"])
    assert done["result"] == "removed" and done["request_id"] == second["request_id"]


@pytest.mark.parametrize(("before_write", "foreign", "result"), [
    (False, False, "removed"), (True, False, "not_removed"), (True, True, "unknown")])
def test_an_interrupted_removal_recovers_by_reading_only(lab, monkeypatch, before_write, foreign, result):
    runtime = lab()
    _preview, record = created(runtime)
    ready = removal(runtime, record)
    real = _crash_on_apply(monkeypatch, before_write=before_write)
    with pytest.raises(Crash):
        execute.undo(runtime, record["change_id"], "remove", ready["plan_sha256"])
    monkeypatch.setattr(access.DeviceAccess, "apply", real)
    if foreign:
        device = runtime.lab.device
        device.tables[PHASE1].objects[GATEWAY]["attrs"]["comments"] = "changed outside"
        runtime.lab.store(device)
    written = list(runtime.lab.device.applied_blocks)
    settled = execute.recover(runtime, "lab")
    assert [item["result"] for item in settled] == [result]
    assert runtime.lab.device.applied_blocks == written
    assert (runtime.store.blocked("lab") is not None) == (result == "unknown")


def test_an_unreadable_snapshot_refuses_the_removal_preview(lab):
    runtime = lab()
    _preview, record = created(runtime)
    device = runtime.lab.device
    device.snapshot_extra = ['config system automation-action', '    edit "x"',
                             '        set script "unterminated', '    next', 'end']
    runtime.lab.store(device)
    refused = removal(runtime, record)
    assert refused["result"] == "rejected" and len(runtime.lab.device.applied_blocks) == 1


# ------------------------------------------------------------------------------------------- VAP, users, SNMP

def test_a_vap_is_created_unassigned_and_removed(lab, tmp_path):
    runtime = lab()
    changes = {"ssid": "AF3-TEST", "security": "wpa2-only-personal", "passphrase-ref": "WIFI_PSK_AF34"}
    _preview, record = created(runtime, VAP, "af34-vap", changes)
    assert record["result"] == "confirmed", steps(record)
    assert runtime.lab.device.derived["af34-vap"] == {"type": "vap-switch"}
    security = execute.preview(runtime, "lab", ask(VAP, "af34-vap", "update", {"security": "wpa2-only-personal"}))
    assert security["result"] == "rejected"
    ready = removal(runtime, record)
    assert ready["result"] == "ready", ready
    assert execute.undo(runtime, record["change_id"], "remove", ready["plan_sha256"])["result"] == "removed"
    assert "af34-vap" not in runtime.lab.device.derived
    no_canary(runtime, tmp_path, ready)


@pytest.mark.parametrize("transition", [False, True])
def test_a_wpa3_vap_on_the_simulator_uses_the_vault_and_verifies_its_undo(lab, tmp_path, transition,
                                                                                 monkeypatch):
    device = FakeFortiOSAF34()
    device.firmware = ("8.0.0", "0167")
    runtime = lab(device)
    security = "wpa3-sae-transition" if transition else "wpa3-sae"
    changes = {"ssid": "WPA3-TEST", "security": security, "pmf": "optional" if transition else "enable",
               "sae-password-ref": "WIFI_SAE_AF34"}
    if transition:
        changes["passphrase-ref"] = "WIFI_PSK_AF34"
    preview, record = created(runtime, VAP, "af34-sae", changes)
    assert record["result"] == "confirmed", steps(record)
    secret_refs = record["plan"]["secret_refs"]
    assert secret_refs == {name.removesuffix("-ref"): value for name, value in changes.items() if name.endswith("-ref")}
    assert 'set sae-password "<vault-secret:WIFI_SAE_AF34>"' in "\n".join(preview["commands"])
    assert not secret_refs.keys() & preview["predicted"]["after"].keys()
    ready = removal(runtime, record)
    assert ready["result"] == "ready", ready
    assert ready["commands"] == [f"config {VAP}", '    delete "af34-sae"', "end"]
    assert execute.undo(runtime, record["change_id"], "remove", ready["plan_sha256"])["result"] == "removed"
    assert "af34-sae" not in runtime.lab.device.derived
    no_canary(runtime, tmp_path, preview, record, ready)


@pytest.mark.parametrize("firmware", [("7.6.8", "3744"), ("8.0.0", "0167")])
@pytest.mark.parametrize("security", ["wpa3-sae", "wpa3-sae-transition"])
def test_a_wpa3_vap_is_not_refused_for_unverified_sae_stability(lab, firmware, security):
    # Admin 1.0.14: SAE ciphertext stability is no longer a model and build gate (fortios_sae_stability_unverified
    # is removed); undo still verifies the ciphertext identity of the created object.
    device = FakeFortiOSAF34()
    device.firmware = firmware
    runtime = lab(device)
    changes = {"ssid": "WPA3-TEST", "security": security, "pmf": "enable", "sae-password-ref": "WIFI_SAE_AF34"}
    if security == "wpa3-sae-transition":
        changes["passphrase-ref"] = "WIFI_PSK_AF34"
    change = ask(VAP, "af34-sae", "create", changes)
    preview = execute.preview(runtime, "lab", change)
    assert "fortios_sae_stability_unverified" not in preview.get("reason_codes", []), preview
    assert not runtime.lab.device.applied_blocks
    assert not hasattr(fortios_tab_wifi, "STABLE_SAE")


@pytest.mark.parametrize(("security", "refs", "code"), [
    ("wpa2-only-personal", {"sae-password-ref": "WIFI_SAE_AF34"}, "secret_ref_unusable"),
    ("wpa3-sae", {"passphrase-ref": "WIFI_PSK_AF34"}, "secret_ref_unusable"),
    ("wpa3-sae-transition", {"sae-password-ref": "WIFI_SAE_AF34"}, "secret_ref_unusable"),
    ("wpa3-sae", {"sae-password": "synthetic-value"}, "fortios_redacted_in_plan"),
])
def test_vap_security_rejects_wrong_or_raw_credentials(lab, security, refs, code):
    runtime = lab()
    changes = {"ssid": "WPA3-TEST", "security": security, "pmf": "enable", **refs}
    result = execute.preview(runtime, "lab", ask(VAP, "af34-sae", "create", changes))
    assert result["reason_codes"] == [code], result
    assert "synthetic-value" not in json.dumps(result)
    assert not runtime.lab.device.applied_blocks


def test_a_local_user_in_a_group_is_active_and_its_removal_waits(lab, tmp_path):
    runtime = lab()
    runtime.simulate_unmeasured_profiles = False
    _preview, record = created(runtime, LOCAL, "af34-user", {"type": "password", "passwd-ref": "USER_PW_AF34"})
    assert record["result"] == "confirmed", steps(record)
    group = execute.preview(runtime, "lab", ask(GROUP, "af34-group", "create", {"member": ["af34-user"]}))
    assert group["result"] == "ready", group
    joined = execute.apply(runtime, "lab", ask(GROUP, "af34-group", "create", {"member": ["af34-user"]}),
                           expected_plan_sha256=group["plan_sha256"])
    assert joined["result"] == "confirmed" and joined["kind"] == "change"  # ordinary path with the safeguard
    refused = removal(runtime, record)
    assert refused["reason_codes"] == ["secret_object_active"], refused
    back = execute.preview_undo(runtime, joined["change_id"], "remove the group", issue=True)
    assert execute.undo(runtime, joined["change_id"], "remove the group", back["plan_sha256"])["result"] == "confirmed"
    ready = removal(runtime, record)
    assert execute.undo(runtime, record["change_id"], "remove", ready["plan_sha256"])["result"] == "removed"
    no_canary(runtime, tmp_path, ready)


def test_a_group_an_administrator_uses_is_admin_scope(lab):
    device = FakeFortiOSAF34()
    device.tables[LOCAL].objects["af34-user"] = {"attrs": {"type": "password", "passwd": "ENC YWYzNC1hZG1pbg=="},
                                                 "children": {}}
    device.tables[GROUP].objects["af34-admins"] = {"attrs": {"member": "af34-user"}, "children": {}}
    device.admin_group = "af34-admins"  # system admin: remote-auth enable, remote-group "af34-admins"
    runtime = lab(device)
    refused = execute.preview(runtime, "lab", ask(GROUP, "af34-admins", "update", {"member": ["af34-user", "x1"]}))
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["fortios_admin_scope"], refused


def test_an_snmp_user_is_created_disabled_and_an_enabled_one_is_active(lab, tmp_path):
    runtime = lab()
    runtime.simulate_unmeasured_profiles = False
    changes = {"status": "disable", "security-level": "auth-priv", "auth-proto": "sha256", "priv-proto": "aes256",
               "auth-pwd-ref": "SNMP_AUTH_AF34", "priv-pwd-ref": "SNMP_PRIV_AF34"}
    enabled = execute.preview(runtime, "lab", ask(SNMP, "af34-snmp", "create", dict(changes, status="enable")))
    assert enabled["result"] == "rejected"  # create_values: status disable
    _preview, record = created(runtime, SNMP, "af34-snmp", changes)
    assert record["result"] == "confirmed", steps(record)
    device = runtime.lab.device
    attrs = device.tables[SNMP].objects["af34-snmp"]["attrs"]
    assert attrs["auth-pwd"].startswith("ENC ") and attrs["priv-pwd"].startswith("ENC ")
    preview = execute.preview(runtime, "lab", ask(SNMP, "af34-snmp", "update", {"status": "enable"}))
    on = execute.apply(runtime, "lab", ask(SNMP, "af34-snmp", "update", {"status": "enable"}),
                       expected_plan_sha256=preview["plan_sha256"])
    assert on["result"] == "confirmed", steps(on)
    refused = removal(runtime, record)
    assert refused["reason_codes"] == ["secret_object_active"], refused
    back = execute.preview_undo(runtime, on["change_id"], "disable again", issue=True)
    assert execute.undo(runtime, on["change_id"], "disable again", back["plan_sha256"])["result"] == "confirmed"
    ready = removal(runtime, record)
    assert ready["result"] == "ready", ready
    assert ready["commands"] == [f"config {SNMP}", '    delete "af34-snmp"', "end"]
    assert execute.undo(runtime, record["change_id"], "remove", ready["plan_sha256"])["result"] == "removed"
    no_canary(runtime, tmp_path, ready)


# ------------------------------------------------------------------------------------------- MCP canary

def test_mcp_preview_apply_undo_and_recover_never_show_a_vault_value(lab, tmp_path, monkeypatch):
    runtime = lab()
    runtime.config = replace(runtime.config, mcp_undo=True)
    keyed_enrollment(runtime)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    body = dict(device="lab", table=PHASE1, op="create", key=GATEWAY, changes=PHASE1_CHANGES, reason="AF3 MCP",
                user_request="create the test gateway", request_id="af34-mcp-0001")
    preview = mcp_server.admin_preview(**body)
    assert preview["result"] == "ready", preview
    applied = mcp_server.admin_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", applied
    status = mcp_server.admin_status(change_id=applied["change_id"])
    undo_preview = mcp_server.admin_undo_preview(applied["change_id"], "remove the test gateway")
    assert undo_preview["result"] == "ready", undo_preview
    undone = mcp_server.admin_undo(applied["change_id"], "remove the test gateway", undo_preview["plan_sha256"])
    assert undone["result"] == "removed" and undone["kind"] == "secret-remove", undone
    again = mcp_server.admin_undo(applied["change_id"], "remove the test gateway", undo_preview["plan_sha256"])
    recovered = execute.recover(runtime, "lab")
    no_canary(runtime, tmp_path, preview, applied, status, undo_preview, undone, again, recovered)


@pytest.mark.parametrize(("protected", "code"), [(True, "fortios_admin_scope"),
                                                 (False, "fortios_policy_impact_required")])
def test_a_group_of_a_protected_or_active_policy_is_refused(lab, protected, code):
    device = FakeFortiOSAF34()
    device.tables[LOCAL].objects["af34-user"] = {"attrs": {"type": "password", "passwd": "ENC YWYzNC1wb2xpY3k="},
                                                 "children": {}}
    device.tables[GROUP].objects["af34-grp"] = {"attrs": {"member": "af34-user"}, "children": {}}
    device.policies["9"] = {"srcintf": "port1", "dstintf": "port2", "srcaddr": "all", "dstaddr": "all",
                            "action": "accept", "schedule": "always", "service": "HTTP", "groups": "af34-grp"}
    runtime = lab(device)
    if protected:
        current = runtime.config.devices["lab"]
        runtime.config = replace(runtime.config, devices={"lab": replace(current, protected={
            **current.protected, "firewall policy": ["9"]})})
        keyed_enrollment(runtime)
    refused = execute.preview(runtime, "lab", ask(GROUP, "af34-grp", "update", {"member": ["af34-user", "x1"]}))
    assert refused["result"] == "rejected" and refused["reason_codes"] == [code], refused


def test_an_unreadable_configuration_right_before_the_delete_is_unknown_without_a_write(lab, monkeypatch):
    runtime = lab()
    _preview, record = created(runtime)
    ready = removal(runtime, record)
    real = secret_object._execute_remove

    def meanwhile(ex, runtime_, access_, record_, plan, original, stored, reason):
        current = runtime_.lab.device
        current.snapshot_extra = ['config system automation-action', '    edit "x"',
                                  '        set script "unterminated', '    next', 'end']
        runtime_.lab.store(current)
        return real(ex, runtime_, access_, record_, plan, original, stored, reason)

    monkeypatch.setattr(secret_object, "_execute_remove", meanwhile)
    attempt = execute.undo(runtime, record["change_id"], "remove", ready["plan_sha256"])
    assert attempt["result"] == "unknown" and "change_start" not in steps(attempt)
    assert len(runtime.lab.device.applied_blocks) == 1 and runtime.store.blocked("lab") is not None


@pytest.mark.parametrize(("table", "key", "changes"), [
    (PHASE1, GATEWAY, PHASE1_CHANGES),
    (VAP, "af34-vap", {"ssid": "AF3-TEST", "security": "wpa2-only-personal", "passphrase-ref": "WIFI_PSK_AF34"}),
    (LOCAL, "af34-user", {"type": "password", "passwd-ref": "USER_PW_AF34"}),
    (GROUP, "af34-group", {"member": ["af34-user"]}),
])
def test_apply_without_the_approved_hash_is_refused_before_any_session(lab, table, key, changes):
    runtime = lab()
    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, "lab", ask(table, key, "create", changes))
    assert refused.value.reason_codes == ["fortios_object_preview_required"]
    assert not runtime.accesses and not runtime.lab.device.applied_blocks
