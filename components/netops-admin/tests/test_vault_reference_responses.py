"""Admin answers that reach the client keep vault references and the names of secret classes whole.

The client reads an Admin answer only after the NetOps worker filter (``worker._worker_result``: the response
redaction with every vault value as a known secret). Each test runs the real MCP tool of Admin
(``mcp_server.mcp.call_tool``) on the fake device of its platform, passes the answer through that filter and checks
that

- the filter changed nothing, because the answer holds no secret value: the vault reference ``<vault-secret:NAME>``
  in the preview and undo preview commands, the words ``secret`` and ``shared-secret`` in the reasons and in
  ``rollback_evidence`` stay as Admin wrote them;
- no value of the vault (and no value of the 33 character entry that the preview refuses) is in the answer.

Before, the filter turned these texts into ``<vault-[REDACTED]``, ``shared-[REDACTED] value of the vault entry``,
``holds a [REDACTED] is removed`` and ``Admin replaces the encrypted secret [REDACTED]`` (ExtremeXOS live tests on
X440-G2 and 4220), the FortiOS command ``set psksecret "<vault-secret:NAME>"`` into ``set psksecret
[REDACTED]`` and the FortiOS refusal ``treats as a secret: auth-pwd, priv-pwd`` into ``treats as a secret:
[REDACTED], priv-pwd``.
"""
from __future__ import annotations

import asyncio
import copy
import json

import pytest
from test_af34_secrets import GATEWAY, LOCAL, PHASE1, PHASE1_CHANGES, SNMP, created, lab  # noqa: F401 (fixture)
from test_af34_secrets import runtime_for  # noqa: F401 (fixture)
from test_af34_secrets import steps as fortios_steps
from test_cisco_identity import account_request, subject  # noqa: F401 (fixture)
from test_eos import make_runtime as eos_runtime
from test_eos_management_identity import ManagementDevice, PASSWORD as EOS_PASSWORD
from test_exos_aaa import SCENARIOS, VAULT, AaaExos, approved, change, make_runtime as exos_runtime

from netops import worker
from netops_admin import mcp_server, plugin_host
from netops_admin.profiles import load_profiles

cisco_accounts = plugin_host.cisco_layer("plan.cisco_accounts")

eos_identity = plugin_host.family_layer("eos", "plan.eos_identity")

ARGUMENTS = dict(reason="test response", user_request="the operator asked for it")


def answered(monkeypatch, tmp_path, runtime, secrets, tool, arguments):
    """The structured answer of an Admin MCP tool as the worker hands it to the client; the filter must leave it
    unchanged (both the structured content and its JSON text) and no secret may be in it."""
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    monkeypatch.setattr(worker, "_role_secrets", lambda directory: tuple(secrets))

    async def run():
        response = await mcp_server.mcp.call_tool(tool, arguments)
        raw = copy.deepcopy(response.structured_content)
        return raw, await worker._worker_result(response, tmp_path)

    raw, result = asyncio.run(run())
    shown = json.dumps(result)
    assert not [value for value in secrets if value in shown]
    assert "REDACTED" not in shown, result
    assert result["structuredContent"] == raw
    assert json.loads(result["content"][0]["text"]) == raw
    assert result["_meta"]["netops/redactions"] == []
    return raw


def preview_arguments(device, table, key, op, changes, number, impact=None):
    return dict(ARGUMENTS, device=device, table=table, key=key, op=op, changes=changes,
                request_id="vault-ref-%04d" % number, **({"endpoint_impact": impact} if impact else {}))


# --- ExtremeXOS ---------------------------------------------------------------------------------------------------

EXOS_SECRETS = tuple(VAULT.values())
EXOS_PROFILES = {table: load_profiles()["exos", table] for table in ("radius-server", "tacacs-server")}
ACCOUNT = ("account", "svc-backup", {"role": "user", "password-ref": "SVC_BACKUP_PW"})


@pytest.mark.parametrize("scenario,expected", [
    ("radius", "configure radius netlogin primary server 192.0.2.66 1812 client-ip 192.0.2.111 vr VR-Default "
               "shared-secret <vault-secret:RADIUS_LAB>"),
    ("tacacs", "configure tacacs primary shared-secret <vault-secret:TACACS_LAB>"),
    ("account", "create account user svc-backup <vault-secret:SVC_BACKUP_PW>"),
    ("snmp-user", "configure snmpv3 add user u1 authentication sha <vault-secret:SNMP_AUTH> privacy aes 128 "
                  "<vault-secret:SNMP_PRIV>"),
])
def test_exos_preview_shows_the_vault_reference_and_the_rollback_evidence_whole(tmp_path, monkeypatch, scenario,
                                                                                 expected):
    table, key, changes = ACCOUNT if scenario == "account" else SCENARIOS[scenario][:3]
    runtime = exos_runtime(tmp_path, AaaExos())
    preview = answered(monkeypatch, tmp_path, runtime, EXOS_SECRETS, "admin_preview",
                       preview_arguments("sw", table, key, "create", changes, 1))
    assert preview["result"] == "ready", preview
    assert expected in preview["commands"]
    if table in EXOS_PROFILES:
        assert preview["rollback_evidence"] == EXOS_PROFILES[table].rollback_evidence
        assert "Admin replaces the encrypted secret value it prints with <redacted-secret>" in preview[
            "rollback_evidence"]


def test_exos_undo_preview_of_an_account_delete_shows_the_vault_reference(tmp_path, monkeypatch):
    runtime = exos_runtime(tmp_path, AaaExos())
    table, key, changes = ACCOUNT
    created_account, _ = approved(runtime, change(table, key, "create", changes, 1))
    assert created_account["result"] == "confirmed", created_account
    deleted, _ = approved(runtime, change(table, key, "delete", {"password-ref": "SVC_BACKUP_PW"}, 2))
    assert deleted["result"] == "confirmed", deleted
    undo_preview = answered(monkeypatch, tmp_path, runtime, EXOS_SECRETS, "admin_undo_preview",
                            dict(change_id=deleted["change_id"], reason="return the test change"))
    assert undo_preview["result"] == "ready", undo_preview
    assert undo_preview["commands"] == ["create account user svc-backup <vault-secret:SVC_BACKUP_PW>"]


def test_exos_secret_value_unsupported_names_shared_secret_whole(tmp_path, monkeypatch):
    value = ("Ab1" * 11)[:33]
    monkeypatch.setitem(VAULT, "RADIUS_LAB", value)
    table, key, changes, _impact = SCENARIOS["radius"]
    runtime = exos_runtime(tmp_path, AaaExos())
    preview = answered(monkeypatch, tmp_path, runtime, (value, *EXOS_SECRETS), "admin_preview",
                       preview_arguments("sw", table, key, "create", changes, 1))
    assert preview["reason_codes"] == ["secret_value_unsupported"], preview
    assert preview["reasons"] == ["For shared-secret, the value of the vault entry RADIUS_LAB is not 16 to 32 "
                                  "characters of the alphabet exos-word"]


def test_exos_secret_ref_unusable_names_shared_secret_whole(tmp_path, monkeypatch):
    table, key, changes, _impact = SCENARIOS["radius"]
    runtime = exos_runtime(tmp_path, AaaExos())
    preview = answered(monkeypatch, tmp_path, runtime, EXOS_SECRETS, "admin_preview", preview_arguments(
        "sw", table, key, "create", dict(changes, **{"shared-secret-ref": "RADIUS_MISSING"}), 1))
    assert preview["reason_codes"] == ["secret_ref_unusable"], preview
    assert preview["reasons"] == ["For shared-secret, the vault entry RADIUS_MISSING cannot be used (the vault "
                                  "entry RADIUS_MISSING cannot be loaded (KeyError))"]


@pytest.mark.parametrize("scenario,reason", [
    ("snmp-user", "snmpv3-user u1 holds a secret and is removed only by the undo of the operation that created it"),
    ("radius", "radius-server netlogin-primary holds a secret and is removed only by the undo of the operation that "
               "created it"),
])
def test_exos_delete_reason_of_a_secret_object_stays_whole(tmp_path, monkeypatch, scenario, reason):
    table, key, changes, impact = SCENARIOS[scenario]
    runtime = exos_runtime(tmp_path, AaaExos())
    record, _ = approved(runtime, change(table, key, "create", changes, 1, impact))
    assert record["result"] == "confirmed", record
    preview = answered(monkeypatch, tmp_path, runtime, EXOS_SECRETS, "admin_preview",
                       preview_arguments("sw", table, key, "delete", {}, 2))
    assert preview["reason_codes"] == ["secret_object_delete_refused"], preview
    assert preview["reasons"] == [reason]


# --- FortiOS --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("table,key,changes,expected", [
    (PHASE1, GATEWAY, PHASE1_CHANGES, ['set psksecret "<vault-secret:VPN_PSK_AF34>"']),
    (LOCAL, "af34-user", {"type": "password", "passwd-ref": "USER_PW_AF34"},
     ['set passwd "<vault-secret:USER_PW_AF34>"']),
    (SNMP, "af34-snmp", {"status": "disable", "security-level": "auth-priv", "auth-proto": "sha256",
                         "priv-proto": "aes256", "auth-pwd-ref": "SNMP_AUTH_AF34", "priv-pwd-ref": "SNMP_PRIV_AF34"},
     ['set auth-pwd "<vault-secret:SNMP_AUTH_AF34>"', 'set priv-pwd "<vault-secret:SNMP_PRIV_AF34>"']),
])
def test_fortios_preview_shows_the_vault_reference(lab, tmp_path, monkeypatch, table, key, changes,  # noqa: F811
                                                   expected):
    runtime = lab()
    runtime.simulate_unmeasured_profiles = table == PHASE1  # as the tests of these tables in test_af34_secrets
    preview = answered(monkeypatch, tmp_path, runtime, tuple(runtime.vault.values()), "admin_preview",
                       preview_arguments("lab", table, key, "create", changes, 1))
    assert preview["result"] == "ready", preview
    lines = [line.strip() for line in preview["commands"]]
    assert all(line in lines for line in expected), preview["commands"]


def test_fortios_refusals_name_the_secret_attribute_whole(lab, tmp_path, monkeypatch):  # noqa: F811
    runtime = lab(entries={"VPN_PSK_AF34": "short"})
    secrets = ("short",)
    refused = answered(monkeypatch, tmp_path, runtime, secrets, "admin_preview",
                       preview_arguments("lab", PHASE1, GATEWAY, "create", PHASE1_CHANGES, 1))
    assert refused["reason_codes"] == ["secret_value_unsupported"], refused
    [reason] = refused["reasons"]
    assert reason.startswith("For psksecret, the value of the vault entry VPN_PSK_AF34 is not "), reason
    runtime = lab(path=tmp_path / "second")
    _preview, record = created(runtime)
    assert record["result"] == "confirmed", fortios_steps(record)
    refused = answered(monkeypatch, tmp_path, runtime, tuple(runtime.vault.values()), "admin_preview",
                       preview_arguments("lab", PHASE1, GATEWAY, "delete", {}, 2))
    assert refused["reason_codes"] == ["secret_object_delete_refused"], refused
    assert refused["reasons"] == ["%s %s holds a secret and is removed only by the undo of the operation that "
                                  "created it" % (PHASE1, GATEWAY)]


def test_fortios_refusal_of_secret_attributes_in_the_changes_names_them_whole(lab, tmp_path,  # noqa: F811
                                                                               monkeypatch):
    """An operator who writes the SNMP user passwords as values instead of vault references gets the refusal with
    both attribute names; before, the filter turned `treats as a secret: auth-pwd, priv-pwd` into `treats as a
    secret: [REDACTED], priv-pwd`."""
    runtime = lab()
    values = ("Af34-synthetic-auth", "Af34-synthetic-priv")
    changes = {"status": "disable", "security-level": "auth-priv", "auth-proto": "sha256", "priv-proto": "aes256",
               "auth-pwd": values[0], "priv-pwd": values[1]}
    refused = answered(monkeypatch, tmp_path, runtime, (*values, *runtime.vault.values()), "admin_preview",
                       preview_arguments("lab", SNMP, "af34-snmp", "create", changes, 1))
    assert refused["reason_codes"] == ["fortios_redacted_in_plan"], refused
    assert refused["reasons"] == ["the plan target or the requested changes hold attributes that Admin treats as "
                                  "secrets (auth-pwd, priv-pwd)"]


# --- Cisco IOS, IOS XE, NX-OS and Arista EOS -------------------------------------------------------------------------

def test_cisco_local_account_preview_shows_the_vault_reference(subject, tmp_path, monkeypatch):  # noqa: F811
    device, runtime, name, _request = subject
    account_request(subject)  # the vault entry DEMO_LOCAL of the device (and the NX-OS synchronization setting)
    scope = {"role": "network-operator"} if device.platform == "nxos" else {"privilege": "1"}
    arguments = preview_arguments(name, cisco_accounts.USER, "operator-demo", "create",
                                  dict(scope, **{"password-ref": "DEMO_LOCAL"}), 1)
    preview = answered(monkeypatch, tmp_path, runtime, tuple(device.vault.values()), "admin_preview", arguments)
    assert preview["result"] == "ready", preview
    expected = ("username operator-demo password 0 <vault-secret:DEMO_LOCAL> role network-operator"
                if device.platform == "nxos"
                else "username operator-demo privilege 1 secret 0 <vault-secret:DEMO_LOCAL>")
    assert expected in preview["commands"]
    platform = runtime.config.devices[name].platform
    low, high = load_profiles()[platform, cisco_accounts.USER].attributes["password-ref"].length
    device.vault["DEMO_LOCAL"] = "A" * (high + 1)
    refused = answered(monkeypatch, tmp_path, runtime, tuple(device.vault.values()), "admin_preview",
                       dict(arguments, request_id="vault-ref-0002"))
    assert refused["reason_codes"] == ["secret_value_unsupported"], refused
    assert refused["reasons"] == ["For password, the value of the vault entry DEMO_LOCAL is not %d to %d characters "
                                  "of the alphabet cisco-token" % (low, high)]


def test_eos_local_account_preview_shows_the_vault_reference(tmp_path, monkeypatch):
    device = ManagementDevice()
    runtime = eos_runtime(tmp_path, device)
    preview = answered(monkeypatch, tmp_path, runtime, tuple(device.vault_values.values()), "admin_preview",
                       preview_arguments("lab-ceos", eos_identity.USER, "sample-account", "create", {
                           "privilege": "1", "role": "network-operator", "password-ref": EOS_PASSWORD}, 1))
    assert preview["result"] == "ready", preview
    assert ("username sample-account privilege 1 role network-operator secret 0 <vault-secret:%s>" % EOS_PASSWORD
            in preview["commands"])
