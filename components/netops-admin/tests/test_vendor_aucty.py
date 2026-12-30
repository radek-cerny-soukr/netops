"""Inventory and enrollment contracts exercised identically on both sides of a plugin move."""
from dataclasses import asdict, replace
import hashlib
import json
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_admin import config, enrollment, execute, profiles, switch_accounts as accounts
from netops_admin.errors import ACTION_UNSUPPORTED, ADMIN_CONFIGURATION_INVALID, DEVICE_STATE_CHANGED, Rejected


def fingerprint(record_property, value):
    """Keep insertion order in the comparison and publish only a digest of the observations."""
    data = json.dumps(value, separators=(",", ":")).encode()
    record_property("observation", hashlib.sha256(data).hexdigest())


def device_data(platform, **fields):
    return dict({"platform": platform, "address": "192.0.2.1", "vault": "/vault.json", "credential": "write",
                 "check_credential": "read", "host_key_fingerprint": "SHA256:" + "A" * 43, "firmware": "build",
                 "accounts": ["read", "write"]}, **fields)


@pytest.mark.parametrize("platform, fields, field, code", [
    ("exos", {"firmware": None, "accounts": []}, "firmware", "required"),
    ("ios", {"firmware": ""}, "firmware", "required"),
    ("iosxe", {"firmware": None}, "firmware", "required"),
    ("eos", {"accounts": []}, "accounts", "required"),
    ("nxos", {"accounts": []}, "accounts", "required"),
    ("junos", {"accounts": []}, "accounts", "required"),
    ("exos", {"check_credential": "write"}, "check_credential", "different-credential"),
    ("fortios", {"opt_in": ["system snmp user/lifecycle"]}, "opt_in", "opt-in"),
    ("fortiadc", {"opt_in": ["system ntp"]}, "opt_in", "opt-in"),
    ("fortiadc", {"opt_in": ["system interface"]}, "protected", "required"),
    ("fortiadc", {"fortiadc_https_sha256": "A" * 64}, "fortiadc_https_sha256", "digest"),
    ("ios", {"opt_in": ["system dns"]}, "opt_in", "opt-in"),
])
def test_configuration_refusal(record_property, platform, fields, field, code):
    with pytest.raises(Rejected) as caught:
        config._device("switch", device_data(platform, **fields))
    error = caught.value
    assert error.reason_codes == [ADMIN_CONFIGURATION_INVALID]
    assert error.diagnostic == ("config.devices[]." + field, code)
    fingerprint(record_property, [error.reasons, error.reason_codes, error.diagnostic])


def test_configuration_declarations_and_consent(record_property):
    assert config.SINGLE_ACCOUNT_PLATFORMS == ("ruckus", "ruckus_zoneflex")
    assert config.ACCOUNT_LIST_PLATFORMS == ("exos", "eos", "ios", "iosxe", "nxos", "junos")
    assert config.FIRMWARE_PLATFORMS == ("exos", "ios", "iosxe", "fabric_engine")
    assert config.FORTIADC_OPT_IN == ("system interface", "router static", "system dns")
    targets = [
        device_data("fortiadc", opt_in=[*config.FORTIADC_OPT_IN, "system snmp user/lifecycle"],
                    protected={"system interface": ["port"]}, fortiadc_https_sha256="b" * 64),
        device_data("ruckus", check_credential="write", wlans=["guest"], accounts=[]),
        device_data("nxos", firmware=None, opt_in=["cisco-boot"]),
        device_data("iosxe", opt_in=["ipsec-tunnel"], protected={"interface": ["port"]}),
        device_data("junos", safeguard_seconds=600, confirm_margin_seconds=240),
    ]
    loaded = [config._device("switch", entry) for entry in targets]
    assert [item.opt_in for item in loaded] == [tuple(entry.get("opt_in", [])) for entry in targets]
    fingerprint(record_property, [config.OPT_IN_TABLES, [asdict(device) for device in loaded]])


@pytest.mark.parametrize("platform", [*enrollment.PROBES, "fallback"])
def test_probe_target_and_retry(monkeypatch, record_property, platform):
    device = SimpleNamespace(platform=platform, schema=None, safeguard_seconds=180)
    runtime = SimpleNamespace(config=SimpleNamespace(devices={"switch": device}))
    monkeypatch.setattr(enrollment.audit_gate, "has", lambda *args: False)
    monkeypatch.setattr(enrollment.audit_gate, "own", lambda *args: None)
    monkeypatch.setattr(enrollment, "parse_request", json.loads)
    tokens = iter(["a" * 12, "b" * 24, "c" * 24])
    monkeypatch.setattr(enrollment.secrets, "token_hex", lambda size: next(tokens))
    monkeypatch.setattr(execute, "_adapter", lambda name: SimpleNamespace())
    monkeypatch.setattr(execute, "_countdown", lambda *args: 60)
    start = dict(result="reverted", reason=enrollment.NO_TIME_TO_WRITE, steps=[], safeguard={"seconds": 60})
    end = dict(result="reverted", reason="enrollment self-test")
    apply = Mock(side_effect=[start, end])
    monkeypatch.setattr(execute, "_apply", apply)
    assert enrollment.run(runtime, "switch", "probe") == end
    generated = enrollment.PROBE_PREFIX + "a" * 12
    if platform in ("exos", "fallback"):
        target = ("vlan", "create", generated, {"tag": "probe"})
    elif platform == "ruckus":
        target = ("wlan", "create", "probe", {"ssid": "probe", "service": "disabled"})
    else:
        target = ("interface", "update", "probe", {"description": generated})
    assert apply.call_count == 2
    calls = [(item.args[2], item.kwargs) for item in apply.call_args_list]
    for (request, options), token in zip(calls, ("b", "c")):
        assert tuple(request[name] for name in ("table", "op", "key", "changes")) == target
        assert request["request_id"] == "enroll-" + token * 24
        assert options == ({"enrolling": True} if token == "b" else {"enrolling": True, "full_countdown": True})
    fingerprint(record_property, [calls, end])


def test_manifest_and_binding_for_each_platform(record_property):
    manifest = enrollment.profile_manifest()
    shared = enrollment._bound_profiles(manifest)
    assert list(shared.items()) == [(name, digest) for name, digest in manifest.items()
                                    if not name.startswith(("fabric-engine-", "ruckus-zoneflex-"))]
    device = config._device("switch", device_data("eos"))
    settings = SimpleNamespace(notify=None, export_status_file=None)
    bindings = {}
    for platform in profiles.PLATFORMS:
        item = replace(device, platform=platform)
        current, legacy = [enrollment.binding(item, "accounts", "build", settings, legacy_fortios=flag)
                           for flag in (False, True)]
        assert (current != legacy) == (platform == "fortios")
        bindings[platform] = current, legacy
    fingerprint(record_property, [manifest, shared, bindings])


def test_recovery_keeps_original_document_and_blocks_changed_accounts(record_property):
    device = SimpleNamespace(name="switch", platform="eos")
    marker = enrollment.EOS_1_0_15_MARKER
    original = {"accounts": "old", "cisco_inventory": {"enrolled_accounts": "anchor"}, marker: True}
    runtime = Mock()
    runtime.store.baseline_document.return_value = original
    restored = enrollment._recovered_eos_baseline(runtime, device, "old")
    assert restored == {"accounts": "old", "cisco_inventory": {"enrolled_accounts": "old"}}
    assert original[marker] and original["cisco_inventory"]["enrolled_accounts"] == "anchor"
    with pytest.raises(Rejected) as caught:
        enrollment._recovered_eos_baseline(runtime, device, "changed")
    assert caught.value.reason_codes == [DEVICE_STATE_CHANGED]
    assert runtime.mock_calls[-2:] == [
        call.store.block("switch", None, "administrator table"),
        call.audit.event("administrative", device="switch", action="blocked: administrator table",
                         reason_characters=0, change_id=None)]
    runtime.store.baseline_document.return_value = restored
    assert enrollment._recovered_eos_baseline(runtime, device, "old") is None
    fingerprint(record_property, [original, restored, caught.value.reasons, list(map(str, runtime.mock_calls))])


@pytest.mark.parametrize("sync", [False, True])
def test_sync_plan_and_missing_companion(tmp_path, monkeypatch, record_property, sync):
    from test_cisco_identity import IdentityNxos, nxos_request, nxos_runtime, snmp

    access = IdentityNxos()
    runtime = nxos_runtime(tmp_path, access)
    device, = runtime.config.devices.values()
    monkeypatch.setattr(runtime.store, "secret_tag_key", lambda: bytes(range(32)))
    access.vault = {"DEMO_LOCAL": hashlib.sha256(b"fixture").hexdigest()[:32]}
    access.body[:] = [line for line in access.body if line != snmp.NX_SYNC_OFF]
    if not sync:
        access.body.append(snmp.NX_SYNC_OFF)
    request = nxos_request(table=accounts.USER, op="create", key="reader",
                           changes={"role": "network-operator", "password-ref": "DEMO_LOCAL"})
    plan = accounts.plan_change(runtime, access, device, request, access.snapshot())
    binding = plan[accounts.FIELD]
    assert list(binding) == ["before", *(["nxos_sync"] if sync else []), "ref", "tag"]
    assert binding.get("nxos_sync", False) is sync
    assert access.vault["DEMO_LOCAL"] not in json.dumps(plan)
    assert plan["inverse"] == ["configure terminal", "no username reader", "end"]
    accounts.check_plan(plan)
    with pytest.raises(Rejected, match="synchronization binding") as caught:
        accounts.check_plan({**plan, accounts.FIELD: {**binding, "nxos_sync": False}})
    assert caught.value.reason_codes == [ACTION_UNSUPPORTED]
    if sync:
        with pytest.raises(Rejected, match="companion configuration") as missing:
            accounts.target_tag(runtime, plan, access.snapshot())
        result = missing.value.reasons, missing.value.reason_codes
    else:
        result = accounts.target_tag(runtime, plan, access.snapshot())
        assert result == binding["before"]
    fingerprint(record_property, [plan, result, caught.value.reasons])


def test_legacy_journal_transition_preserves_initial_inventory(record_property):
    device = SimpleNamespace(name="switch", accounts=("writer", "reader"))
    configured = ["reader", "writer"]
    before = {"accounts": "first", "names": configured, "configured": configured}
    after = {"accounts": "second", "names": ["added", *configured], "target": "scope"}
    record = {"device": "switch", "result": "confirmed", "cisco_before": before, "cisco_after": after,
              "steps": [{"step": "cisco_management_login_verified"}, {"step": "confirm_start"}]}
    runtime = Mock()
    runtime.store.records.return_value = json.loads(json.dumps([record]))
    baseline = {"accounts": "first", "cisco_inventory": {"configured": configured, "names": configured,
                                                        "enrolled_accounts": "original"}}
    runtime.store.baseline_document.return_value = baseline
    assert accounts.transition(runtime, device, baseline, "second", after["names"]) == after
    assert accounts.transition(runtime, device, baseline, "second", configured) is None
    runtime.store.records.return_value.append(record)
    assert accounts.transition(runtime, device, baseline, "second") is None
    accounts.finalize(runtime, device, after)
    saved = runtime.store.save_baseline.call_args
    assert saved == call("switch", "second", cisco_inventory={"names": after["names"], "configured": configured,
                                                             "enrolled_accounts": "original"})
    device.accounts = ("reader",)
    with pytest.raises(Rejected, match="inventory changed") as caught:
        accounts.inventory(device, baseline)
    assert caught.value.reason_codes == [ACTION_UNSUPPORTED]
    fingerprint(record_property, [saved.args, saved.kwargs, caught.value.reasons, list(map(str, runtime.mock_calls))])


@pytest.mark.parametrize("platform", ["eos", "ios", "nxos"])
def test_account_scope_and_names(platform, record_property):
    user = "username reader role network-operator"
    ssh = "username reader ssh-key example"
    companion = "snmp-server user reader network-operator"
    lines = [user, ssh, "username reader2", companion, "username ", " username ignored"]
    snapshot = SimpleNamespace(platform=platform, lines=lines,
                               blocks=[SimpleNamespace(header=line, children=[]) for line in lines])
    scope = accounts.identity_scope(platform, snapshot, accounts.USER, "reader")
    assert scope == {"eos": [user], "ios": [user, ssh], "nxos": [user, ssh, companion]}[platform]
    assert accounts.names(snapshot) == ["reader", "reader2"]
    fingerprint(record_property, [scope, accounts.names(snapshot)])


@pytest.mark.parametrize("op, sync, undo", [("create", True, False), ("delete", False, False), ("delete", True, True)])
def test_sync_and_stored_transition(monkeypatch, record_property, op, sync, undo):
    device = SimpleNamespace(name="switch", platform="nxos", accounts=("writer", "reader"))
    initial = ["reader", "writer"]
    added = ["extra", *initial]
    before, after = (initial, added) if op == "create" else (added, initial)
    binding = {"nxos_sync": True} if sync else {}
    plan = {"table": accounts.USER, "op": op, "key": "extra", accounts.FIELD: binding,
            "firmware": "build", "predicted": {"before": None, "after": None}}
    record = {"accounts": "old"}
    history = Mock()
    history.observed.side_effect = [{"accounts": "old", "names": before}, {"accounts": "new", "names": after}]
    history.verify.return_value = True
    history.load.return_value = "snapshot"
    history.target.return_value = "verified"
    for name, method in (("observed_transition", history.observed), ("verify_before", history.verify),
                         ("load", history.load), ("validate", history.validate), ("target_tag", history.target)):
        monkeypatch.setattr(accounts, name, method)
    args = ("runtime", "adapter", "access", device, record, plan, "text")
    accounts.plan_start(*args)
    assert record["cisco_before"] == {"accounts": "old", "names": before, "configured": initial}
    assert history.validate.call_args.kwargs == {"undo": undo}
    record["cisco_after"] = {"accounts": "new", "names": after, "target": "verified"}
    assert accounts.matches_after(*args)
    assert [item[0] for item in history.mock_calls] == ["observed", "verify", "load", "validate", "observed", "target"]
    fingerprint(record_property, [record, list(map(str, history.mock_calls))])
