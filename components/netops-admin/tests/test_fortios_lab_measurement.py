import ast
from dataclasses import replace
import inspect
import json
from pathlib import Path

import pytest

from netops_admin import audit, cli, execute, mcp_server, plugin_host, readiness
from netops_core.plugins.ft.plan import fortios
from netops_admin.config import load_config
from netops_admin.errors import Rejected
from fake_fortios import FakeFortiOS
from test_af34_secrets import Crash, GATEWAY, PHASE1, PHASE1_CHANGES, _crash_on_apply, ask, keyed_enrollment, lab, no_canary  # noqa: F401
from test_config import write
from test_execute import audit_lines, make_runtime, request
from test_fortios_tables_registry import runtime_for  # noqa: F401


@pytest.fixture(autouse=True)
def unmeasured_phase1(monkeypatch):
    """Exercise pre-qualification lab admission even after the shipped profile is qualified."""
    loaded = execute.load_profiles()
    key = ("fortios", PHASE1)
    loaded[key] = replace(loaded[key], measured=False, measured_evidence=())
    monkeypatch.setattr(execute, "load_profiles", lambda: loaded.copy())
    monkeypatch.setattr(readiness, "load_profiles", lambda: loaded.copy())


def enable_lab(runtime):
    runtime.simulate_unmeasured_profiles = False
    device = runtime.config.devices["lab"]
    runtime.config = replace(runtime.config, lab_measurement={"lab": device.host_key_fingerprint})


@pytest.mark.parametrize("selection", [None, {}, {"unknown": "SHA256:" + "A" * 43}, {"fw-lab": None},
                                       {"fw-lab": "SHA256:" + "B" * 43}, True])
def test_config_measurement_requires_a_configured_fortios_ssh_pin(tmp_path, selection):
    config_path = write(tmp_path)
    if selection is None:
        assert load_config(config_path).lab_measurement == {}
        return
    document = json.loads(config_path.read_text())
    document.update(lab_measurement=selection, audit_file=str(tmp_path / "audit" / "audit.jsonl"))
    config_path.write_text(json.dumps(document))
    if selection == {}:
        assert load_config(config_path).lab_measurement == {}
    else:
        with pytest.raises(Rejected, match="lab_measurement"):
            load_config(config_path)
    pin = document["devices"]["fw-lab"]["host_key_fingerprint"]
    document["lab_measurement"] = {"fw-lab": pin}
    config_path.write_text(json.dumps(document))
    assert load_config(config_path).lab_measurement == {"fw-lab": pin}


def test_config_rejects_lab_measurement_on_an_excluded_device(tmp_path):
    config_path = write(tmp_path, protected=True)
    document = json.loads(config_path.read_text())
    pin = document["devices"]["fw-lab"]["host_key_fingerprint"]
    document["lab_measurement"] = {"fw-lab": pin}
    config_path.write_text(json.dumps(document))
    with pytest.raises(Rejected, match="lab_measurement.*protected"):
        load_config(config_path)


def test_only_cli_writes_audit_transitions(tmp_path, monkeypatch, capsys):
    from enrollment_helpers import certify

    config_path = write(tmp_path)
    document = json.loads(config_path.read_text())
    document["devices"]["lab"] = document["devices"].pop("fw-lab")
    pin = document["devices"]["lab"]["host_key_fingerprint"]
    document.update(lab_measurement={"lab": pin}, state_dir=str(tmp_path / "state"),
                    audit_file=str(tmp_path / "audit" / "audit.jsonl"))
    config_path.write_text(json.dumps(document))

    fake = FakeFortiOS()
    runtime = make_runtime(tmp_path, fake)
    runtime.config = load_config(config_path)
    certify(runtime, fake, "lab")
    assert not runtime.audit.path.exists()

    for name in ("_CONFIGURATION", "_RUNTIME_FACTORY"):
        monkeypatch.setattr(mcp_server, name, None)

    def fake_runtime(config):
        runtime.config = config
        return runtime

    mcp_server.configure({mcp_server.CONFIG_VARIABLE: str(config_path)}, runtime_factory=fake_runtime)
    assert not runtime.audit.path.exists()
    mcp_server.admin_doctor("lab", local=True)
    monkeypatch.setattr(cli, "build_runtime", fake_runtime)
    cli.main(["doctor", "--config", str(config_path), "--device", "lab", "--local"])
    capsys.readouterr()
    assert audit_lines(tmp_path) == []
    mode_state = tmp_path / "state" / "lab-measurement.json"
    assert not mode_state.exists()

    req = request(user_request="add a temporary address")
    req_path = tmp_path / "request.json"
    fields = ("table", "key", "op", "changes", "reason", "user_request", "request_id")
    req_path.write_text(json.dumps({name: getattr(req, name) for name in fields}))
    args = ["--config", str(config_path), "--device", "lab", "--request", str(req_path)]
    assert cli.main(["preview", *args]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert audit_lines(tmp_path) == []
    assert cli.main(["apply", *args, "--expect-plan-sha256", preview["plan_sha256"]]) == 0
    assert "lab_measurement" not in json.loads(capsys.readouterr().out)
    assert req.key in fake.addresses
    assert cli.main(["apply", *args, "--expect-plan-sha256", preview["plan_sha256"]]) == 0
    assert "lab_measurement" not in json.loads(capsys.readouterr().out)
    assert json.loads(mode_state.read_text()) == {"active": ["lab"]}

    # A CLI preview and apply can also opt into an otherwise disabled profile.
    loaded = execute.load_profiles()
    key = ("fortios", fortios.ADDRESS_TABLE)
    lab_request = {**json.loads(req_path.read_text()), "op": "update", "key": req.key,
                   "changes": {"comment": "measurement"}, "request_id": "cli-measurement-002"}
    lab_request_path = tmp_path / "lab-request.json"
    lab_request_path.write_text(json.dumps(lab_request))
    lab_args = [*args[:-1], str(lab_request_path)]
    with monkeypatch.context() as patch:
        patch.setattr(execute, "load_profiles", lambda: {**loaded, key: replace(loaded[key], measured=False)})
        assert cli.main(["preview", *lab_args]) == 0
        lab_preview = json.loads(capsys.readouterr().out)
        assert lab_preview["lab_measurement"] is True
        assert cli.main(["apply", *lab_args, "--expect-plan-sha256", lab_preview["plan_sha256"]]) == 0
        applied = json.loads(capsys.readouterr().out)
        assert applied["measured_evidence"][0]["lab"] is True
        undo_args = ["undo", "--config", str(config_path), "--change-id", applied["change_id"],
                     "--reason", "return the lab change"]
        assert cli.main([*undo_args, "--preview"]) == 0
        undo_preview = json.loads(capsys.readouterr().out)
        assert cli.main([*undo_args, "--expect-plan-sha256", undo_preview["plan_sha256"]]) == 0
        undone = json.loads(capsys.readouterr().out)
        assert [answer.get("lab_measurement") for answer in (applied, undone)] == [
            lab_preview["lab_measurement"], undo_preview["lab_measurement"]] == [True, True]
        for answer in (applied, undone):
            assert_lab_audit(tmp_path, answer)

    def transitions():
        return [(event["device"], event["action"]) for event in audit_lines(tmp_path)
                if event["event"] == "administrative" and event["action"].startswith("lab-measurement:")]

    assert transitions() == [("lab", "lab-measurement: enabled")]
    document.pop("lab_measurement")
    config_path.write_text(json.dumps(document))
    assert not load_config(config_path).lab_measurement
    cli.main(["doctor", "--config", str(config_path), "--device", "lab", "--local"])
    assert transitions() == [("lab", "lab-measurement: enabled")]
    assert cli.main(["apply", *args, "--expect-plan-sha256", preview["plan_sha256"]]) == 0
    assert transitions() == [("lab", "lab-measurement: enabled"), ("lab", "lab-measurement: disabled")]
    assert json.loads(mode_state.read_text()) == {"active": []}
    assert pin not in runtime.audit.path.read_text()


def _lab_permission_values(node):
    # Check keywords on every call, including partial(), dict() and kwargs.update().
    if isinstance(node, ast.Call):
        yield from (keyword.value for keyword in node.keywords if keyword.arg == "allow_lab")
    # Check unpacked mappings where the key is known, including named kwargs dictionaries.
    if isinstance(node, ast.Dict):
        yield from (value for key, value in zip(node.keys, node.values)
                    if isinstance(key, ast.Constant) and key.value == "allow_lab")
    if isinstance(node, (ast.Assign, ast.AnnAssign)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if node.value is not None and any(isinstance(target, ast.Subscript)
                                          and isinstance(target.slice, ast.Constant)
                                          and target.slice.value == "allow_lab" for target in targets):
            yield node.value


def _check_lab_permissions(tree, path, admin_root):
    forwarding = {admin_root / name for name in ("execute.py", "execute_apply.py", "execute_preview.py", "execute_undo.py",
                                                 "secret_object.py", "readiness.py")}
    for node in ast.walk(tree):
        location = f"{path}:{getattr(node, 'lineno', 0)}"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg, default in zip(node.args.kwonlyargs, node.args.kw_defaults):
                if arg.arg == "allow_lab":
                    assert isinstance(default, ast.Constant) and default.value is False, location
            assert all(arg.arg != "allow_lab" for arg in (*node.args.posonlyargs, *node.args.args)), location
        for value in _lab_permission_values(node):
            if isinstance(value, ast.Constant):
                assert value.value is False or (value.value is True and path == admin_root / "cli.py"), location
            elif path == admin_root / "operation_host.py":
                # The host service may only forward the caller's flag unchanged.
                assert isinstance(node, ast.Call) and ast.unparse(node.func) in {
                    "execute.preview", "execute.apply", "execute.preview_undo", "execute.undo",
                }, location
                assert ast.unparse(value) == "call.allow_lab", location
            else:
                assert path in forwarding, location
                assert all(child.id in {"allow_lab", "changeset_owner", "changeset", "enrolling"}
                           for child in ast.walk(value) if isinstance(child, ast.Name)), location
                assert not any(isinstance(child, ast.Constant) and child.value is True
                               for child in ast.walk(value)), location


def test_product_lab_permission_defaults_and_call_sites_are_cli_only():
    import netops

    admin_root = Path(inspect.getfile(execute)).parent
    for root in (admin_root, Path(inspect.getfile(netops)).parent):
        for path in sorted(root.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            _check_lab_permissions(tree, path, admin_root)


@pytest.mark.parametrize("source", [
    "execute.apply(runtime, device, request, **{'allow_lab': True})",
    "options = {'allow_lab': True}; execute.apply(runtime, device, request, **options)",
    "options = {}; options['allow_lab'] = True; execute.apply(runtime, device, request, **options)",
    "functools.partial(execute.apply, allow_lab=True)",
    "options = dict(allow_lab=True); functools.partial(execute.apply, **options)",
])
@pytest.mark.parametrize("module", ["operator.py", "diagnostics.py"])
def test_lab_permission_guard_detects_statically_known_keyword_values(source, module):
    with pytest.raises(AssertionError, match=module):
        _check_lab_permissions(ast.parse(source), Path("netops") / module, Path("netops_admin"))


@pytest.mark.parametrize("source", [
    "execute.apply(runtime, device, request, allow_lab=True)",
    "execute.undo(runtime, change_id, reason, allow_lab=not call.allow_lab)",
    "execute.preview(runtime, device, request, allow_lab=call.apply)",
    "other.preview(runtime, device, request, allow_lab=call.allow_lab)",
])
def test_host_service_cannot_grant_or_redirect_lab_permission(source):
    module = "operation_host.py"
    root = Path("netops_admin")
    with pytest.raises(AssertionError, match=module):
        _check_lab_permissions(ast.parse(source), root / module, root)


def outcome(function, *arguments, **kwargs):
    try:
        return function(*arguments, **kwargs)
    except Rejected as exc:
        return {"result": "rejected", "reason_codes": exc.reason_codes}


@pytest.mark.parametrize("entry", [None, "no-pin", "null-pin", "invalid-pin", "another-lab", "rotated-pin"])
def test_unmeasured_profile_without_lab_admission_is_a_regular_plan(lab, entry):
    # Admin 1.0.14: a profile without live verification is not refused (no profile_not_measured). Without a valid
    # lab admission the plan is a regular plan; it never carries the lab measurement mark.
    runtime = lab()
    runtime.simulate_unmeasured_profiles = False
    device = runtime.config.devices["lab"]
    if entry == "another-lab":
        other = replace(device, name=entry)
        runtime.config = replace(runtime.config, devices={"lab": device, entry: other},
                                 lab_measurement={entry: other.host_key_fingerprint})
    elif entry == "rotated-pin":
        enable_lab(runtime)
        runtime.config.devices["lab"] = replace(device, host_key_fingerprint="SHA256:" + "B" * 43)
    elif entry in ("no-pin", "null-pin", "invalid-pin"):
        pin = "invalid" if entry == "invalid-pin" else None
        runtime.config.devices["lab"] = replace(device, host_key_fingerprint=pin)
        if entry != "no-pin":
            runtime.config = replace(runtime.config, lab_measurement={"lab": pin})
    change = ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES)
    preview = outcome(execute.preview, runtime, "lab", change, allow_lab=True)
    assert "profile_not_measured" not in preview.get("reason_codes", []), preview
    assert preview.get("lab_measurement") is not True
    applied = outcome(execute.apply, runtime, "lab", change, expected_plan_sha256="0" * 64, allow_lab=True)
    assert "profile_not_measured" not in applied.get("reason_codes", []), applied
    assert applied["result"] == "rejected"


def test_changeset_cannot_use_a_lab_plan(lab):
    runtime = lab()
    enable_lab(runtime)
    change = ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES)
    preview = execute.preview(runtime, "lab", change, allow_lab=True)
    assert preview["lab_measurement"] is True
    regular, _ = execute._preview(runtime, "lab", change, changeset=True, allow_lab=True)
    assert "lab_measurement" not in regular and regular["plan_sha256"] != preview["plan_sha256"]
    applied = outcome(execute.apply, runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"],
                      changeset_owner="test-owner", allow_lab=True)
    assert applied["result"] == "rejected" and "profile_not_measured" not in applied["reason_codes"], applied


def test_mcp_cannot_use_a_lab_plan(lab, monkeypatch):
    runtime = lab()
    enable_lab(runtime)
    change = ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES)
    preview = execute.preview(runtime, "lab", change, allow_lab=True)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    args = {name: getattr(change, name) for name in ("table", "key", "op", "changes", "reason", "user_request", "request_id")}
    regular = mcp_server.admin_preview("lab", **args)
    assert regular["result"] == "ready" and "lab_measurement" not in regular, regular
    assert regular["plan_sha256"] != preview["plan_sha256"]
    assert mcp_server.admin_apply("lab", **args, expected_plan_sha256=preview["plan_sha256"])["reason_codes"] == [
        "plan_changed"]


def test_default_runtime_never_uses_lab_mode_even_when_configured(lab):
    runtime = lab()
    enable_lab(runtime)
    change = ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES)
    preview = execute.preview(runtime, "lab", change)
    assert preview["result"] == "ready" and "lab_measurement" not in preview, preview
    applied = outcome(execute.apply, runtime, "lab", change, expected_plan_sha256="0" * 64)
    assert applied["reason_codes"] == ["plan_changed"]


def test_excluding_lab_measurement_leaves_regular_write_available(tmp_path):
    fake = FakeFortiOS()
    runtime = make_runtime(tmp_path, fake, protected_device=True)
    report = readiness.doctor(runtime, "lab", allow_lab=True)
    assert report["protected"] == {}
    assert any(check["check"] == "lab-measurement" and check["detail"] == "excluded by protected: true"
               for check in report["checks"])
    change = request()
    preview = execute.preview(runtime, "lab", change)
    result = execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed" and change.key in fake.addresses


def test_doctor_reports_cli_lab_measurement(lab):
    runtime = lab()
    enable_lab(runtime)
    result = readiness.doctor(runtime, "lab", allow_lab=True)
    assert result["operations"][PHASE1] == "lab-measurement: enabled (CLI only)"
    assert any(check["check"] == "lab-measurement" and check["detail"] == "enabled" for check in result["checks"])


def assert_lab_audit(tmp_path, record):
    events = [row for row in audit_lines(tmp_path) if row.get("change_id") == record["change_id"]
              and row["event"] in ("change", "result")]
    assert [event["event"] for event in events] == ["change", "result"]
    assert all(event["lab_measurement"] is True for event in events)


def test_a_lab_secret_create_and_undo_record_only_verified_measurements(lab, tmp_path):
    runtime = lab()
    enable_lab(runtime)
    status_file = tmp_path / "export-status.json"
    runtime.config = replace(runtime.config, export_status_file=str(status_file))
    status_file.write_text(json.dumps({"pending": 0, "updated_at": execute.time.time(),
                                      "audit_file": runtime.config.audit_file}))
    keyed_enrollment(runtime)
    change = ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES)
    preview = execute.preview(runtime, "lab", change, allow_lab=True)
    assert preview["result"] == "ready" and preview["lab_measurement"] is True
    assert "measured_evidence" not in preview
    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, "lab", change, allow_lab=True)
    assert refused.value.reason_codes == ["fortios_object_preview_required"]
    with pytest.raises(Rejected) as stale:
        execute.apply(runtime, "lab", change, expected_plan_sha256="0" * 64, allow_lab=True)
    assert stale.value.reason_codes == ["plan_changed"]
    assert not runtime.lab.device.applied_blocks and not runtime.store.records()

    day = audit.now_utc()[:10]
    applied = execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"], allow_lab=True)
    assert applied["result"] == "confirmed"
    change_id = applied["change_id"]
    evidence, = applied["measured_evidence"]
    assert evidence["date"] in {day, audit.now_utc()[:10]}  # the day may change during the apply
    assert evidence == {"platform": "FortiGate-60F", "version": "7.6.8 build3744",
                        "date": evidence["date"], "operations": ["apply"],
                        "change_id": change_id, "device": "lab", "plan_sha256": preview["plan_sha256"], "lab": True}
    assert runtime.store.operation(change_id)["measured_evidence"] == [evidence]
    repeated = execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"], allow_lab=True)
    assert (repeated["change_id"], repeated["measured_evidence"]) == (change_id, [evidence])

    ready = execute.preview_undo(runtime, change_id, "return the lab change", issue=True, allow_lab=True)
    assert ready["result"] == "ready" and ready["lab_measurement"] is True
    enabled_config = runtime.config
    runtime.config = replace(enabled_config, lab_measurement={})
    with pytest.raises(Rejected) as refused:
        execute.undo(runtime, change_id, "return the lab change", ready["plan_sha256"], allow_lab=True)
    # without the lab admission the undo is a regular plan; the approved lab hash does not match it
    assert refused.value.reason_codes == ["plan_changed"]
    runtime.config = enabled_config
    # the refused attempt used the issued preview; the person previews the lab undo again
    ready = execute.preview_undo(runtime, change_id, "return the lab change", issue=True, allow_lab=True)
    assert ready["result"] == "ready" and ready["lab_measurement"] is True
    day = audit.now_utc()[:10]
    undone = execute.undo(runtime, change_id, "return the lab change", ready["plan_sha256"], allow_lab=True)
    assert undone["result"] == "removed"
    undone_on = undone["measured_evidence"][0]["date"]
    assert undone_on in {day, audit.now_utc()[:10]}
    returned = {**evidence, "date": undone_on, "operations": ["undo"],
                "change_id": undone["change_id"], "plan_sha256": ready["plan_sha256"]}
    assert undone["measured_evidence"] == [returned]
    assert [row["measured_evidence"] for row in audit_lines(tmp_path) if row["event"] == "result"] == [
        [evidence], [returned]]
    assert undone["audit_delivery"] == "pending"
    status_file.write_text(json.dumps({"pending": 0, "updated_at": undone["finished_at_epoch"] + 0.001,
                                      "audit_file": runtime.config.audit_file}))
    assert execute.export_state(runtime.config) == ("acknowledged", None)
    assert execute.refresh_delivery(runtime, undone)["audit_delivery"] == "acknowledged"
    no_canary(runtime, tmp_path, applied, undone)
    assert_lab_audit(tmp_path, applied)
    assert_lab_audit(tmp_path, undone)


def test_a_lab_write_without_verified_readback_yields_no_evidence(lab, tmp_path):
    runtime = lab()
    enable_lab(runtime)
    device = runtime.lab.device
    device.store_plain = True
    runtime.lab.store(device)
    change = ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES)
    preview = execute.preview(runtime, "lab", change, allow_lab=True)
    assert preview["result"] == "ready", preview
    result = execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"], allow_lab=True)
    assert result["result"] == "unknown" and "measured_evidence" not in result
    assert runtime.store.blocked("lab")
    assert_lab_audit(tmp_path, result)


def test_a_refused_lab_mutation_is_marked_in_audit(lab, tmp_path, monkeypatch):
    from netops_admin import secret_object
    from netops_core.plugins.ft.plan import fortios_secrets

    runtime = lab()
    enable_lab(runtime)
    change = ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES)
    preview = execute.preview(runtime, "lab", change, allow_lab=True)

    original = secret_object.execute_create

    def unavailable_vault(runtime, adapter, access, record, plan, device):
        access.secret_bundle = None
        return original(runtime, adapter, access, record, plan, device)

    monkeypatch.setattr(secret_object, "execute_create", unavailable_vault)
    result = execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"], allow_lab=True)
    assert result["result"] == "rejected" and "measured_evidence" not in result
    assert result["reason_codes"] == [fortios_secrets.REF_UNUSABLE]
    assert_lab_audit(tmp_path, result)


def test_lab_rollback_is_marked_in_audit(tmp_path, monkeypatch):
    device = FakeFortiOS()
    device.drop_comment = True
    runtime = make_runtime(tmp_path, device)
    loaded = execute.load_profiles()
    key = ("fortios", fortios.ADDRESS_TABLE)
    monkeypatch.setattr(execute, "load_profiles", lambda: {**loaded, key: replace(loaded[key], measured=False)})
    enable_lab(runtime)
    change = request(op="update", key="spare-host", changes={"comment": "two words"})
    preview = execute.preview(runtime, "lab", change, allow_lab=True)
    result = execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"], allow_lab=True)
    assert result["result"] == "reverted" and "measured_evidence" not in result
    assert_lab_audit(tmp_path, result)


def test_lab_undo_recover_does_not_create_evidence(lab, monkeypatch):
    runtime = lab()
    enable_lab(runtime)
    change = ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES)
    preview = execute.preview(runtime, "lab", change, allow_lab=True)
    applied = execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"], allow_lab=True)
    undo = execute.preview_undo(runtime, applied["change_id"], "return the lab change", issue=True, allow_lab=True)

    with monkeypatch.context() as patch:
        _crash_on_apply(patch, before_write=False)
        with pytest.raises(Crash):
            execute.undo(runtime, applied["change_id"], "return the lab change", undo["plan_sha256"], allow_lab=True)
    recovered, = execute.recover(runtime, "lab")
    assert recovered["result"] == "removed"
    assert "measured_evidence" not in recovered


def test_lab_create_recovery_never_creates_evidence(lab, monkeypatch, tmp_path):
    runtime = lab()
    enable_lab(runtime)
    change = ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES)
    preview = execute.preview(runtime, "lab", change, allow_lab=True)
    with monkeypatch.context() as patch:
        _crash_on_apply(patch, before_write=False)
        with pytest.raises(Crash):
            execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"], allow_lab=True)
    assert GATEWAY in runtime.lab.device.tables[PHASE1].objects
    written = list(runtime.lab.device.applied_blocks)
    recovered, = execute.recover(runtime, "lab")
    assert recovered["profile_measurement"]["operation"] == "apply"
    assert recovered["result"] == "unknown" and "measured_evidence" not in recovered
    assert runtime.lab.device.applied_blocks == written
    assert recovered["change_id"] == runtime.store.blocked("lab")["change_id"]
    assert all("measured_evidence" not in event for event in audit_lines(tmp_path))


def test_lab_safeguarded_recovery_can_confirm_without_creating_evidence(tmp_path, monkeypatch):
    fake = FakeFortiOS()
    runtime = make_runtime(tmp_path, fake)
    loaded = execute.load_profiles()
    key = ("fortios", fortios.ADDRESS_TABLE)
    monkeypatch.setattr(execute, "load_profiles", lambda: {**loaded, key: replace(loaded[key], measured=False)})
    enable_lab(runtime)
    change = request(op="update", key="spare-host", changes={"comment": "measurement"})
    preview = execute.preview(runtime, "lab", change, allow_lab=True)
    snapshot = fake.snapshot

    def interrupt_after_disarm():
        if not fake.stitches and fake.addresses[change.key].get("comment") == "measurement":
            raise Crash()
        return snapshot()

    with monkeypatch.context() as patch:
        patch.setattr(fake, "snapshot", interrupt_after_disarm)
        with pytest.raises(Crash):
            execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"], allow_lab=True)
    recovered, = execute.recover(runtime, "lab")
    assert recovered["profile_measurement"]["operation"] == "apply"
    assert recovered["result"] == "confirmed" and "measured_evidence" not in recovered
    assert all("measured_evidence" not in event for event in audit_lines(tmp_path))


@pytest.mark.parametrize(("header", "platform"), [("FWF60F", "FortiWiFi-60F"), ("FGT60F", "FortiGate-60F"),
                                                     ("FGVM64", "FortiGate-VM64"), ("FG600F", "FortiGate-600F"),
                                                     ("FGR60F", "FortiGate-Rugged-60F")])
def test_measurement_normalizes_fortios_model_prefixes(header, platform):
    snapshot = f"#config-version={header}-7.6.8-FW-build3744-123:opmode=0:vdom=0"
    assert plugin_host.exports("actions").measurement_target(snapshot, "apply") == {
        "platform": platform, "version": "7.6.8 build3744", "operation": "apply"}


def test_a_lab_measurement_keeps_the_timed_safeguard_and_approved_undo(tmp_path, monkeypatch):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    loaded = execute.load_profiles()
    key = ("fortios", fortios.ADDRESS_TABLE)
    monkeypatch.setattr(execute, "load_profiles", lambda: {**loaded, key: replace(loaded[key], measured=False)})
    enable_lab(runtime)
    change = request()
    preview = execute.preview(runtime, "lab", change, allow_lab=True)
    assert preview["result"] == "ready", preview
    assert preview["lab_measurement"] is True
    applied = execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"], allow_lab=True)
    assert applied["result"] == "confirmed" and applied["measured_evidence"][0]["operations"] == ["apply"]
    assert "safeguard_verified" in {step["step"] for step in applied["steps"]}
    change_id = applied["change_id"]
    with pytest.raises(Rejected, match="approved preview"):
        execute.undo(runtime, change_id, "return the lab change", allow_lab=True)
    ready = execute.preview_undo(runtime, change_id, "return the lab change", issue=True, allow_lab=True)
    assert ready["result"] == "ready", ready
    undone = execute.undo(runtime, change_id, "return the lab change", ready["plan_sha256"], allow_lab=True)
    assert undone["result"] == "confirmed" and undone["measured_evidence"][0]["operations"] == ["undo"]
    assert change.key not in device.addresses and not device.stitches


def test_configure_admin_audits_disabling_without_another_write(tmp_path, monkeypatch, capsys):
    import fcntl
    import io
    import itertools
    import os
    import sys

    from netops import operator, state_seal
    from netops.files import write_private
    from netops_admin.state import Store
    from enrollment_helpers import certify

    directory = tmp_path / "admin"
    directory.mkdir()
    runtime_key = tmp_path / "runtime.key"
    write_private(runtime_key, os.urandom(state_seal.KEY_BYTES))
    monkeypatch.setenv(state_seal.KEY_FILE_ENV, str(runtime_key))
    monkeypatch.setattr(operator, "STATE", tmp_path)
    uid = os.geteuid()
    monkeypatch.setattr(operator, "acquire_state", lambda: None)
    monkeypatch.setattr(operator, "release_state", lambda descriptor: None)
    monkeypatch.setattr(operator, "_operator_audit_preflight", lambda *args: None)
    demoted = []
    monkeypatch.setattr(operator, "demote", demoted.append)
    monkeypatch.setattr(operator, "role_environment", lambda role: None)

    config = json.loads(write(tmp_path).read_text())
    target = config["devices"].pop("fw-lab")
    pin = target["host_key_fingerprint"]
    config.update(devices={"lab": target}, lab_measurement={"lab": pin})
    payload = {"config": config, "vault": {"version": 2, "credentials": {
        alias: {"kind": "password", "login": alias, "value": "synthetic-secret"}
        for alias in ("rw", "ro")}}}

    def configure():
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
        with monkeypatch.context() as patch:
            demoted.clear()
            uids = itertools.chain([0], itertools.repeat(uid))
            patch.setattr(operator.os, "geteuid", lambda: next(uids))
            record = Store.audit_lab_measurement

            def after_demote(store, *args, **kwargs):
                assert demoted == [operator.UIDS["admin"]]
                assert os.geteuid() == uid
                return record(store, *args, **kwargs)

            patch.setattr(Store, "audit_lab_measurement", after_demote)
            assert operator.configure("admin") == 0
        capsys.readouterr()

    def transitions():
        return [event["action"] for line in (directory / "operations.jsonl").read_text().splitlines()
                if (event := json.loads(line))["event"] == "administrative"
                and event["action"].startswith("lab-measurement:")]

    state = directory / "changes"
    configured = config.pop("lab_measurement")
    assert not state.exists()
    configure()
    checkpoint = state / "lab-measurement.json"
    assert json.loads(checkpoint.read_text()) == {"active": []}
    for path, mode in ((state, 0o700), (checkpoint, 0o600), (directory / "operations.jsonl", 0o640)):
        info = path.stat()
        assert (info.st_uid, info.st_gid, info.st_mode & 0o777) == (uid, os.getegid(), mode)
    assert transitions() == []
    config["lab_measurement"] = configured
    configure()
    assert transitions() == ["lab-measurement: enabled"]
    settings = load_config(directory / "config.json")
    device = FakeFortiOS()
    runtime = execute.Runtime(settings, lambda target: device, sleep=device.advance, require_export=False)
    certify(runtime, device, "lab")
    apply_on_device = device.apply

    def with_state_lock_released(*args, **kwargs):
        fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)
        return apply_on_device(*args, **kwargs)

    monkeypatch.setattr(device, "apply", with_state_lock_released)
    monkeypatch.setattr(cli, "build_runtime", lambda config, **kwargs: runtime)
    change = request()
    request_path = tmp_path / "request.json"
    fields = ("table", "key", "op", "changes", "reason", "user_request", "request_id")
    request_path.write_text(json.dumps({name: getattr(change, name) for name in fields}))
    args = ["--config", str(directory / "config.json"), "--device", "lab", "--request", str(request_path)]
    assert cli.main(["preview", *args], require_export=False) == 0
    preview = json.loads(capsys.readouterr().out)
    assert cli.main(["apply", *args, "--expect-plan-sha256", preview["plan_sha256"]], require_export=False) == 0
    assert change.key in device.addresses

    config.pop("lab_measurement")
    configure()
    assert transitions() == ["lab-measurement: enabled", "lab-measurement: disabled"]
    assert load_config(directory / "config.json").lab_measurement == {}


def test_lab_lock_order_and_release_across_processes(tmp_path):
    import fcntl
    import multiprocessing
    import os

    from netops_admin.audit import AuditLog
    from netops_admin.state import Store, _atomic_lock

    store = Store(tmp_path / "state")
    log = AuditLog(tmp_path / "operations.jsonl")
    log.check_writable()
    context = multiprocessing.get_context("fork")
    read, write = context.Pipe(duplex=False)
    check, ready = context.Pipe(duplex=False)
    released, release = context.Pipe(duplex=False)

    def first():
        assert released.poll(10)
        released.recv()
        append = log.event

        def interrupt_after_append(*args, **kwargs):
            write.send("audit")
            append(*args, **kwargs)
            raise OSError("interrupted checkpoint")

        log.event = interrupt_after_append
        with pytest.raises(Rejected, match="could not be recorded durably") as caught:
            store.audit_lab_measurement(log, {"lab": "unused"})
        assert caught.value.reason_codes == ["state_unreadable"]

    def second():
        fd = os.open(store.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)
        ready.send("root held")
        store.audit_lab_measurement(log, {})
        with _atomic_lock(store.root):
            assert json.loads((store.root / "lab-measurement.json").read_text()) == {"active": []}

    children = [context.Process(target=first), context.Process(target=second)]
    try:
        children[0].start()
        with log.path.open("rb") as stream:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            release.send(None)
            assert read.poll(10) and read.recv() == "audit"
            children[1].start()
            assert check.poll(10) and check.recv() == "root held"
            # This descriptor is inherited by the second process, so unlock explicitly.
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        for child in children:
            child.join(10)
            assert child.exitcode == 0
    finally:
        for child in children:
            if child.is_alive():
                child.kill()
                child.join()
    assert [json.loads(line)["action"] for line in log.path.read_text().splitlines()] == [
        "lab-measurement: enabled", "lab-measurement: disabled"]


def test_concurrent_lab_transition_retries_an_interrupted_checkpoint_once(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from netops_admin import state
    from netops_admin.audit import AuditLog

    stores = [state.Store(tmp_path / "state") for _ in range(2)]
    log = AuditLog(tmp_path / "operations.jsonl")
    path = stores[0].root / "lab-measurement.json"
    replace_file = state.os.replace
    fail_checkpoint = True

    def interrupted_checkpoint(source, destination):
        nonlocal fail_checkpoint
        if destination == path and "pending" not in json.loads(source.read_text()) and fail_checkpoint:
            fail_checkpoint = False
            raise OSError("interrupted before the final checkpoint")
        replace_file(source, destination)

    monkeypatch.setattr(state.os, "replace", interrupted_checkpoint)

    def race(configured):
        ready = Barrier(2, timeout=10)

        def record(store):
            ready.wait()
            try:
                store.audit_lab_measurement(log, configured)
            except Rejected as error:
                return str(error)
            return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            return list(pool.map(record, stores))

    outcomes = race({"lab": "SHA256:" + "A" * 43})
    assert outcomes.count(None) == 1
    assert any("could not be recorded durably" in outcome for outcome in outcomes if outcome)
    assert json.loads(path.read_text()) == {"active": ["lab"]}
    assert race({}) == [None, None]
    assert json.loads(path.read_text()) == {"active": []}
    assert [json.loads(line)["action"] for line in log.path.read_text().splitlines()] == [
        "lab-measurement: enabled", "lab-measurement: disabled"]


@pytest.mark.parametrize(("failure", "lab_mode"), [
    ("malformed", True), ("null", True), ("directory", True), ("audit-write", True), ("malformed", False),
])
def test_cli_lab_apply_fails_closed_before_device_write(tmp_path, monkeypatch, capsys, failure, lab_mode):
    import os

    from netops_admin import config

    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    runtime.require_export = False
    if lab_mode:
        enable_lab(runtime)
        profiles = execute.load_profiles()
        key = ("fortios", fortios.ADDRESS_TABLE)
        monkeypatch.setattr(execute, "load_profiles", lambda: {**profiles, key: replace(profiles[key], measured=False)})
    monkeypatch.setattr(config, "load_config", lambda path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda config, **kwargs: runtime)

    change = request()
    request_path = tmp_path / "request.json"
    fields = ("table", "key", "op", "changes", "reason", "user_request", "request_id")
    request_path.write_text(json.dumps({name: getattr(change, name) for name in fields}))
    args = ["--config", "unused", "--device", "lab", "--request", str(request_path)]
    assert cli.main(["preview", *args], require_export=False) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview.get("lab_measurement", False) is lab_mode
    state_path = runtime.store.root / "lab-measurement.json"
    if failure == "directory":
        state_path.mkdir()
    elif failure == "audit-write":
        runtime.audit.check_writable()
        identity = runtime.audit.path.stat()
        write = os.write

        def fail_audit(descriptor, data):
            status = os.fstat(descriptor)
            if (status.st_dev, status.st_ino) == (identity.st_dev, identity.st_ino):
                raise OSError("injected audit append failure")
            return write(descriptor, data)

        monkeypatch.setattr(os, "write", fail_audit)
    else:
        state_path.write_text("null" if failure == "null" else "{")

    assert cli.main(["apply", *args, "--expect-plan-sha256", preview["plan_sha256"]],
                    require_export=False) == cli.EXIT_REJECTED
    refusal = json.loads(capsys.readouterr().out)
    assert any(("transition could not be recorded durably" if failure == "audit-write" else
                "lab-measurement.json cannot be read") in reason for reason in refusal["reasons"])
    assert not device.applied_blocks and change.key not in device.addresses
    assert not runtime.store.records()


@pytest.mark.parametrize("missing", [False, True])
def test_cli_restores_lab_state_and_records_disabling(tmp_path, monkeypatch, capsys, missing):
    from netops_admin import config

    runtime = make_runtime(tmp_path, FakeFortiOS())
    enable_lab(runtime)
    runtime.store.audit_lab_measurement(runtime.audit, runtime.config.lab_measurement)
    checkpoint = runtime.store.root / "lab-measurement.json"
    audit_prefix = runtime.audit.path.read_bytes()
    if missing:
        checkpoint.unlink()
    else:
        checkpoint.write_text("{")
    runtime.config = replace(runtime.config, lab_measurement={})
    monkeypatch.setattr(config, "load_config", lambda path: runtime.config)
    args = ["restore-lab-measurement-state", "--config", "unused"]
    assert cli.main(args) == 0
    assert json.loads(capsys.readouterr().out) == {"result": "confirmed", "active": [], "strict_layer": None}
    assert json.loads(checkpoint.read_text()) == {"active": []}
    assert runtime.audit.path.read_bytes().startswith(audit_prefix)
    assert [event["action"] for event in audit_lines(tmp_path)] == [
        "lab-measurement: enabled", "lab-measurement: disabled"]
    restored = runtime.audit.path.read_bytes()
    assert cli.main(args) == 0
    assert runtime.audit.path.read_bytes() == restored


def test_lab_state_restore_with_an_incomplete_audit_keeps_the_damaged_checkpoint(tmp_path):
    from netops_admin.audit import AuditLog
    from netops_admin.state import Store

    store = Store(tmp_path / "state")
    checkpoint = store.root / "lab-measurement.json"
    checkpoint.write_text("{")
    audit = AuditLog(tmp_path / "operations.jsonl")
    audit.path.write_bytes(b'{"event":"administrative"')
    with pytest.raises(Rejected, match="complete local Admin audit"):
        store.audit_lab_measurement(audit, {}, restore=True)
    assert checkpoint.read_bytes() == b"{"
    assert audit.path.read_bytes() == b'{"event":"administrative"'
